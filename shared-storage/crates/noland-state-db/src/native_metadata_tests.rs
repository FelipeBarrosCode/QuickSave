// SPDX-License-Identifier: GPL-3.0-only
use super::*;

fn fixture() -> (StateDb, AppIdentity, NativeMetadataEntry) {
    let app = AppIdentity::new(AppId::steam(42), "Frozen fixture");
    let e = NativeMetadataEntry {
        app_id: app.app_id.to_string(),
        instance_id: "installation-a".into(),
        revision: "r1".into(),
        path: r"C:\fixture\save.dat".into(),
        logical_root: "saves".into(),
        relative_path: "save.dat".into(),
        file_type: FileType::File,
        stamp: NativeWindowsStamp {
            volume: u64::MAX,
            file_id: [u64::MAX, 1 << 63],
            size: 12,
            modified_seconds: 12,
            modified_nanoseconds: 999_999_999,
            changed_seconds: i64::MIN,
            changed_nanoseconds: 123,
        },
    };
    (StateDb::open_in_memory().unwrap(), app, e)
}

#[test]
fn full_identity_roundtrip_and_existing_queries() {
    let (db, app, e) = fixture();
    let mut other = e.clone();
    other.instance_id = "installation-b".into();
    other.path = r"D:\fixture\save.dat".into();
    other.stamp.file_id[1] += 1;
    db.import_native_metadata(&app, vec![e.clone(), other.clone()])
        .unwrap();
    for entry in [&e, &other] {
        assert_eq!(
            db.get_native_metadata_stamp(
                &app.app_id,
                &entry.instance_id,
                &entry.revision,
                &entry.logical_root,
                &entry.relative_path
            )
            .unwrap(),
            Some(entry.stamp)
        );
        let root =
            native_metadata_logical_root(&entry.instance_id, &entry.revision, &entry.logical_root);
        let state = db
            .get_file_state(&app.app_id, &root, &entry.relative_path)
            .unwrap()
            .unwrap();
        assert_eq!(
            state.trust,
            noland_state_core::FileStateTrust::VerifyRequired
        );
        assert!(state.inode.is_none() && state.mount_id.is_none() && state.content_hash.is_none());
        let path = db.get_path_by_canonical(&entry.path).unwrap().unwrap();
        assert!(path.inode.is_none() && path.mount_id.is_none());
        assert!(path.logical_root.is_none() && path.relative_path.is_none());
    }
    assert_eq!(db.associations_for_app(&app.app_id).unwrap().len(), 2);
    assert!(db
        .likely_backup_associations(&app.app_id)
        .unwrap()
        .is_empty());
    assert_ne!(
        native_metadata_logical_root("a", "bc", "d"),
        native_metadata_logical_root("ab", "c", "d")
    );
}

#[test]
fn history_counts_match_exact_app_instance_and_revision() {
    let (db, app, entry) = fixture();
    let mut directory = entry.clone();
    directory.path = r"C:\fixture".into();
    directory.relative_path.clear();
    directory.file_type = FileType::Directory;
    db.import_native_metadata(&app, vec![entry.clone(), directory])
        .unwrap();
    let mut newer = entry.clone();
    newer.revision = "r2".into();
    db.import_native_metadata(&app, vec![newer]).unwrap();

    let scope = |instance: &str, revision: &str| {
        (app.app_id.clone(), instance.to_owned(), revision.to_owned())
    };
    let scopes = [
        scope(&entry.instance_id, "r1"),
        scope(&entry.instance_id, "r2"),
        scope(&entry.instance_id, "r3"),
        scope("installation-b", "r1"),
        (AppId::steam(43), entry.instance_id.clone(), "r1".into()),
    ];
    // Counts are historical even if the verification projection is gone.
    db.lock()
        .unwrap()
        .execute("DELETE FROM file_state_index", [])
        .unwrap();
    assert_eq!(
        db.native_metadata_history_counts(&scopes).unwrap(),
        vec![2, 1, 0, 0, 0]
    );
    assert!(db.native_metadata_history_counts(&[]).unwrap().is_empty());
}

#[test]
fn history_counts_exclude_broken_links_and_non_native_rows() {
    for mutation in [
        "DELETE FROM native_metadata_v1",
        "UPDATE path_associations SET app_id='steam:43'",
        "PRAGMA foreign_keys=OFF; DELETE FROM paths; PRAGMA foreign_keys=ON",
        "PRAGMA foreign_keys=OFF; DELETE FROM apps WHERE app_id='steam:42'; PRAGMA foreign_keys=ON",
    ] {
        let (db, app, entry) = fixture();
        db.upsert_app(&AppIdentity::new(AppId::steam(43), "Other app"))
            .unwrap();
        db.import_native_metadata(&app, vec![entry.clone()])
            .unwrap();
        db.lock().unwrap().execute_batch(mutation).unwrap();
        let scopes = [(app.app_id, entry.instance_id, entry.revision)];
        assert_eq!(
            db.native_metadata_history_counts(&scopes).unwrap(),
            vec![0],
            "{mutation}"
        );
    }
}

#[test]
fn history_counts_validate_scope_and_string_bounds() {
    let (db, app, entry) = fixture();
    let scope = (app.app_id, entry.instance_id, entry.revision);
    for invalid_scope in [
        (
            AppId("invalid\0app".into()),
            scope.1.clone(),
            scope.2.clone(),
        ),
        (scope.0.clone(), String::new(), scope.2.clone()),
        (scope.0.clone(), scope.1.clone(), String::new()),
        (scope.0.clone(), scope.1.clone(), "é".repeat(16_385)),
    ] {
        assert!(matches!(
            db.native_metadata_history_counts(&[invalid_scope]),
            Err(StateError::Invalid(_))
        ));
    }
    assert!(matches!(
        db.native_metadata_history_counts(&vec![scope; MAX_NATIVE_METADATA_APPS + 1]),
        Err(StateError::Invalid(_))
    ));
}

#[test]
fn history_counts_read_committed_data_without_waiting_for_writer() {
    let (_, app, entry) = fixture();
    let root = std::env::temp_dir().join(format!("native-history-{}", uuid::Uuid::new_v4()));
    let db = StateDb::open(&root.join("state.db")).unwrap();
    db.import_native_metadata(&app, vec![entry.clone()])
        .unwrap();
    let scope = (app.app_id, entry.instance_id, entry.revision);

    let mut writer = db.lock().unwrap();
    let tx = writer
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .unwrap();
    tx.execute("DELETE FROM path_associations", []).unwrap();
    let reader = db.clone();
    let reader_scope = scope.clone();
    let (send, receive) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        send.send(reader.native_metadata_history_counts(&[reader_scope]))
            .unwrap();
    });
    let result = receive.recv_timeout(Duration::from_secs(3));
    tx.commit().unwrap();
    drop(writer);
    worker.join().unwrap();
    assert_eq!(
        result.expect("history read waited for the writer").unwrap(),
        vec![1]
    );
    assert_eq!(
        db.native_metadata_history_counts(&[scope]).unwrap(),
        vec![0]
    );
    drop(db);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn prior_trust_is_invalidated_and_history_retained() {
    let (db, app, e) = fixture();
    db.import_native_metadata(&app, vec![e.clone()]).unwrap();
    let root = native_metadata_logical_root(&e.instance_id, &e.revision, &e.logical_root);
    let mut state = db
        .get_file_state(&app.app_id, &root, &e.relative_path)
        .unwrap()
        .unwrap();
    state.trust = noland_state_core::FileStateTrust::Trusted;
    state.content_hash = Some("previous".into());
    state.inode = Some(1);
    state.mount_id = Some(2);
    db.upsert_file_state(&state).unwrap();
    let before = db.capture_generation(&app.app_id).unwrap();
    let mut next = e.clone();
    next.revision = "r2".into();
    db.import_native_metadata(&app, vec![next]).unwrap();
    let old = db
        .get_file_state(&app.app_id, &root, &e.relative_path)
        .unwrap()
        .unwrap();
    assert_eq!(old.trust, noland_state_core::FileStateTrust::VerifyRequired);
    assert!(old.content_hash.is_none() && old.inode.is_none() && old.mount_id.is_none());
    assert!(db
        .get_native_metadata_stamp(
            &app.app_id,
            &e.instance_id,
            "r1",
            &e.logical_root,
            &e.relative_path
        )
        .unwrap()
        .is_some());
    assert!(db.capture_generation(&app.app_id).unwrap() > before);
}

#[test]
fn mid_transaction_failure_rolls_back_app_paths_states_and_stamps() {
    let (db, app, e) = fixture();
    db.lock().unwrap().execute_batch("CREATE TRIGGER fail_native BEFORE INSERT ON native_metadata_v1 WHEN NEW.relative_path='fail' BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    let mut fail = e.clone();
    fail.relative_path = "fail".into();
    fail.path = r"C:\fixture\fail".into();
    assert!(db
        .import_native_metadata(&app, vec![e.clone(), fail])
        .is_err());
    assert!(db.get_app(&app.app_id).unwrap().is_none());
    for table in [
        "paths",
        "path_associations",
        "file_state_index",
        "native_metadata_v1",
        "capture_generations",
    ] {
        let count: i64 = db
            .lock()
            .unwrap()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
}

#[test]
fn rejects_invalid_bounds_and_fixed_widths() {
    let (db, app, e) = fixture();
    let mut bad = e.clone();
    bad.stamp.modified_nanoseconds = 1_000_000_000;
    assert!(db.import_native_metadata(&app, vec![bad]).is_err());
    let mut bad = e.clone();
    bad.stamp.size = u64::MAX;
    assert!(db.import_native_metadata(&app, vec![bad]).is_err());
    let mut bad = e.clone();
    bad.relative_path = "../escape".into();
    assert!(db.import_native_metadata(&app, vec![bad]).is_err());
    assert!(db
        .import_native_metadata(&app, vec![e.clone(), e.clone()])
        .is_err());
    assert!(validate_entries(&app, &vec![e.clone(); MAX_NATIVE_METADATA_ENTRIES + 1]).is_err());
    let entries: Vec<_> = (0..2200)
        .map(|n| {
            let mut e = e.clone();
            e.path = format!("C:\\{n}{}", "x".repeat(32_000));
            e.relative_path = n.to_string();
            e
        })
        .collect();
    assert!(validate_entries(&app, &entries).is_err());
    assert!(db.get_app(&app.app_id).unwrap().is_none());
    assert!(NativeWindowsStamp::decode(&[0; 55]).is_err());
    db.import_native_metadata(&app, vec![e]).unwrap();
    assert!(db
        .lock()
        .unwrap()
        .execute("UPDATE native_metadata_v1 SET stamp=zeroblob(55)", [])
        .is_err());
}

#[test]
fn shared_physical_path_preserves_mapping_and_bumps_association_only_app() {
    let (db, app, e) = fixture();
    let other = AppIdentity::new(AppId::steam(99), "Other owner");
    db.upsert_app(&other).unwrap();
    {
        let conn = db.lock().unwrap();
        conn.execute("INSERT INTO paths(canonical_path,logical_root,relative_path) VALUES(?1,'legacy-root','legacy-relative')", [&e.path]).unwrap();
        conn.execute("INSERT INTO path_associations(path_id,app_id,confidence,persistence_class,semantic_role,evidence_json,first_seen_at,last_seen_at) SELECT path_id,?1,0.9,'PERSISTENT_STATE','USER_STATE','[]',1,1 FROM paths", [other.app_id.as_str()]).unwrap();
    }
    let before = db.capture_generation(&other.app_id).unwrap();
    db.import_native_metadata(&app, vec![e.clone()]).unwrap();
    let path = db.get_path_by_canonical(&e.path).unwrap().unwrap();
    assert_eq!(path.logical_root.as_deref(), Some("legacy-root"));
    assert_eq!(path.relative_path.as_deref(), Some("legacy-relative"));
    assert!(db.capture_generation(&other.app_id).unwrap() > before);
    assert_eq!(
        db.likely_backup_associations(&other.app_id).unwrap().len(),
        1
    );
    assert!(db
        .likely_backup_associations(&app.app_id)
        .unwrap()
        .is_empty());
    let count: i64 = db
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM file_state_index WHERE app_id=?1",
            [other.app_id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn checked_callback_rolls_back_all_writes_and_returns_exact_error() {
    let (db, app, e) = fixture();
    db.import_native_metadata(&app, vec![e.clone()]).unwrap();
    let before = db.capture_generation(&app.app_id).unwrap();
    let mut changed_app = app.clone();
    changed_app.display_name = "Must roll back".into();
    let mut changed = e.clone();
    changed.stamp.size += 1;
    let mut called = 0;
    let error = db
        .import_native_metadata_checked(&changed_app, vec![changed], || {
            called += 1;
            Err(StateError::Invalid("frozen authority changed".into()))
        })
        .unwrap_err();
    assert_eq!(called, 1);
    assert!(matches!(error, StateError::Invalid(message) if message == "frozen authority changed"));
    assert_eq!(
        db.get_app(&app.app_id).unwrap().unwrap().display_name,
        app.display_name
    );
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), before);
    assert_eq!(
        db.get_path_by_canonical(&e.path).unwrap().unwrap().size,
        Some(12)
    );
    assert_eq!(
        db.get_native_metadata_stamp(
            &app.app_id,
            &e.instance_id,
            &e.revision,
            &e.logical_root,
            &e.relative_path
        )
        .unwrap(),
        Some(e.stamp)
    );
    let (empty, app, e) = fixture();
    assert!(empty
        .import_native_metadata_checked(&app, vec![e], || Err(StateError::Invalid("cancel".into())))
        .is_err());
    for table in [
        "apps",
        "paths",
        "path_associations",
        "file_state_index",
        "native_metadata_v1",
        "capture_generations",
    ] {
        let count: i64 = empty
            .lock()
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    let mut called = false;
    empty
        .import_native_metadata_checked(&app, vec![], || {
            called = true;
            Ok(())
        })
        .unwrap();
    assert!(called);
    assert!(empty.get_app(&app.app_id).unwrap().is_some());
}

#[test]
fn app_bounds_are_checked_before_callback_or_writes() {
    let (db, app, _) = fixture();
    let mut cases = Vec::new();
    let mut bad = app.clone();
    bad.aliases = vec![String::new(); 1025];
    cases.push(bad);
    let mut bad = app.clone();
    bad.aliases = vec!["x".repeat(32_768); 33];
    cases.push(bad);
    let mut bad = app.clone();
    bad.display_name = "x".repeat(32_769);
    cases.push(bad);
    let mut bad = app.clone();
    bad.desktop_entry_id = Some("bad\0id".into());
    cases.push(bad);
    let mut bad = app.clone();
    bad.icon_path = Some("x".repeat(32_769).into());
    cases.push(bad);
    let mut bad = app.clone();
    bad.canonical_executable = Some("x".repeat(32_769).into());
    cases.push(bad);
    let mut bad = app.clone();
    bad.identity_confidence = f32::NAN;
    cases.push(bad);
    for bad in cases {
        assert!(db
            .import_native_metadata_checked(&bad, vec![], || panic!("must validate first"))
            .is_err());
    }
    assert!(db.get_app(&app.app_id).unwrap().is_none());
}

#[test]
fn corrupt_blob_is_rejected_before_payload_allocation() {
    let (db, app, e) = fixture();
    db.import_native_metadata(&app, vec![e.clone()]).unwrap();
    let conn = db.lock().unwrap();
    conn.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    conn.execute("UPDATE native_metadata_v1 SET stamp=zeroblob(1048576)", [])
        .unwrap();
    drop(conn);
    assert!(db
        .get_native_metadata_stamp(
            &app.app_id,
            &e.instance_id,
            &e.revision,
            &e.logical_root,
            &e.relative_path
        )
        .is_err());
}

fn trust_path(db: &StateDb, path: &str) {
    let conn = db.lock().unwrap();
    conn.execute("UPDATE file_state_index SET trust_state='TRUSTED',content_hash='verified-before',last_hashed_at_ms=123 WHERE canonical_path=?1", [path]).unwrap();
    conn.execute(
        "UPDATE paths SET content_hash='verified-before' WHERE canonical_path=?1",
        [path],
    )
    .unwrap();
}

fn path_trust(db: &StateDb, path: &str) -> (String, Option<String>, Option<i64>) {
    db.lock().unwrap().query_row("SELECT trust_state,content_hash,last_hashed_at_ms FROM file_state_index WHERE canonical_path=?1 LIMIT 1", [path], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
}

#[test]
fn full_native_identity_invalidates_aliases_and_all_associated_apps() {
    let (db, app, e) = fixture();
    let mut distinct = Vec::new();
    for word in 0..3 {
        let mut d = e.clone();
        d.path = format!(r"C:\distinct-{word}");
        d.relative_path = format!("distinct-{word}");
        match word {
            0 => d.stamp.volume ^= 1 << 63,
            1 => d.stamp.file_id[0] ^= 1 << 63,
            _ => d.stamp.file_id[1] ^= 1 << 63,
        }
        distinct.push(d);
    }
    let mut initial = distinct.clone();
    initial.push(e.clone());
    db.import_native_metadata(&app, initial).unwrap();
    let other = AppIdentity::new(AppId::steam(99), "Association only");
    db.upsert_app(&other).unwrap();
    db.lock().unwrap().execute("INSERT INTO path_associations(path_id,app_id,confidence,persistence_class,semantic_role,evidence_json,first_seen_at,last_seen_at) SELECT path_id,?1,0,'UNKNOWN','UNKNOWN','[]',1,1 FROM paths WHERE canonical_path=?2", params![other.app_id.as_str(), e.path]).unwrap();
    let importer = AppIdentity::new(AppId::steam(100), "Alias importer");
    for (n, spelling) in [
        r"c:\FIXTURE\SAVE.DAT",
        "C:/fixture/save.dat",
        r"C:\FIXTUR~1\SAVE.DAT",
    ]
    .into_iter()
    .enumerate()
    {
        trust_path(&db, &e.path);
        for d in &distinct {
            trust_path(&db, &d.path);
        }
        let before = db.capture_generation(&app.app_id).unwrap();
        let other_before = db.capture_generation(&other.app_id).unwrap();
        let mut alias = e.clone();
        alias.app_id = importer.app_id.to_string();
        alias.instance_id = "other-installation".into();
        alias.revision = format!("alias-{n}");
        alias.path = spelling.into();
        alias.stamp.size += 10; // Identity, NOT full-stamp equality, drives invalidation.
        alias.stamp.modified_seconds += 1;
        db.import_native_metadata(&importer, vec![alias]).unwrap();
        assert_eq!(
            path_trust(&db, &e.path),
            ("VERIFY_REQUIRED".into(), None, None)
        );
        assert!(db
            .get_path_by_canonical(&e.path)
            .unwrap()
            .unwrap()
            .content_hash
            .is_none());
        assert!(db.capture_generation(&app.app_id).unwrap() > before);
        assert!(db.capture_generation(&other.app_id).unwrap() > other_before);
        for d in &distinct {
            assert_eq!(
                db.get_native_metadata_stamp(
                    &app.app_id,
                    &d.instance_id,
                    &d.revision,
                    &d.logical_root,
                    &d.relative_path
                )
                .unwrap(),
                Some(d.stamp)
            );
            assert_ne!(d.stamp, e.stamp);
            assert_eq!(
                path_trust(&db, &d.path).0,
                "VERIFY_REQUIRED",
                "historical identity differences must not exempt current trust"
            );
        }
        let root = native_metadata_logical_root(&e.instance_id, &e.revision, &e.logical_root);
        assert!(db
            .get_file_state(&app.app_id, &root, &e.relative_path)
            .unwrap()
            .is_some());
        assert_eq!(
            db.get_native_metadata_stamp(
                &app.app_id,
                &e.instance_id,
                &e.revision,
                &e.logical_root,
                &e.relative_path
            )
            .unwrap(),
            Some(e.stamp)
        );
    }
}

#[test]
fn legacy_without_native_identity_is_invalidated_globally_and_rollback_is_atomic() {
    let (db, app, e) = fixture();
    db.import_native_metadata(&app, vec![e.clone()]).unwrap();
    let legacy = AppIdentity::new(AppId::steam(77), "Legacy");
    db.upsert_app(&legacy).unwrap();
    {
        let conn = db.lock().unwrap();
        conn.execute("INSERT INTO paths(canonical_path,logical_root,relative_path,content_hash,inode,mount_id) VALUES('C:/LEGACY~1/SAVE','old-root','old-relative','old-hash',9,10)", []).unwrap();
        conn.execute("INSERT INTO path_associations(path_id,app_id,confidence,persistence_class,semantic_role,evidence_json,first_seen_at,last_seen_at) SELECT path_id,?1,1,'PERSISTENT_STATE','USER_STATE','[]',1,1 FROM paths WHERE canonical_path='C:/LEGACY~1/SAVE'", [legacy.app_id.as_str()]).unwrap();
        for path in [Some("C:/LEGACY~1/SAVE"), Some("unregistered-path"), None] {
            conn.execute("INSERT INTO file_state_index(app_id,logical_root,relative_path,canonical_path,file_type,size,mtime_ns,content_hash,trust_state,last_seen_at_ms,last_hashed_at_ms) VALUES(?1,'old-root',?2,?3,'file',1,1,'old-hash','TRUSTED',1,1)", params![legacy.app_id.as_str(), path.unwrap_or("no-path"), path]).unwrap();
        }
    }
    trust_path(&db, &e.path);
    let before = db.capture_generation(&app.app_id).unwrap();
    let legacy_before = db.capture_generation(&legacy.app_id).unwrap();
    let mut alias = e.clone();
    alias.path = "C:/FIXTURE/SAVE.DAT".into();
    alias.revision = "new".into();
    assert!(db
        .import_native_metadata_checked(&app, vec![alias.clone()], || Err(StateError::Invalid(
            "stale".into()
        )))
        .is_err());
    assert_eq!(path_trust(&db, &e.path).0, "TRUSTED");
    assert_eq!(path_trust(&db, "C:/LEGACY~1/SAVE").0, "TRUSTED");
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), before);
    assert_eq!(
        db.capture_generation(&legacy.app_id).unwrap(),
        legacy_before
    );
    assert!(db.get_path_by_canonical(&alias.path).unwrap().is_none());
    // Retry also verifies transaction-local work tables did not leak after rollback.
    db.import_native_metadata(&app, vec![alias]).unwrap();
    assert_eq!(path_trust(&db, &e.path).0, "VERIFY_REQUIRED");
    assert_eq!(
        path_trust(&db, "C:/LEGACY~1/SAVE"),
        ("VERIFY_REQUIRED".into(), None, None)
    );
    assert_eq!(path_trust(&db, "unregistered-path").0, "VERIFY_REQUIRED");
    let remaining: i64 = db.lock().unwrap().query_row("SELECT count(*) FROM file_state_index WHERE app_id=?1 AND (trust_state<>'VERIFY_REQUIRED' OR content_hash IS NOT NULL OR last_hashed_at_ms IS NOT NULL)", [legacy.app_id.as_str()], |r| r.get(0)).unwrap();
    assert_eq!(remaining, 0);
    assert!(db.capture_generation(&legacy.app_id).unwrap() > legacy_before);
    let path = db
        .get_path_by_canonical("C:/LEGACY~1/SAVE")
        .unwrap()
        .unwrap();
    assert_eq!(path.logical_root.as_deref(), Some("old-root"));
    assert!(path.content_hash.is_none());
    assert_eq!(path.inode, Some(9)); // Unidentified legacy metadata is not reinterpreted as Windows.
}

#[test]
fn ordinary_replacement_writers_cannot_hide_alias_behind_historical_identity() {
    // Exercise both the direct state writer and its trusted-preserving reconcile path.
    for preserve_trusted in [false, true] {
        let (db, app, original) = fixture();
        db.import_native_metadata(&app, vec![original.clone()])
            .unwrap();
        let root = native_metadata_logical_root(
            &original.instance_id,
            &original.revision,
            &original.logical_root,
        );
        let mut replacement = original.clone();
        replacement.stamp.file_id[1] ^= 1 << 63; // X -> Y, full high word differs.
        replacement.stamp.size += 5;
        replacement.stamp.modified_seconds += 1;

        // Ordinary scan writer updates A to Y without updating historical native X.
        let mut record = db.get_path_by_canonical(&original.path).unwrap().unwrap();
        record.size = Some(replacement.stamp.size as i64);
        record.mtime_ns = Some(replacement.stamp.validate().unwrap());
        record.content_hash = Some("verified-Y".into());
        let assoc = db.associations_for_path(record.path_id).unwrap().remove(0);
        db.upsert_scanned_paths(&[(record, assoc.clone(), Some(assoc))])
            .unwrap();
        let mut state = db
            .get_file_state(&app.app_id, &root, &original.relative_path)
            .unwrap()
            .unwrap();
        state.size = replacement.stamp.size;
        state.mtime_ns = replacement.stamp.validate().unwrap();
        state.trust = noland_state_core::FileStateTrust::Trusted;
        state.content_hash = Some("verified-Y".into());
        state.last_hashed_at = Some(chrono::Utc::now());
        db.upsert_file_state(&state).unwrap();
        if preserve_trusted {
            state.trust = noland_state_core::FileStateTrust::VerifyRequired;
            state.content_hash = None;
            state.last_hashed_at = None;
            db.reconcile_file_states(&[state], true).unwrap();
        }
        assert_eq!(path_trust(&db, &original.path).0, "TRUSTED");
        assert_eq!(
            db.get_native_metadata_stamp(
                &app.app_id,
                &original.instance_id,
                &original.revision,
                &original.logical_root,
                &original.relative_path
            )
            .unwrap(),
            Some(original.stamp)
        );

        let observer = AppIdentity::new(AppId::steam(98), "Association-only capture");
        db.upsert_app(&observer).unwrap();
        let path_id = db
            .get_path_by_canonical(&original.path)
            .unwrap()
            .unwrap()
            .path_id;
        let mut association = db.associations_for_path(path_id).unwrap().remove(0);
        association.app_id = observer.app_id.clone();
        db.upsert_association(&association).unwrap();
        let importer = AppIdentity::new(AppId::steam(99), "B importer");
        replacement.app_id = importer.app_id.to_string();
        replacement.path = "C:/FIXTURE/SAVE.DAT".into();
        replacement.instance_id = "different-installation".into();
        let before_state = path_trust(&db, &original.path);
        let before_generation = db.capture_generation(&app.app_id).unwrap();
        let observer_generation = db.capture_generation(&observer.app_id).unwrap();

        assert!(db
            .import_native_metadata_checked(&importer, vec![replacement.clone()], || Err(
                StateError::Invalid("authority changed".into())
            ))
            .is_err());
        assert_eq!(path_trust(&db, &original.path), before_state);
        assert_eq!(
            db.get_path_by_canonical(&original.path)
                .unwrap()
                .unwrap()
                .content_hash
                .as_deref(),
            Some("verified-Y")
        );
        assert_eq!(
            db.capture_generation(&app.app_id).unwrap(),
            before_generation
        );
        assert_eq!(
            db.capture_generation(&observer.app_id).unwrap(),
            observer_generation
        );
        assert!(db.get_app(&importer.app_id).unwrap().is_none());
        assert!(db
            .get_path_by_canonical(&replacement.path)
            .unwrap()
            .is_none());

        db.import_native_metadata_checked(&importer, vec![replacement], || Ok(()))
            .unwrap();
        assert_eq!(
            path_trust(&db, &original.path),
            ("VERIFY_REQUIRED".into(), None, None)
        );
        assert!(db
            .get_path_by_canonical(&original.path)
            .unwrap()
            .unwrap()
            .content_hash
            .is_none());
        assert!(db.capture_generation(&app.app_id).unwrap() > before_generation);
        assert!(db.capture_generation(&observer.app_id).unwrap() > observer_generation);
        // Preserve X as history, not a current identity exemption or a rewritten Y.
        assert_eq!(
            db.get_native_metadata_stamp(
                &app.app_id,
                &original.instance_id,
                &original.revision,
                &original.logical_root,
                &original.relative_path
            )
            .unwrap(),
            Some(original.stamp)
        );
        assert!(db
            .get_file_state(&app.app_id, &root, &original.relative_path)
            .unwrap()
            .is_some());
    }
}

#[test]
fn native_identity_index_is_additive_and_used() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(crate::schema::MIGRATION_V1).unwrap();
    conn.execute_batch(crate::schema::MIGRATION_V8).unwrap();
    conn.execute_batch(crate::schema::MIGRATION_V9).unwrap();
    conn.execute_batch(crate::schema::MIGRATION_V9).unwrap();
    let plan: String = conn
        .query_row(
            "EXPLAIN QUERY PLAN SELECT path_id FROM native_metadata_v1 WHERE substr(stamp,1,24)=?1",
            [&[0u8; 24][..]],
            |r| r.get(3),
        )
        .unwrap();
    assert!(plan.contains("idx_native_metadata_identity"), "{plan}");
}

#[test]
fn checked_multi_app_batch_invalidates_once_and_bumps_each_app_once() {
    let (db, app, first) = fixture();
    let other = AppIdentity::new(AppId::steam(99), "Second frozen fixture");
    let mut second = first.clone();
    second.app_id = other.app_id.to_string();
    second.instance_id = "installation-b".into();
    second.path = r"D:\fixture\other.dat".into();
    second.relative_path = "other.dat".into();
    second.stamp.file_id[1] ^= 1 << 62;
    let before = db.contention_snapshot();
    let mut callbacks = 0;
    db.import_native_metadata_batches_checked(
        vec![
            NativeMetadataBatch {
                app: app.clone(),
                entries: vec![first.clone()],
            },
            NativeMetadataBatch {
                app: other.clone(),
                entries: vec![second.clone()],
            },
        ],
        || {
            callbacks += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(callbacks, 1);
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), 1);
    assert_eq!(db.capture_generation(&other.app_id).unwrap(), 1);
    let after = db.contention_snapshot();
    assert_eq!(
        after.native_import_transactions - before.native_import_transactions,
        1
    );
    assert_eq!(
        after.native_global_invalidations - before.native_global_invalidations,
        1
    );
    assert_eq!(
        after.native_entries_staged - before.native_entries_staged,
        2
    );
    assert_eq!(
        db.get_native_metadata_stamp(
            &other.app_id,
            &second.instance_id,
            &second.revision,
            &second.logical_root,
            &second.relative_path,
        )
        .unwrap(),
        Some(second.stamp)
    );
}

#[test]
fn multi_app_precommit_race_rolls_back_staging_invalidation_and_generations() {
    let (db, app, first) = fixture();
    let other = AppIdentity::new(AppId::steam(99), "Second frozen fixture");
    let mut second = first.clone();
    second.app_id = other.app_id.to_string();
    second.path = r"D:\fixture\other.dat".into();
    second.relative_path = "other.dat".into();
    second.stamp.file_id[0] ^= 1 << 61;
    let before = db.contention_snapshot();
    let result = db.import_native_metadata_batches_checked(
        vec![
            NativeMetadataBatch {
                app: app.clone(),
                entries: vec![first],
            },
            NativeMetadataBatch {
                app: other.clone(),
                entries: vec![second],
            },
        ],
        || Err(StateError::Invalid("batch authority changed".into())),
    );
    assert!(
        matches!(result, Err(StateError::Invalid(message)) if message == "batch authority changed")
    );
    for table in [
        "apps",
        "paths",
        "path_associations",
        "file_state_index",
        "native_metadata_v1",
        "capture_generations",
    ] {
        let count: i64 = db
            .lock()
            .unwrap()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    let after = db.contention_snapshot();
    assert_eq!(
        after.native_import_transactions,
        before.native_import_transactions
    );
    assert_eq!(
        after.native_global_invalidations,
        before.native_global_invalidations
    );
}

#[test]
fn repeated_import_does_not_rewrite_already_invalid_unrelated_rows() {
    let (db, app, first) = fixture();
    db.import_native_metadata(&app, vec![first.clone()])
        .unwrap();
    {
        let conn = db.lock().unwrap();
        conn.execute_batch(
            "CREATE TEMP TABLE observed_native_noop_updates(kind TEXT);
             CREATE TEMP TRIGGER observe_native_state_noop AFTER UPDATE ON file_state_index
             BEGIN INSERT INTO observed_native_noop_updates VALUES('state'); END;
             CREATE TEMP TRIGGER observe_native_path_noop AFTER UPDATE ON paths
             BEGIN INSERT INTO observed_native_noop_updates VALUES('path'); END;",
        )
        .unwrap();
    }
    let other = AppIdentity::new(AppId::steam(99), "Second frozen fixture");
    let mut second = first;
    second.app_id = other.app_id.to_string();
    second.instance_id = "installation-b".into();
    second.path = r"D:\fixture\other.dat".into();
    second.relative_path = "other.dat".into();
    second.stamp.file_id[1] ^= 1 << 60;
    db.import_native_metadata(&other, vec![second]).unwrap();
    let updates: i64 = db
        .lock()
        .unwrap()
        .query_row(
            "SELECT count(*) FROM observed_native_noop_updates",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        updates, 0,
        "already-invalid unrelated rows must not be rewritten"
    );
}

#[test]
fn large_checked_batch_uses_one_transaction_and_preserves_full_stamps() {
    let (db, app, template) = fixture();
    let entries: Vec<_> = (0..4096u64)
        .map(|index| {
            let mut entry = template.clone();
            entry.path = format!(r"C:\large\{index}.dat");
            entry.relative_path = format!("{index}.dat");
            entry.stamp.file_id = [index, u64::MAX - index];
            entry
        })
        .collect();
    let expected = entries.last().unwrap().clone();
    let before = db.contention_snapshot();
    db.import_native_metadata_batches_checked(
        vec![NativeMetadataBatch {
            app: app.clone(),
            entries,
        }],
        || Ok(()),
    )
    .unwrap();
    let after = db.contention_snapshot();
    assert_eq!(
        after.native_import_transactions - before.native_import_transactions,
        1
    );
    assert_eq!(
        after.native_global_invalidations - before.native_global_invalidations,
        1
    );
    assert_eq!(
        after.native_entries_staged - before.native_entries_staged,
        4096
    );
    assert_eq!(
        db.get_native_metadata_stamp(
            &app.app_id,
            &expected.instance_id,
            &expected.revision,
            &expected.logical_root,
            &expected.relative_path,
        )
        .unwrap(),
        Some(expected.stamp)
    );
}

fn build_compact(app: &AppIdentity, entries: &[NativeMetadataEntry]) -> NativeMetadataImportBatch {
    let first = &entries[0];
    let mut stage =
        NativeMetadataStageBuilder::new(app.clone(), &first.instance_id, &first.revision).unwrap();
    for entry in entries {
        stage
            .push(
                &entry.path,
                &entry.logical_root,
                &entry.relative_path,
                entry.file_type,
                entry.stamp,
            )
            .unwrap();
    }
    NativeMetadataImportBatch::Compact(stage.seal())
}

#[test]
fn compact_builder_keeps_owned_budget_and_rejects_bad_rows_incrementally() {
    let (_, app, row) = fixture();
    let mut stage =
        NativeMetadataStageBuilder::new(app.clone(), &row.instance_id, &row.revision).unwrap();
    let mut bad_stamp = row.stamp;
    bad_stamp.modified_nanoseconds = 1_000_000_000;
    assert!(stage
        .push(
            &row.path,
            &row.logical_root,
            &row.relative_path,
            row.file_type,
            bad_stamp
        )
        .is_err());
    assert!(stage
        .push(
            &row.path,
            &row.logical_root,
            r"sub\..\save.dat",
            row.file_type,
            row.stamp
        )
        .is_err());
    assert!(stage
        .push(
            &"a".repeat(32_769),
            &row.logical_root,
            &row.relative_path,
            row.file_type,
            row.stamp
        )
        .is_err());
    stage
        .push(
            &row.path,
            &row.logical_root,
            &row.relative_path,
            row.file_type,
            row.stamp,
        )
        .unwrap();
    assert!(stage
        .push(
            r"D:\fixture\save.dat",
            &row.logical_root,
            &row.relative_path,
            row.file_type,
            row.stamp
        )
        .is_err());
    assert!(stage
        .push(
            &row.path,
            "other-root",
            &row.relative_path,
            row.file_type,
            row.stamp
        )
        .is_err());
    let mut other = row.clone();
    other.relative_path = "nested/á.dat".into();
    other.path = r"C:\fixture\nested/á.dat".into();
    stage
        .push(
            &other.path,
            &other.logical_root,
            &other.relative_path,
            other.file_type,
            other.stamp,
        )
        .unwrap();
    let stage = stage.seal();
    assert_eq!(stage.rows.len(), 2);
    assert_eq!(stage.roots.len(), 1);
    assert_eq!(
        stage.path_text_bytes(),
        row.path.len() + row.relative_path.len() + other.path.len() + other.relative_path.len()
    );
    let (mut count, mut bytes) = (0, 0);
    validate_entries_inner(&app, &[row, other], &mut count, &mut bytes, None).unwrap();
    assert_eq!(stage.charged_bytes, bytes);

    let mut stage = NativeMetadataStageBuilder::new(app, "instance", "revision").unwrap();
    let long = "x".repeat(32_750);
    for n in 0..2_100 {
        let path = format!("{long}{n}");
        if stage
            .push(&path, "root", &n.to_string(), FileType::File, stage_stamp())
            .is_err()
        {
            let stage = stage.seal();
            assert!(stage.charged_bytes > MAX_NATIVE_METADATA_PATH_BYTES - 34_000);
            assert!(n < MAX_NATIVE_METADATA_ENTRIES);
            return;
        }
    }
    panic!("compact input must be stopped by the expanded byte budget");
}

fn stage_stamp() -> NativeWindowsStamp {
    NativeWindowsStamp {
        volume: u64::MAX,
        file_id: [42, u64::MAX],
        size: 0,
        modified_seconds: 0,
        modified_nanoseconds: 0,
        changed_seconds: i64::MIN,
        changed_nanoseconds: 0,
    }
}

#[test]
fn empty_compact_stage_only_barriers_its_own_app() {
    let (db, app, row) = fixture();
    db.import_native_metadata(&app, vec![row]).unwrap();
    let other = AppIdentity::new(AppId::steam(43), "Empty compact observation");
    let empty = NativeMetadataStageBuilder::new(other.clone(), "instance", "revision")
        .unwrap()
        .seal();
    let before = db.contention_snapshot();
    db.import_native_metadata_staged_checked(
        vec![NativeMetadataImportBatch::Compact(empty)],
        || Ok(()),
    )
    .unwrap();
    let after = db.contention_snapshot();
    assert_eq!(
        after.native_import_transactions,
        before.native_import_transactions + 1
    );
    assert_eq!(
        after.native_global_invalidations,
        before.native_global_invalidations
    );
    assert_eq!(
        after.native_compact_entries_staged,
        before.native_compact_entries_staged
    );
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), 1);
    assert_eq!(db.capture_generation(&other.app_id).unwrap(), 1);
}

#[test]
fn compact_stages_charge_expanded_bytes_against_the_combined_budget() {
    let (db, _, _) = fixture();
    let scope = "a".repeat(32_768);
    let staged = |id| {
        let app = AppIdentity::new(AppId::steam(id), "Combined budget");
        let mut stage = NativeMetadataStageBuilder::new(app, &scope, &scope).unwrap();
        for ordinal in 0..300 {
            let relative = ordinal.to_string();
            let path = format!(r"C:\fixture\{id}\{relative}.dat");
            stage
                .push(&path, "root", &relative, FileType::File, stage_stamp())
                .unwrap();
        }
        let stage = stage.seal();
        assert!(stage.charged_bytes > MAX_NATIVE_METADATA_PATH_BYTES / 2);
        assert!(stage.path_text_bytes() < 10_000);
        NativeMetadataImportBatch::Compact(stage)
    };
    let stages = vec![staged(41), staged(42)];
    let before = db.contention_snapshot();
    let error = db
        .import_native_metadata_staged_checked(stages, || panic!("invalid budget before writes"))
        .unwrap_err();
    assert!(
        matches!(error, StateError::Invalid(reason) if reason == "native metadata retained byte limit exceeded")
    );
    assert_eq!(before, db.contention_snapshot());
}

#[test]
fn mixed_staging_checks_shared_paths_and_rolls_back_before_exact_retry() {
    let (db, app, original) = fixture();
    db.import_native_metadata(&app, vec![original.clone()])
        .unwrap();
    let original_root = native_metadata_logical_root(
        &original.instance_id,
        &original.revision,
        &original.logical_root,
    );
    let mut prior = db
        .get_file_state(&app.app_id, &original_root, &original.relative_path)
        .unwrap()
        .unwrap();
    prior.trust = noland_state_core::FileStateTrust::Trusted;
    prior.content_hash = Some("prior-trusted".into());
    db.upsert_file_state(&prior).unwrap();
    let before = db.capture_generation(&app.app_id).unwrap();
    let mut next = original.clone();
    next.revision = "new".into();
    next.logical_root = "staged-saves".into();
    next.stamp.file_id[1] += 1;
    let other_app = AppIdentity::new(AppId::steam(43), "Other fixture");
    let mut overlap = next.clone();
    overlap.app_id = other_app.app_id.to_string();
    overlap.stamp = original.stamp;
    let batches = |overlap| {
        vec![
            build_compact(&app, std::slice::from_ref(&next)),
            NativeMetadataImportBatch::Owned(NativeMetadataBatch {
                app: other_app.clone(),
                entries: vec![overlap],
            }),
        ]
    };
    let counters = db.contention_snapshot();
    let conflict = db
        .import_native_metadata_staged_checked(batches(overlap.clone()), || {
            panic!("conflict before write")
        })
        .unwrap_err();
    assert!(matches!(conflict, StateError::Invalid(_)));
    assert_eq!(
        db.contention_snapshot().writer_lock_acquisitions,
        counters.writer_lock_acquisitions
    );
    overlap.stamp = next.stamp;
    let rejected = db
        .import_native_metadata_staged_checked(batches(overlap.clone()), || {
            Err(StateError::UnsafePath("synthetic authority changed".into()))
        })
        .unwrap_err();
    assert!(
        matches!(rejected, StateError::UnsafePath(reason) if reason == "synthetic authority changed")
    );
    assert!(db.get_app(&other_app.app_id).unwrap().is_none());
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), before);
    assert_eq!(
        db.get_file_state(&app.app_id, &original_root, &original.relative_path)
            .unwrap()
            .unwrap()
            .content_hash
            .as_deref(),
        Some("prior-trusted")
    );
    assert_eq!(
        db.contention_snapshot().native_import_transactions,
        counters.native_import_transactions
    );
    db.import_native_metadata_staged_checked(batches(overlap), || Ok(()))
        .unwrap();
    let after = db.contention_snapshot();
    assert_eq!(
        after.native_import_transactions - counters.native_import_transactions,
        1
    );
    assert_eq!(
        after.native_global_invalidations - counters.native_global_invalidations,
        1
    );
    assert_eq!(
        after.native_entries_staged - counters.native_entries_staged,
        2
    );
    assert_eq!(
        after.native_compact_entries_staged - counters.native_compact_entries_staged,
        1
    );
    assert_eq!(
        after.native_compact_cross_checked_entries - counters.native_compact_cross_checked_entries,
        1
    );
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), before + 1);
    assert_eq!(db.capture_generation(&other_app.app_id).unwrap(), 1);
    for (app, entry) in [(&app, &original), (&app, &next), (&other_app, &next)] {
        assert_eq!(
            db.get_native_metadata_stamp(
                &app.app_id,
                &entry.instance_id,
                &entry.revision,
                &entry.logical_root,
                &entry.relative_path
            )
            .unwrap(),
            Some(entry.stamp)
        );
        let root =
            native_metadata_logical_root(&entry.instance_id, &entry.revision, &entry.logical_root);
        let state = db
            .get_file_state(&app.app_id, &root, &entry.relative_path)
            .unwrap()
            .unwrap();
        assert_eq!(
            state.trust,
            noland_state_core::FileStateTrust::VerifyRequired
        );
        assert!(state.content_hash.is_none() && state.inode.is_none() && state.mount_id.is_none());
    }
}

fn owned_batch(app: &AppIdentity, entries: Vec<NativeMetadataEntry>) -> NativeMetadataImportBatch {
    NativeMetadataImportBatch::Owned(NativeMetadataBatch {
        app: app.clone(),
        entries,
    })
}

#[test]
fn reconciliation_reuses_exact_revision_after_reopen_without_writes() {
    let (_, mut app, mut entry) = fixture();
    app.aliases = vec!["Fixture alias".into()];
    let mut enriched_app = app.clone();
    enriched_app.desktop_entry_id = Some("fixture.desktop".into());
    enriched_app.identity_confidence = 1.0;
    entry.logical_root = "saves-é".into();
    let mut second = entry.clone();
    second.path = r"C:\fixture\settings".into();
    second.logical_root = "settings".into();
    second.relative_path.clear();
    second.file_type = FileType::Directory;
    let mut history = entry.clone();
    history.revision = "prior-revision".into();
    let root = std::env::temp_dir().join(format!("native-reconcile-{}", uuid::Uuid::new_v4()));
    let path = root.join("state.db");
    let db = StateDb::open(&path).unwrap();
    db.import_native_metadata(&enriched_app, vec![history])
        .unwrap();
    db.import_native_metadata(&enriched_app, vec![entry.clone(), second.clone()])
        .unwrap();
    let generation = db.capture_generation(&app.app_id).unwrap();
    drop(db);

    let db = StateDb::open(&path).unwrap();
    let write_counters = || {
        let conn = db.lock().unwrap();
        // Detect TEMP table creation/drop even if no staging table remains.
        let temp_schema: i64 = conn
            .query_row("PRAGMA temp.schema_version", [], |r| r.get(0))
            .unwrap();
        (conn.total_changes(), temp_schema)
    };
    let before = write_counters();
    let batches = || vec![owned_batch(&app, vec![second.clone(), entry.clone()])];
    let error = db
        .reconcile_native_metadata_staged_checked(batches(), || {
            Err(StateError::UnsafePath("mock authority revoked".into()))
        })
        .unwrap_err();
    assert!(
        matches!(&error, StateError::UnsafePath(reason) if reason == "mock authority revoked"),
        "{error}"
    );
    let checked = std::cell::Cell::new(false);
    assert_eq!(
        db.reconcile_native_metadata_staged_checked(batches(), || {
            checked.set(true);
            Ok(())
        })
        .unwrap(),
        vec![true]
    );
    assert!(checked.get());
    assert_eq!(write_counters(), before);
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), generation);
    assert_eq!(db.contention_snapshot().native_import_transactions, 0);
    drop(db);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn reconciliation_imports_when_revision_or_required_links_do_not_match() {
    for (mutation, repaired) in [
        ("DELETE FROM native_metadata_v1", true),
        ("UPDATE native_metadata_v1 SET stamp=zeroblob(56)", true),
        ("PRAGMA ignore_check_constraints=ON; UPDATE native_metadata_v1 SET stamp=x'01'; PRAGMA ignore_check_constraints=OFF", true),
        ("UPDATE paths SET canonical_path='wrong-path'", true),
        ("UPDATE paths SET file_type='directory', size=0, mtime_ns=0", true),
        ("UPDATE paths SET content_hash='cached'", true),
        ("DELETE FROM path_associations", true),
        ("DELETE FROM file_state_index", true),
        ("UPDATE file_state_index SET logical_root='wrong-root'", true),
        ("UPDATE file_state_index SET mtime_ns=0", true),
        ("UPDATE file_state_index SET trust_state='TRUSTED'", true),
        ("UPDATE file_state_index SET last_hashed_at_ms=1", true),
        ("UPDATE file_state_index SET content_hash='cached'", true),
        ("UPDATE apps SET display_name='wrong name', aliases_json='{}'", true),
        ("PRAGMA foreign_keys=OFF; DELETE FROM apps; PRAGMA foreign_keys=ON", true),
        // An extra row with no matching file state still prevents exact reuse.
        ("INSERT INTO native_metadata_v1 SELECT app_id,instance_id,revision,logical_root,'extra',path_id,stamp FROM native_metadata_v1", false),
    ] {
        let (db, app, entry) = fixture();
        let batches = || vec![owned_batch(&app, vec![entry.clone()])];
        db.import_native_metadata(&app, vec![entry.clone()]).unwrap();
        db.lock().unwrap().execute_batch(mutation).unwrap();
        let before = db.capture_generation(&app.app_id).unwrap();
        assert_eq!(
            db.reconcile_native_metadata_staged_checked(batches(), || Ok(())).unwrap(),
            vec![false],
            "{mutation}"
        );
        assert_eq!(db.capture_generation(&app.app_id).unwrap(), before + 1, "{mutation}");
        assert_eq!(
            db.reconcile_native_metadata_staged_checked(batches(), || Ok(())).unwrap(),
            vec![repaired],
            "{mutation}"
        );
    }
}

#[test]
fn reconciliation_stages_only_misses_and_preserves_invalidation_and_rollback() {
    let (db, app, entry) = fixture();
    db.import_native_metadata(&app, vec![entry.clone()])
        .unwrap();
    let other = AppIdentity::new(AppId::steam(43), "Second fixture");
    let mut overlap = entry.clone();
    overlap.app_id = other.app_id.to_string();
    let batches = |overlap| {
        vec![
            build_compact(&other, &[overlap]),
            owned_batch(&app, vec![entry.clone()]),
        ]
    };
    let mut conflicting = overlap.clone();
    conflicting.stamp.changed_nanoseconds += 1;
    assert!(matches!(
        db.reconcile_native_metadata_staged_checked(batches(conflicting), || {
            panic!("conflict must fail before callback")
        }),
        Err(StateError::Invalid(_))
    ));

    // Give the hit app trusted history outside the eligible exact revision.
    let mut history = entry.clone();
    history.revision = "history".into();
    history.path = r"C:\fixture\old-save".into();
    db.import_native_metadata(&app, vec![history.clone()])
        .unwrap();
    trust_path(&db, &history.path);
    let before = db.capture_generation(&app.app_id).unwrap();
    let metrics = db.contention_snapshot();
    let rejected = db
        .reconcile_native_metadata_staged_checked(batches(overlap.clone()), || {
            Err(StateError::UnsafePath("mock late authority failure".into()))
        })
        .unwrap_err();
    assert!(
        matches!(rejected, StateError::UnsafePath(reason) if reason == "mock late authority failure")
    );
    assert!(db.get_app(&other.app_id).unwrap().is_none());
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), before);
    assert_eq!(path_trust(&db, &history.path).0, "TRUSTED");
    assert_eq!(
        db.contention_snapshot().native_import_transactions,
        metrics.native_import_transactions
    );

    assert_eq!(
        db.reconcile_native_metadata_staged_checked(batches(overlap), || Ok(()))
            .unwrap(),
        vec![false, true]
    );
    let after = db.contention_snapshot();
    assert_eq!(
        after.native_entries_staged - metrics.native_entries_staged,
        1
    );
    assert_eq!(
        after.native_global_invalidations - metrics.native_global_invalidations,
        1
    );
    assert_eq!(db.capture_generation(&app.app_id).unwrap(), before + 1);
    assert_eq!(db.capture_generation(&other.app_id).unwrap(), 1);
    assert_eq!(
        path_trust(&db, &history.path),
        ("VERIFY_REQUIRED".into(), None, None)
    );
}

#[test]
fn migration_is_additive_and_idempotent() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(crate::schema::MIGRATION_V1).unwrap();
    conn.execute("INSERT INTO apps(app_id,display_name,identity_confidence,created_at,updated_at) VALUES('old','Old',1,0,0)", []).unwrap();
    conn.execute_batch(crate::schema::MIGRATION_V8).unwrap();
    conn.execute_batch(crate::schema::MIGRATION_V8).unwrap();
    let name: String = conn
        .query_row(
            "SELECT display_name FROM apps WHERE app_id='old'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(name, "Old");
}
