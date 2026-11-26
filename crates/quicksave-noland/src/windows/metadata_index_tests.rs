// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::sync::atomic::AtomicUsize;

struct Owner {
    scope: NativeIndexScope,
    nodes: Vec<FrozenCaptureNode>,
    revoked: AtomicBool,
    verify_calls: AtomicUsize,
    requests: Mutex<Vec<(usize, usize)>>,
}
impl NativeIndexOwner for Owner {
    fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value> {
        self.verify_current(scope)?;
        Ok(json!({}))
    }
    fn verify_current(&self, scope: &NativeIndexScope) -> Result<()> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        ensure!(
            scope == &self.scope && !self.revoked.load(Ordering::SeqCst),
            "revoked fixture"
        );
        Ok(())
    }
    fn protected_file_ids(&self) -> Result<Vec<NativeId>> {
        Ok(vec![])
    }
    fn node_page(
        &self,
        scope: &NativeIndexScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FrozenCaptureNode>> {
        ensure!(scope == &self.scope, "typed page scope changed");
        self.requests.lock().unwrap().push((offset, limit));
        Ok(self
            .nodes
            .iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }
}
struct Fixture {
    _temp: tempfile::TempDir,
    roots: Vec<Arc<BoundRoot>>,
    owner: Owner,
    app: AppIdentity,
}
impl Fixture {
    fn new(count: usize) -> Self {
        Self::with_parent(count, "")
    }

    fn with_parent(count: usize, parent: &str) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::create_dir_all(path.join(parent)).unwrap();
        let handle = SafeRoot::open(&path).unwrap();
        let app = AppIdentity::new(AppId::steam(42), "Synthetic metadata only");
        let logical = logical_token(&app.app_id.0, "save");
        let mut nodes = vec![];
        for i in 0..count {
            let name = if parent.is_empty() {
                format!("save-{i}.dat")
            } else {
                format!("{parent}/save-{i}.dat")
            };
            std::fs::write(path.join(&name), b"fixture").unwrap();
            let (_, stamp) = handle.read_file(&name).unwrap();
            nodes.push(FrozenCaptureNode {
                id: file_id(&logical, &name),
                root_id: "save".into(),
                logical_root: logical.clone(),
                path: name,
                kind: "file".into(),
                size: stamp.size,
                stamp,
                link_target_hash: None,
            });
        }
        let roots = vec![Arc::new(BoundRoot {
            spec: RootSpec {
                id: "save".into(),
                logical,
                path,
                identity: handle.identity().unwrap(),
                allowed_files: None,
                role: NativeRootRole::Manual,
            },
            handle,
            scope: ScopeIds::default(),
        })];
        let scope = NativeIndexScope {
            software_id: "synthetic".into(),
            app_id: app.app_id.0.clone(),
            instance_id: "installation-a".into(),
            revision_id: "revision-a".into(),
            snapshot_identity: "synthetic-snapshot".into(),
            tracking_scope_hash: "synthetic-scope".into(),
            node_count: count,
        };
        Self {
            _temp: temp,
            roots,
            owner: Owner {
                scope,
                nodes,
                revoked: AtomicBool::new(false),
                verify_calls: AtomicUsize::new(0),
                requests: Mutex::new(vec![]),
            },
            app,
        }
    }
    fn entries(&self) -> Result<Vec<NativeMetadataEntry>> {
        collect_entries(&self.owner.scope, &self.roots, &self.owner, &[])
    }
}

#[test]
fn native_frozen_pages_import_to_in_memory_db_without_engine_elevation() {
    let fixture = Fixture::new(257);
    let entries = fixture.entries().unwrap();
    assert_eq!(
        *fixture.owner.requests.lock().unwrap(),
        vec![(0, 256), (256, 1), (257, 1)]
    );
    assert_eq!(
        fixture.owner.verify_calls.load(Ordering::SeqCst),
        1,
        "typed pages must defer full owner authority to final admission"
    );
    let expected = entries[0].stamp.clone();
    let db = StateDb::open_in_memory().unwrap();
    db.import_native_metadata_checked(&fixture.app, entries, || Ok(()))
        .unwrap();
    let actual = db
        .get_native_metadata_stamp(
            &fixture.app.app_id,
            "installation-a",
            "revision-a",
            &fixture.roots[0].spec.logical,
            "save-0.dat",
        )
        .unwrap()
        .unwrap();
    assert_eq!(actual, expected);
    let root = noland_state_db::native_metadata_logical_root(
        "installation-a",
        "revision-a",
        &fixture.roots[0].spec.logical,
    );
    let state = db
        .get_file_state(&fixture.app.app_id, &root, "save-0.dat")
        .unwrap()
        .unwrap();
    assert!(state.content_hash.is_none());
}
fn assert_reason(cause: anyhow::Error, expected: &'static str) {
    let error = NativeIndexImportFailure {
        stage: "source_import_read_frozen_page",
        cause,
    };
    assert_eq!(error.reason(), Some(expected));
}

#[test]
fn sibling_collection_preserves_frozen_order_and_rejects_replacement() -> Result<()> {
    let mut fixture = Fixture::with_parent(3, "nested/saves");
    let root = &fixture.roots[0];
    std::fs::create_dir(root.spec.path.join("another"))?;
    let middle = &mut fixture.owner.nodes[1];
    let moved = "another/save.dat";
    std::fs::rename(
        root.spec.path.join(&middle.path),
        root.spec.path.join(moved),
    )?;
    middle.path = moved.into();
    middle.id = file_id(&root.spec.logical, moved);
    middle.stamp = root.handle.file_metadata(moved)?;
    // Native lookup can group the siblings, but the fingerprint must still
    // see the same interleaved, non-lexical frozen order.
    fixture.owner.nodes.swap(0, 2);
    let rows = fixture.entries()?;
    for (row, node) in rows.iter().zip(&fixture.owner.nodes) {
        assert_eq!(row.relative_path, node.path);
        assert_eq!(row.stamp.file_id, node.stamp.file_id);
    }
    let scope = &fixture.owner.scope;
    let record = json!({"sourceIdentity": fixture.app});
    assert_eq!(
        index_fingerprint(scope, &record, &rows)?,
        index_fingerprint(scope, &record, &fixture.entries()?)?
    );

    let path = &fixture.roots[0].spec.path;
    let replaced = path.join(&fixture.owner.nodes[1].path);
    std::fs::rename(&replaced, path.join("retained-old-file"))?;
    std::fs::write(replaced, b"fixture")?; // Same size; the old file ID is still live.
    assert_reason(fixture.entries().unwrap_err(), "stamp_changed");
    Ok(())
}

fn read_observations(
    fixture: &Fixture,
) -> Result<Vec<(quicksave_tracking::RootIdentity, WindowsNativeMetadata)>> {
    let root = &fixture.roots[0];
    root.handle
        .with_windows_target_metadata(&root.spec.identity, |inspect| {
            fixture
                .owner
                .nodes
                .iter()
                .map(|node| {
                    let native = inspect(&node.path, EntryKind::File)?;
                    let identity = quicksave_tracking::RootIdentity {
                        device: native.stamp.device,
                        file_id: native.stamp.file_id,
                    };
                    Ok((identity, native))
                })
                .collect()
        })
}

fn typed_observations<'a>(
    fixture: &'a Fixture,
    observations: &'a [(quicksave_tracking::RootIdentity, WindowsNativeMetadata)],
) -> Vec<NativeMetadataNode<'a>> {
    fixture
        .owner
        .nodes
        .iter()
        .zip(observations)
        .map(|(node, (identity, native))| NativeMetadataNode {
            id: &node.id,
            root_id: &node.root_id,
            path: &node.path,
            kind: NativeMetadataNodeKind::File,
            size: node.size,
            stamp: &node.stamp,
            metadata: NativeNodeMetadata::Windows {
                identity,
                kind: NativeMetadataNodeKind::File,
                size: native.stamp.size,
                creation_time: native.creation_time,
                last_access_time: native.last_access_time,
                last_write_time: native.last_write_time,
                change_time: native.change_time,
                attributes: native.attributes,
                link_count: native.link_count,
                reparse_tag: native.reparse_tag,
            },
            link_target_hash: None,
        })
        .collect()
}

fn observed_entries(
    fixture: &Fixture,
    nodes: &[NativeMetadataNode<'_>],
    protected: &[NativeId],
) -> Result<CollectedIndex> {
    let scope = &fixture.owner.scope;
    collect_observed_entries(
        scope,
        &json!({"sourceIdentity":fixture.app}),
        &fixture.roots,
        protected,
        |offset, limit| {
            let next = (offset + limit).min(nodes.len());
            Ok(NativeMetadataNodePage {
                nodes: nodes[offset..next].to_vec(),
                offset,
                next_offset: (next < nodes.len()).then_some(next),
                node_count: nodes.len(),
                revision_id: &scope.revision_id,
                metadata_identity: &scope.snapshot_identity,
            })
        },
    )
}

#[test]
fn observed_rows_preserve_fingerprint_without_reopening_removed_nodes() -> Result<()> {
    let mut fixture = Fixture::with_parent(PAGE + 1, "nested/saves");
    fixture.owner.nodes.swap(0, PAGE);
    let observations = read_observations(&fixture)?;
    let targeted = fixture.entries()?;
    fixture.owner.requests.lock().unwrap().clear();
    std::fs::remove_file(
        fixture.roots[0]
            .spec
            .path
            .join(&fixture.owner.nodes[0].path),
    )?;

    // Exercise the private observed-row path, not proof issuance. The retained
    // rows describe the observation even though a second targeted open fails.
    let collected = observed_entries(&fixture, &typed_observations(&fixture, &observations), &[])?;
    assert!(fixture.owner.requests.lock().unwrap().is_empty());
    assert_eq!(fixture.owner.verify_calls.load(Ordering::SeqCst), 1);
    let scope = &fixture.owner.scope;
    let record = json!({"sourceIdentity":fixture.app});
    assert_eq!(
        collected.fingerprint,
        index_fingerprint(scope, &record, &targeted)?
    );
    let work = collected.fresh_work.unwrap();
    assert_eq!(work.pages, 3); // Two data pages plus the exact terminal page.
    assert_eq!(work.projected_rows, (PAGE + 1) as u64);
    assert_eq!(
        work.path_text_bytes,
        targeted
            .iter()
            .map(|row| (row.path.len() + row.relative_path.len()) as u64)
            .sum::<u64>()
    );
    assert_eq!(
        work.row_scope_bytes_elided,
        targeted
            .iter()
            .map(|row| {
                (row.app_id.len()
                    + row.instance_id.len()
                    + row.revision.len()
                    + row.logical_root.len()) as u64
            })
            .sum::<u64>()
    );
    let mut original_bytes = 0;
    for (row, (path, kind, stamp)) in targeted.iter().zip(collected.batch.observations()) {
        assert_eq!(
            (row.path.as_str(), row.file_type.as_str(), row.stamp),
            (path, kind, stamp)
        );
        charge_prepared_row(
            &mut original_bytes,
            &row.path,
            &row.relative_path,
            &row.app_id,
            &row.instance_id,
            &row.revision,
            &row.logical_root,
        )?;
    }
    assert_eq!(collected.batch.entry_count(), targeted.len());
    assert_eq!(collected.bytes, original_bytes);
    let db = StateDb::open_in_memory().map_err(source_error)?;
    import_checked(&db, vec![collected.batch], false, || Ok(()))?;
    assert_eq!(
        db.contention_snapshot().native_compact_entries_staged,
        (PAGE + 1) as u64
    );
    assert_eq!(
        db.contention_snapshot()
            .native_compact_cross_checked_entries,
        0
    );
    assert_reason(fixture.entries().unwrap_err(), "native_missing");
    Ok(())
}

#[test]
fn observed_rows_reject_inconsistent_stamps_links_reparse_and_aliases() -> Result<()> {
    let fixture = Fixture::new(2);
    let observations = read_observations(&fixture)?;
    let original = typed_observations(&fixture, &observations);
    let native = &observations[0].1;
    for (modified, changed, attributes, link_count, reparse_tag, kind, reason) in [
        (
            1,
            0,
            native.attributes,
            1,
            0,
            NativeMetadataNodeKind::File,
            "stamp_changed",
        ),
        (
            0,
            1,
            native.attributes,
            1,
            0,
            NativeMetadataNodeKind::File,
            "stamp_changed",
        ),
        (
            0,
            0,
            native.attributes,
            2,
            0,
            NativeMetadataNodeKind::File,
            "hard_link",
        ),
        (
            0,
            0,
            native.attributes,
            1,
            0xa000000c,
            NativeMetadataNodeKind::File,
            "native_entry_rejected",
        ),
        (
            0,
            0,
            native.attributes | 0x400,
            1,
            0,
            NativeMetadataNodeKind::File,
            "native_entry_rejected",
        ),
        (
            0,
            0,
            native.attributes | 0x10,
            1,
            0,
            NativeMetadataNodeKind::Directory,
            "native_entry_rejected",
        ),
    ] {
        let mut rows = original.clone();
        rows[0].metadata = NativeNodeMetadata::Windows {
            identity: &observations[0].0,
            kind,
            size: native.stamp.size,
            creation_time: native.creation_time,
            last_access_time: native.last_access_time,
            last_write_time: native.last_write_time + modified,
            change_time: native.change_time + changed,
            attributes,
            link_count,
            reparse_tag,
        };
        assert_reason(observed_entries(&fixture, &rows, &[]).unwrap_err(), reason);
    }

    let mut rows = original.clone();
    let mut wrong_id = observations[0].0.clone();
    wrong_id.file_id[1] ^= 1;
    let NativeNodeMetadata::Windows {
        ref mut identity, ..
    } = rows[0].metadata
    else {
        unreachable!();
    };
    *identity = &wrong_id;
    assert_reason(
        observed_entries(&fixture, &rows, &[]).unwrap_err(),
        "stamp_changed",
    );
    assert_reason(
        observed_entries(
            &fixture,
            &original,
            &[(native.stamp.device, native.stamp.file_id)],
        )
        .unwrap_err(),
        "protected_identity",
    );

    let mut rows = original.clone();
    rows[1].metadata = rows[0].metadata;
    rows[1].stamp = rows[0].stamp;
    rows[1].size = rows[0].size;
    assert_reason(
        observed_entries(&fixture, &rows, &[]).unwrap_err(),
        "duplicate_or_alias",
    );
    let case_alias = original[0].path.to_uppercase();
    let alias_id = file_id(&fixture.roots[0].spec.logical, &case_alias);
    rows[1] = NativeMetadataNode {
        id: &alias_id,
        path: &case_alias,
        ..original[1]
    };
    assert_reason(
        observed_entries(&fixture, &rows, &[]).unwrap_err(),
        "duplicate_or_alias",
    );
    Ok(())
}

#[test]
fn observed_pages_reject_a_different_scope_or_disallowed_leaf() -> Result<()> {
    let mut fixture = Fixture::new(1);
    Arc::get_mut(&mut fixture.roots[0])
        .unwrap()
        .spec
        .allowed_files = Some(BTreeSet::from(["other.dat".into()]));
    let observations = read_observations(&fixture)?;
    let nodes = typed_observations(&fixture, &observations);
    assert_reason(
        observed_entries(&fixture, &nodes, &[]).unwrap_err(),
        "leaf_scope_changed",
    );
    let scope = &fixture.owner.scope;
    let error = collect_observed_entries(
        scope,
        &json!({"sourceIdentity":fixture.app}),
        &fixture.roots,
        &[],
        |offset, _| {
            Ok(NativeMetadataNodePage {
                nodes: nodes.clone(),
                offset,
                next_offset: None,
                node_count: 1,
                revision_id: &scope.revision_id,
                metadata_identity: "other-snapshot",
            })
        },
    )
    .unwrap_err();
    assert_reason(error, "page_changed");
    Ok(())
}

#[test]
fn rejects_short_and_trailing_pages() {
    let mut fixture = Fixture::new(1);
    fixture.owner.scope.node_count = 2;
    assert_reason(fixture.entries().unwrap_err(), "page_changed");
    fixture.owner.scope.node_count = 0;
    assert_reason(fixture.entries().unwrap_err(), "page_changed");
}
#[test]
fn rejects_changed_stamps_duplicates_protected_ids_and_revocation() {
    let mut fixture = Fixture::new(2);
    fixture.owner.nodes[1] = fixture.owner.nodes[0].clone();
    assert_reason(fixture.entries().unwrap_err(), "duplicate_or_alias");
    fixture.owner.scope.node_count = 1;
    fixture.owner.nodes.truncate(1);
    let stamp = &fixture.owner.nodes[0].stamp;
    let protected = collect_entries(
        &fixture.owner.scope,
        &fixture.roots,
        &fixture.owner,
        &[(stamp.device, stamp.file_id)],
    )
    .unwrap_err();
    assert_reason(protected, "protected_identity");
    fixture.owner.nodes[0].stamp.file_id[1] ^= 1;
    assert_reason(fixture.entries().unwrap_err(), "stamp_changed");
    fixture.owner.revoked.store(true, Ordering::SeqCst);
    assert!(fixture.entries().is_err());
}
#[test]
fn rejects_leaf_scope_widening_and_hard_link_aliases() {
    let mut fixture = Fixture::new(1);
    Arc::get_mut(&mut fixture.roots[0])
        .unwrap()
        .spec
        .allowed_files = Some(BTreeSet::from(["other.dat".into()]));
    assert_reason(fixture.entries().unwrap_err(), "leaf_scope_changed");
    Arc::get_mut(&mut fixture.roots[0])
        .unwrap()
        .spec
        .allowed_files = None;
    std::fs::hard_link(
        fixture.roots[0].spec.path.join("save-0.dat"),
        fixture.roots[0].spec.path.join("alias.dat"),
    )
    .unwrap();
    assert_reason(fixture.entries().unwrap_err(), "hard_link");
}
#[test]
fn verifies_only_exact_frozen_targets_and_checks_directory_stamps() -> Result<()> {
    let mut fixture = Fixture::new(1);
    let root = &mut Arc::get_mut(&mut fixture.roots[0]).unwrap();
    let unrelated = root.spec.path.join("unrelated");
    std::fs::create_dir(&unrelated)?;
    std::fs::write(unrelated.join("not-approved~.dat"), b"untouched")?;
    let child = root.spec.path.join("frozen");
    std::fs::create_dir(&child)?;
    let stamp = root
        .handle
        .with_windows_target_metadata(&root.spec.identity, |inspect| {
            Ok(inspect("frozen", EntryKind::Directory)?.stamp)
        })?;
    let directory = FrozenCaptureNode {
        id: file_id(&root.spec.logical, "frozen"),
        root_id: root.spec.id.clone(),
        logical_root: root.spec.logical.clone(),
        path: "frozen".into(),
        kind: "directory".into(),
        size: 0,
        stamp: stamp.clone(),
        link_target_hash: None,
    };
    root.spec.allowed_files = Some(BTreeSet::from(["save-0.dat".into()]));
    assert_eq!(fixture.entries()?.len(), 1);
    fixture.owner.scope.node_count = 2;
    fixture.owner.nodes.push(directory);
    assert!(
        fixture.entries().is_err(),
        "an exact leaf scope cannot gain a directory"
    );
    Arc::get_mut(&mut fixture.roots[0])
        .unwrap()
        .spec
        .allowed_files = None;
    let entries = fixture.entries()?;
    assert_eq!(entries[1].file_type, FileType::Directory);
    assert_eq!(entries[1].stamp.file_id, stamp.file_id);
    fixture.owner.nodes[1].size = 1;
    assert_reason(fixture.entries().unwrap_err(), "stamp_changed");
    fixture.owner.nodes[1].size = 0;
    fixture.owner.nodes[1].stamp.changed_nanoseconds ^= 100;
    assert_reason(fixture.entries().unwrap_err(), "stamp_changed");
    fixture.owner.nodes[1].stamp = stamp;
    fixture.owner.nodes[1].kind = "symlink".into();
    assert_reason(fixture.entries().unwrap_err(), "native_entry_rejected");
    fixture.owner.nodes[1].kind = "directory".into();
    std::fs::remove_dir(child)?;
    assert_reason(fixture.entries().unwrap_err(), "native_missing");
    Ok(())
}

#[test]
fn bounds_and_windows_aliases_fail_closed() {
    let mut used = MAX_BYTES - 1;
    assert_reason(
        charge(&"large", &mut used, MAX_BYTES).unwrap_err(),
        "memory_bound",
    );
    for path in [
        "../escape",
        "C:/escape",
        "save:stream",
        "CON.txt",
        "COM¹.txt",
        "SAVE~1",
        "save.",
        "a\\b",
        "/root",
    ] {
        assert!(safe_relative(path).is_err(), "{path}");
    }
    safe_relative("normal/save.dat").unwrap();
    let mut fixture = Fixture::new(0);
    fixture.owner.scope.node_count = MAX_NODES + 1;
    assert_reason(fixture.entries().unwrap_err(), "memory_bound");
    assert!(fixture.owner.requests.lock().unwrap().is_empty());
}
#[test]
fn native_reason_uses_typed_io_not_error_text() {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_REPARSE_POINT_ENCOUNTERED};
    for (code, reason) in [
        (ERROR_ACCESS_DENIED, "native_permission"),
        (ERROR_REPARSE_POINT_ENCOUNTERED, "native_entry_rejected"),
    ] {
        let cause = anyhow::Error::new(std::io::Error::from_raw_os_error(code as i32))
            .context(r"C:\fixture\private-name.dat");
        let error = NativeIndexImportFailure {
            stage: "source_import_read_frozen_page",
            cause: categorize_native_failure(cause, CollectionReason::NativeLookupFailed),
        };
        assert_eq!(error.reason(), Some(reason));
        assert!(!error.to_string().contains("private-name.dat"));
    }
    let cause = anyhow::anyhow!("Access is denied: synthetic private name");
    assert_reason(
        categorize_native_failure(cause, CollectionReason::NativeLookupFailed),
        "native_lookup_failed",
    );
}

#[test]
fn precommit_revocation_rolls_back_and_high_ids_round_trip() {
    let fixture = Fixture::new(1);
    let mut entries = fixture.entries().unwrap();
    // DB encoding, not a claim these synthetic IDs came from the filesystem.
    entries[0].stamp.volume = u64::MAX;
    entries[0].stamp.file_id = [u64::MAX, 0x8000_0000_0000_0001];
    let expected = entries[0].stamp.clone();
    let db = StateDb::open_in_memory().unwrap();
    assert!(db
        .import_native_metadata_checked(&fixture.app, entries.clone(), || {
            Err(StateError::UnsafePath("fixture revoked".into()))
        })
        .is_err());
    assert!(db
        .get_native_metadata_stamp(
            &fixture.app.app_id,
            "installation-a",
            "revision-a",
            &fixture.roots[0].spec.logical,
            "save-0.dat"
        )
        .unwrap()
        .is_none());
    db.import_native_metadata_checked(&fixture.app, entries.clone(), || Ok(()))
        .unwrap();
    entries[0].instance_id = "installation-b".into();
    entries[0].stamp.file_id[1] += 1;
    db.import_native_metadata(&fixture.app, entries).unwrap();
    assert_eq!(
        db.get_native_metadata_stamp(
            &fixture.app.app_id,
            "installation-a",
            "revision-a",
            &fixture.roots[0].spec.logical,
            "save-0.dat"
        )
        .unwrap()
        .unwrap(),
        expected
    );
    assert_ne!(
        db.get_native_metadata_stamp(
            &fixture.app.app_id,
            "installation-b",
            "revision-a",
            &fixture.roots[0].spec.logical,
            "save-0.dat"
        )
        .unwrap()
        .unwrap(),
        expected
    );
}
