// SPDX-License-Identifier: GPL-3.0-only
use super::*;

fn scope(id: &str) -> Value {
    json!({"version":1,"softwareId":id,"appId":"synthetic:app@installation",
        "roots":[{"id":"root","path":"synthetic fixture","identity":{"device":42,"fileId":[1,2]},"role":null,"allowedFiles":null}]})
}

fn sidecar_scope(tracking: &Value, source: &Value, label: &str) -> Value {
    json!({"version":1,"tracking":tracking,"kind":label,"revisionId":source["revisionId"],
        "snapshotIdentity":source["snapshotIdentity"],"name":source[label]["name"],"hash":source[label]["hash"]})
}

fn build_source(tracking: &Value, signer: &TrackingReconcileSigner<'_>) -> Result<Value> {
    let mut source = json!({"version":1,"revisionId":format!("bundle-revision-{}", "a".repeat(64)),
        "snapshotIdentity":"b".repeat(64), "trackingScopeHash":blake3::hash(&serde_json::to_vec(tracking)?).to_hex().as_str(),
        "index":{"name":"index-synthetic.json","hash":"c".repeat(64)},
        "manifest":{"name":"manifest-synthetic.json","hash":null}});
    source["index"]["grant"] = signer("bundle_index", &sidecar_scope(tracking, &source, "index"))?;
    // The manifest contains the index reference AND its signature, like Tracker.
    let manifest = json!({"kind":"quicksave_local_bundle_manifest","index":source["index"]});
    source["manifest"]["hash"] = json!(blake3::hash(&serde_json::to_vec(&manifest)?)
        .to_hex()
        .as_str());
    source["manifest"]["grant"] = signer(
        "bundle_manifest",
        &sidecar_scope(tracking, &source, "manifest"),
    )?;
    Ok(source)
}

#[test]
fn cold_batch_stages_exact_compatible_signatures_without_touching_live_slots() -> Result<()> {
    let document = WorkspaceDocument::default();
    let tracking = scope("fresh");
    let id = validate_tracking(&tracking)?;
    let vault = MemoryVault::default();
    let access = LegacySecretAccess(&vault);
    let mut build = |signer: &TrackingReconcileSigner<'_>| build_source(&tracking, signer);
    let (first, pending) = stage_bundle(&document, &access, id, &tracking, &mut build)?;
    assert_eq!(
        pending.len(),
        4,
        "three nonce slots plus a missing device key"
    );
    assert_eq!(vault.access_log()?["writes"], json!([]));
    for (account, value) in &pending {
        vault.seed(QUICKSAVE_VAULT_SERVICE, account, value)?;
    }
    let source = &first.bundle_index_source;
    let index = sidecar_scope(&tracking, source, "index");
    let manifest = sidecar_scope(&tracking, source, "manifest");
    for (kind, scope, signature) in [
        ("tracking", &tracking, &first.tracking_grant),
        ("bundle_index", &index, &source["index"]["grant"]),
        ("bundle_manifest", &manifest, &source["manifest"]["grant"]),
    ] {
        assert!(WorkspaceStore::verified_bound_payload(
            &access, &document, kind, scope, signature
        )?
        .is_some());
    }
    let (retry, pending) = stage_bundle(&document, &access, id, &tracking, &mut build)?;
    assert!(pending.is_empty());
    assert_eq!(retry.tracking_grant, first.tracking_grant);
    assert_eq!(retry.bundle_index_source, first.bundle_index_source);

    let mut changed = tracking.clone();
    changed["roots"][0]["path"] = json!("different");
    let never = &mut |_: &TrackingReconcileSigner<'_>| -> Result<Value> {
        panic!("admission must fail before builder")
    };
    assert!(stage_bundle(&document, &access, id, &changed, never).is_err());
    let mut occupied = document.clone();
    occupied
        .software
        .push(StateSoftware::new(id.into(), "Synthetic".into()));
    assert!(stage_bundle(&occupied, &access, id, &tracking, never).is_err());
    vault.seed(
        QUICKSAVE_VAULT_SERVICE,
        &authority_account("bundle_manifest", &tracking)?,
        r#"{"version":1,"active":false}"#,
    )?;
    assert!(stage_bundle(&document, &access, id, &tracking, never).is_err());
    assert_eq!(vault.access_log()?["writes"], json!([]));
    assert!(WorkspaceStore::verified_bound_payload(
        &access,
        &document,
        "tracking",
        &tracking,
        &first.tracking_grant
    )?
    .is_some());
    Ok(())
}

#[test]
fn cold_batch_rejects_incomplete_mismatched_or_oversized_staging_before_commit() -> Result<()> {
    let document = WorkspaceDocument::default();
    let tracking = scope("fresh");
    let vault = MemoryVault::default();
    let access = LegacySecretAccess(&vault);
    let run = |build: &mut TrackingReconcileBuilder<'_>| {
        stage_bundle(&document, &access, "fresh", &tracking, build)
    };
    assert!(run(&mut |_| Ok(json!({}))).is_err());
    assert!(run(&mut |signer| {
        let mut source = build_source(&tracking, signer)?;
        source["manifest"]["hash"] = json!("0".repeat(64));
        Ok(source)
    })
    .is_err());
    assert!(run(&mut |signer| {
        let mut source = build_source(&tracking, signer)?;
        source["extra"] = json!("x".repeat(512 * 1024));
        Ok(source)
    })
    .is_err());
    assert!(run(&mut |signer| signer("tracking", &tracking)).is_err());
    assert!(run(&mut |signer| {
        let _ = build_source(&tracking, &|kind, sidecar| {
            let mut sidecar = sidecar.clone();
            if kind == "bundle_manifest" {
                sidecar["snapshotIdentity"] = json!("0".repeat(64));
            }
            signer(kind, &sidecar)
        })?;
        unreachable!("mixed revisions must be rejected")
    })
    .is_err());
    assert_eq!(vault.access_log()?["writes"], json!([]));
    Ok(())
}

#[cfg(any(unix, windows))]
fn workspace(vault: Arc<dyn CredentialVault>) -> Result<(tempfile::TempDir, WorkspaceStore)> {
    let temporary = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let store =
        WorkspaceStore::open_with_vault(&temporary.path().join("workspace"), vault.clone())?;
    {
        let locked = store.inner.file.lock()?;
        secret_store::LockedSecretAccess::initialize(
            &locked,
            vault.as_ref(),
            store.encrypted_workspace_binding()?,
            crate::encrypted_vault::VaultContents {
                entries: BTreeMap::from([(DEVICE_KEY_ACCOUNT.into(), "d0".repeat(32))]),
            },
        )?;
    }
    Ok((temporary, store))
}

#[cfg(any(unix, windows))]
#[test]
#[cfg_attr(
    windows,
    ignore = "native Windows state fixture requires volume flush permission"
)]
fn cold_batch_replaces_once_with_readback_and_uses_two_anchor_reads_for_batch_verify() -> Result<()>
{
    let vault = Arc::new(MemoryVault::default());
    let (_temp, store) = workspace(vault.clone())?;
    let counters = || {
        (
            state_file::TEST_READS.with(std::cell::Cell::get),
            state_file::TEST_REPLACES.with(std::cell::Cell::get),
        )
    };
    let serial = scope("serial");
    let (serial_reads, serial_replaces) = counters();
    store.issue_grant("tracking", &serial)?;
    build_source(&serial, &|kind, scope| store.issue_grant(kind, scope))?;
    let (reads, replaces) = counters();
    assert_eq!(replaces - serial_replaces, 3);
    let tracking = scope("batched");
    let calls = vault.access_log()?;
    let before = store.document()?;
    assert!(store
        .issue_new_tracking_bundle_grants(&tracking, &mut |signer| {
            let _ = build_source(&tracking, signer)?;
            bail!("synthetic staging or flush error")
        })
        .is_err());
    assert_eq!(store.document()?, before);
    assert_eq!(counters().1, replaces);
    assert_eq!(vault.access_log()?["writes"], calls["writes"]);
    let calls = vault.access_log()?;
    let (reads_before, replaces_before) = counters();
    let grants = store
        .issue_new_tracking_bundle_grants(&tracking, &mut |signer| build_source(&tracking, signer))?
        .unwrap();
    let after = vault.access_log()?;
    let (reads_after, replaces_after) = counters();
    assert_eq!(replaces_after - replaces_before, 1);
    assert_eq!(
        reads_after - reads_before,
        3,
        "initial lock read, pre-replace comparison, exact readback"
    );
    assert!(reads - serial_reads > reads_after - reads_before);
    assert_eq!(
        after["writes"].as_array().unwrap().len() - calls["writes"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        after["reads"].as_array().unwrap().len() - calls["reads"].as_array().unwrap().len(),
        3
    );
    assert!(store.document()?.software.is_empty());
    let source = &grants.bundle_index_source;
    let index = sidecar_scope(&tracking, source, "index");
    let manifest = sidecar_scope(&tracking, source, "manifest");
    let checks = [
        ("tracking", &tracking, &grants.tracking_grant),
        ("bundle_index", &index, &source["index"]["grant"]),
        ("bundle_manifest", &manifest, &source["manifest"]["grant"]),
    ];
    let (reads, replaces) = counters();
    assert_eq!(store.verify_grant_batch(&checks)?, [true; 3]);
    assert_eq!(counters(), (reads + 1, replaces));
    let after_verify = vault.access_log()?;
    assert_eq!(
        after_verify["reads"].as_array().unwrap().len() - after["reads"].as_array().unwrap().len(),
        2
    );
    assert_eq!(after_verify["writes"], after["writes"]);
    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
#[cfg_attr(
    windows,
    ignore = "native Windows state fixture requires volume flush permission"
)]
fn cold_batch_reopens_at_both_sides_of_anchor_commit() -> Result<()> {
    #[derive(Default)]
    struct InterruptVault {
        inner: MemoryVault,
        mode: std::sync::atomic::AtomicU8,
    }
    impl CredentialVault for InterruptVault {
        fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
            self.inner.read(service, account)
        }
        fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
            let mode = self.mode.load(std::sync::atomic::Ordering::SeqCst);
            ensure!(mode != 1, "synthetic pre-anchor commit interruption");
            self.inner.write(service, account, value)?;
            ensure!(mode != 2, "synthetic post-anchor commit interruption");
            Ok(())
        }
        fn delete(&self, service: &str, account: &str) -> Result<()> {
            self.inner.delete(service, account)
        }
    }
    for mode in [1, 2] {
        let vault = Arc::new(InterruptVault::default());
        let (temp, store) = workspace(vault.clone())?;
        let tracking = scope("interrupted");
        let mut staged_source = Value::Null;
        vault.mode.store(mode, std::sync::atomic::Ordering::SeqCst);
        assert!(store
            .issue_new_tracking_bundle_grants(&tracking, &mut |signer| {
                staged_source = build_source(&tracking, signer)?;
                Ok(staged_source.clone())
            })
            .is_err());
        assert!(!staged_source.is_null());
        drop(store);
        vault.mode.store(0, std::sync::atomic::Ordering::SeqCst);
        let store = WorkspaceStore::open_with_vault(&temp.path().join("workspace"), vault.clone())?;
        let index = sidecar_scope(&tracking, &staged_source, "index");
        let manifest = sidecar_scope(&tracking, &staged_source, "manifest");
        let checks = [
            ("bundle_index", &index, &staged_source["index"]["grant"]),
            (
                "bundle_manifest",
                &manifest,
                &staged_source["manifest"]["grant"],
            ),
        ];
        assert_eq!(store.verify_grant_batch(&checks)?, [mode == 2; 2]);
        let previous = store.document()?;
        let writes = state_file::TEST_REPLACES.with(std::cell::Cell::get);
        let retry = store
            .issue_new_tracking_bundle_grants(&tracking, &mut |signer| {
                build_source(&tracking, signer)
            })?
            .unwrap();
        assert_eq!(
            state_file::TEST_REPLACES.with(std::cell::Cell::get) - writes,
            usize::from(mode == 1)
        );
        assert_eq!(retry.bundle_index_source == staged_source, mode == 2);
        assert_eq!(store.document()?.generation, previous.generation);
        assert_eq!(store.verify_grant_batch(&checks)?, [mode == 2; 2]);
        assert!(store.verify_grant("tracking", &tracking, &retry.tracking_grant)?);
        store.revoke_grant("bundle_index", &tracking)?;
        assert!(store
            .issue_new_tracking_bundle_grants(&tracking, &mut |_| panic!(
                "revoked batch must not build"
            ))
            .is_err());
        assert_eq!(store.verify_grant_batch(&checks)?, [false, mode == 2]);
    }
    Ok(())
}
