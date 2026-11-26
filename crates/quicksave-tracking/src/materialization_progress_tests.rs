// SPDX-License-Identifier: GPL-3.0-only
//! Native temporary-directory fixtures; no worker, live apps, vault, or elevation.
use super::*;
use std::{cell::RefCell, fs};

#[derive(Default)]
struct Store(Mutex<BTreeMap<String, Value>>, AtomicBool);

impl TrackingStore for Store {
    fn load_records(&self) -> Result<Vec<Value>> {
        Ok(self.0.lock().unwrap().values().cloned().collect())
    }
    fn save_record(&self, record: &Value) -> Result<()> {
        ensure!(
            !self.1.load(Ordering::Acquire),
            "isolated record write failure"
        );
        self.0
            .lock()
            .unwrap()
            .insert(record["id"].as_str().unwrap().into(), record.clone());
        Ok(())
    }
    fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
        // Test-only authenticator bound to the exact scope; never an ambient vault.
        Ok(json!({"testProof": bundle::digest(&json!([kind, scope]))?}))
    }
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        Ok(grant == &self.issue_grant(kind, scope)?)
    }
    fn revoke_grant(&self, _: &str, _: &Value) -> Result<()> {
        bail!("unused fixture revocation")
    }
    fn provider_writable(&self, _: &str) -> Result<bool> {
        Ok(false)
    }
}

fn identity(path: &Path) -> Value {
    let id = quicksave_platform::SafeRoot::open(path)
        .unwrap()
        .identity()
        .unwrap();
    if cfg!(windows) {
        let bytes: Vec<_> = id
            .file_id
            .iter()
            .flat_map(|part| part.to_le_bytes())
            .collect();
        json!({"platform":"windows", "volume_serial":id.device, "file_id":bytes, "kind":"directory"})
    } else {
        json!({"platform":"unix", "device":id.device, "inode":id.file_id[0], "kind":"directory"})
    }
}

fn authority(store: &Store, base: &Path, candidates: &[Value]) -> Value {
    let scope = json!({
        "version":1, "policyId":"isolated-progress", "rolePolicyVersion":1,
        "source":"verified_native_discovery", "enabled":true,
        "baseDirectories":[{
            "id":"fixture-base", "path":base,
            "identity":quicksave_platform::SafeRoot::open(base).unwrap().identity().unwrap(),
            "allowedRoles":["installation"], "ownershipRules":["native_installation_handle"]
        }],
        "appIdentityPolicy":{
            "allowedAppIds":[], "allowNewVerifiedApps":true,
            "allowedEvidenceKinds":["native_installation_handle"],
            "allowNativeInstallationOnly":false
        }, "excludedPaths":[], "providerId":null
    });
    let discovery = json!({"version":1,"source":"verified_native_discovery",
        "policyHash":bundle::digest(&scope).unwrap(),
        "candidatesHash":bundle::digest(&json!(candidates)).unwrap()});
    json!({"policyScope":scope,"policyGrant":store.issue_grant("app_tracking_policy", &scope).unwrap(),
        "discoveryScope":discovery,"discoveryGrant":store.issue_grant("bundle_discovery", &discovery).unwrap()})
}

#[test]
#[cfg_attr(
    windows,
    ignore = "Tracker initialization requires NTFS/ReFS volume-flush permission unavailable in the non-elevated fixture environment"
)]
fn native_materialization_progress_counts_rejections_and_preserves_batch_authority() {
    let temp = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(temp.path()).unwrap();
    let base = home.join("apps");
    let root = base.join("Fixture");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("actual.txt"), b"isolated real file").unwrap();
    let store = Arc::new(Store::default());
    let mut policy = TrackingPolicy::new(home.join("state"));
    policy.supports_metadata_snapshots = true;
    let tracker = Tracker::open_impl(
        store.clone(),
        Arc::new(|_| bail!("no uploads")),
        policy,
        false,
    )
    .unwrap();
    let native = identity(&root);
    let evidence = json!([{"kind":"native_installation_handle", "identifier":"fixture.progress", "nativeIdentity":native}]);
    let candidate = json!({
        "appId":"fixture.progress", "productId":"fixture.progress", "displayName":"Progress fixture",
        "installationIdentity":native, "identityEvidence":evidence,
        "sourceRoots":[{"rootId":"fixture-root", "path":root, "classification":"install", "roles":["install"],
            "nativeIdentity":native,"status":"verified_candidate", "evidence":evidence,
            "ownership":"exact_installation"}],
        "unresolvedRoots":[], "unresolvedReasons":[], "rootsComplete":false
    });
    let candidates = vec![
        candidate.clone(),
        json!({"appId":"fixture.invalid", "displayName":"bad\nname"}),
        candidate,
    ];
    let sealed = authority(&store, &base, &candidates);
    for refresh in [false, true] {
        let events = RefCell::new(Vec::new());
        let callback = |event| {
            assert!(
                tracker.shared.apps.try_lock().is_ok(),
                "callback under apps lock"
            );
            events.borrow_mut().push(event);
        };
        let report = if refresh {
            tracker.refresh_bundles_with_progress(&candidates, &sealed, &callback)
        } else {
            tracker.materialize_bundles_with_progress(&candidates, &sealed, &callback)
        }
        .unwrap();
        assert_eq!(report["bundles"].as_array().unwrap().len(), 1, "{report}");
        let events = events.into_inner();
        assert_eq!(
            events
                .iter()
                .map(|e| (e.completed_applications, e.indexed_applications))
                .collect::<Vec<_>>(),
            [(0, 0), (1, 1), (1, 1), (2, 1), (2, 1), (3, 1)]
        );
        assert!(events
            .iter()
            .all(|e| e.total_applications == 3 && e.phase == "materializing_real_file_indices"));
        assert_eq!(events[0].current_app.as_deref(), Some("Progress fixture"));
        assert_eq!(events[2].current_app, None);
        assert_eq!(events[5].current_app, None);
    }
    let events = RefCell::new(Vec::new());
    let callback = |event| events.borrow_mut().push(event);
    assert!(tracker
        .materialize_bundles_with_progress(&candidates[..1], &sealed, &callback)
        .is_err());
    assert!(events.borrow().is_empty());
    let empty = authority(&store, &base, &[]);
    tracker
        .materialize_bundles_with_progress(&[], &empty, &callback)
        .unwrap();
    assert_eq!(
        events.borrow().as_slice(),
        &[BundleMaterializationProgress {
            completed_applications: 0,
            indexed_applications: 0,
            total_applications: 0,
            current_app: None,
            phase: "materializing_real_file_indices"
        }]
    );
}

#[cfg(windows)]
#[test]
#[ignore = "Requires NTFS/ReFS volume-flush permission for real Tracker sidecars"]
fn fresh_windows_metadata_handoff_requires_a_new_durable_revision() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let home = fs::canonicalize(temp.path())?;
    let base = home.join("apps");
    let root = base.join("Fixture");
    fs::create_dir_all(root.join("dir"))?;
    let payload = root.join("dir/actual.txt");
    fs::write(&payload, b"isolated real file")?;
    let store = Arc::new(Store::default());
    let mut policy = TrackingPolicy::new(home.join("state"));
    policy.supports_metadata_snapshots = true;
    let open = || {
        Tracker::open_impl(
            store.clone(),
            Arc::new(|_| bail!("no uploads")),
            policy.clone(),
            false,
        )
    };
    let tracker = open()?;
    let native = identity(&root);
    let evidence = json!([{"kind":"native_installation_handle", "identifier":"fixture.instance", "nativeIdentity":native}]);
    let candidates = [json!({
        "appId":"fixture.instance", "productId":"fixture.canonical", "displayName":"Proof fixture",
        "sourceIdentity":{"app_id":"fixture.canonical"},
        "installationIdentity":native, "identityEvidence":evidence,
        "sourceRoots":[{"rootId":"fixture-root", "path":root, "classification":"install", "roles":["install"],
            "nativeIdentity":native,"status":"verified_candidate", "evidence":evidence,
            "ownership":"exact_installation"}],
        "unresolvedRoots":[], "unresolvedReasons":[], "rootsComplete":false
    })];
    let sealed = authority(&store, &base, &candidates);
    let run = |tracker: &Tracker| -> Result<_> {
        let mut handoffs = Vec::new();
        let report = tracker.materialize_bundles_with_windows_source_handoff(
            &candidates,
            &sealed,
            false,
            &|_| {},
            &mut |id, fresh| {
                assert!(tracker.shared.apps.try_lock().is_ok());
                handoffs.push((id.to_owned(), fresh));
            },
        )?;
        Ok((report, handoffs))
    };

    store.1.store(true, Ordering::Release);
    let (report, handoffs) = run(&tracker)?;
    assert!(report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("isolated record write failure"));
    assert!(handoffs.is_empty());
    assert!(store.load_records()?.is_empty());
    store.1.store(false, Ordering::Release);
    model::SNAPSHOT_IDENTITY_PASSES.set(0);
    bundle::INDEX_EMISSION_CALLS.set(0);
    let (report, mut handoffs) = run(&tracker)?;
    assert_eq!(handoffs.len(), 1, "{report}");
    let (id, first) = handoffs.pop().unwrap();
    let (index, proof) = first.context("new Windows index needs its census proof")?;
    assert!(proof.matches(&index));
    // One scratch serialization remains in capture_index_mode for this one
    // root. Materialization and the first freeze add no scratch serialization.
    assert_eq!(model::SNAPSHOT_IDENTITY_PASSES.get(), 1);
    assert_eq!(bundle::INDEX_EMISSION_CALLS.get(), 1);
    let stored = store.read_record(&id)?.unwrap();
    let header = index.header()?;
    assert_eq!(
        header["revisionId"],
        stored["bundleIndexSource"]["revisionId"]
    );
    assert_eq!(
        header["snapshotIdentity"],
        stored["bundleIndexSource"]["snapshotIdentity"]
    );
    assert_eq!(
        header["trackingScopeHash"],
        stored["bundleIndexSource"]["trackingScopeHash"]
    );
    assert_eq!(tracker.performance_counters()["bytesRead"], 0);
    assert_eq!(tracker.performance_counters()["filesHashed"], 0);

    let (report, handoffs) = run(&tracker)?;
    assert_eq!(handoffs.len(), 1, "{report}");
    assert!(
        handoffs[0].1.is_none(),
        "a reused revision must not mint a proof"
    );
    fs::write(&payload, b"new revision of the isolated file")?;
    let (report, mut handoffs) = run(&tracker)?;
    assert_eq!(handoffs.len(), 1, "{report}");
    let (updated, updated_proof) = handoffs
        .pop()
        .unwrap()
        .1
        .context("changed Windows index needs a proof")?;
    assert!(updated_proof.matches(&updated));
    assert!(!proof.matches(&index));
    assert!(!updated_proof.matches(&index));
    let updated_header = updated.header()?;
    assert_ne!(updated_header["revisionId"], header["revisionId"]);
    drop(tracker);
    assert!(!updated_proof.matches(&updated));

    let restarted = open()?;
    let loaded = restarted.freeze_metadata_index(&id)?;
    assert_eq!(
        loaded.header()?["snapshotIdentity"],
        updated_header["snapshotIdentity"]
    );
    assert!(!updated_proof.matches(&loaded));
    let (report, handoffs) = run(&restarted)?;
    assert_eq!(handoffs.len(), 1, "{report}");
    assert!(
        handoffs[0].1.is_none(),
        "hydrated revision must not mint a proof"
    );
    Ok(())
}
