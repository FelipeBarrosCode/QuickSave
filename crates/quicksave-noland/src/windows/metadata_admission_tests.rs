// SPDX-License-Identifier: GPL-3.0-only
//! Production admission with synthetic authenticated grants and native temporary
//! roots, in-memory DB. Durable WorkspaceStore integration is a separate gate.
//! No production engine open, elevation bypass, vault, or fake authority lease.
use super::*;
use quicksave_state::MemoryVault;
use std::sync::{
    atomic::AtomicUsize,
    mpsc::{sync_channel, Receiver, SyncSender},
};
#[path = "metadata_guard_tests.rs"]
mod guard_tests;

#[derive(Clone, Default)]
struct TestWorkspace {
    native: Option<WorkspaceStore>,
    operation: Arc<Mutex<()>>,
    policy: Arc<Mutex<Option<Value>>>,
    records: Arc<Mutex<BTreeMap<String, Value>>>,
    revoked: Arc<Mutex<BTreeSet<String>>>,
}
impl TestWorkspace {
    fn signature(kind: &str, scope: &Value) -> Result<Vec<u8>> {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"synthetic-test-only-grant-key")?;
        mac.update(&serde_json::to_vec(&json!({"kind":kind,"scope":scope}))?);
        Ok(mac.finalize().into_bytes().to_vec())
    }
    fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
        if let Some(native) = &self.native {
            return native.issue_grant(kind, scope);
        }
        Ok(serde_json::to_value(Self::signature(kind, scope)?)?)
    }
    fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()> {
        if let Some(native) = &self.native {
            return native.revoke_grant(kind, scope);
        }
        let _operation = self.operation.lock().unwrap();
        self.revoked
            .lock()
            .unwrap()
            .insert(serde_json::to_string(&(kind, scope))?);
        Ok(())
    }
    fn save_record(&self, record: &Value) -> Result<()> {
        if let Some(native) = &self.native {
            native.update_software(record)?;
        } else {
            let _operation = self.operation.lock().unwrap();
            self.records
                .lock()
                .unwrap()
                .insert(text(&record["id"])?, record.clone());
        }
        Ok(())
    }
    fn set_app_tracking_policy(&self, policy: &Value) -> Result<()> {
        if let Some(native) = &self.native {
            return native.set_app_tracking_policy(policy);
        }
        ensure!(
            self.verify_grant(
                "app_tracking_policy",
                &policy["policyScope"],
                &policy["policyGrant"]
            )?,
            "invalid fixture policy grant"
        );
        let _operation = self.operation.lock().unwrap();
        *self.policy.lock().unwrap() = Some(policy.clone());
        Ok(())
    }
}
impl IndexWorkspace for TestWorkspace {
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        if let Some(native) = &self.native {
            return native.verify_grant(kind, scope, grant);
        }
        if self
            .revoked
            .lock()
            .unwrap()
            .contains(&serde_json::to_string(&(kind, scope))?)
        {
            return Ok(false);
        }
        let signature: Vec<u8> = match serde_json::from_value(grant.clone()) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"synthetic-test-only-grant-key")?;
        mac.update(&serde_json::to_vec(&json!({"kind":kind,"scope":scope}))?);
        Ok(mac.verify_slice(&signature).is_ok())
    }
    fn app_tracking_policy(&self) -> Result<Option<Value>> {
        if let Some(native) = &self.native {
            return native.app_tracking_policy();
        }
        Ok(self.policy.lock().unwrap().clone())
    }
}

struct TestCommitAuthority<'a> {
    store: &'a TestWorkspace,
    failure: u8,
    tracking_checks: std::cell::Cell<usize>,
}
impl NativeIndexCommitAuthority for TestCommitAuthority<'_> {
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        if kind == "tracking" {
            let count = self.tracking_checks.get() + 1;
            self.tracking_checks.set(count);
            if count == 1 {
                match self.failure {
                    1 => return Err(quicksave_tracking::MetadataIndexRevisionChanged.into()),
                    2 => return Ok(false),
                    _ => {}
                }
            }
        }
        self.store.verify_grant(kind, scope, grant)
    }
    fn app_tracking_policy(&self) -> Result<Option<Value>> {
        self.store.app_tracking_policy()
    }
    fn locked_software_record(&self, id: &str) -> Result<Value> {
        self.store
            .records
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .context("synthetic software not found")
    }
}

struct PageGate {
    ready: SyncSender<()>,
    resume: Mutex<Receiver<()>>,
}

struct SignedOwner {
    page_gate: Option<PageGate>,
    scope: NativeIndexScope,
    authority: Value,
    nodes: Vec<FrozenCaptureNode>,
    calls: AtomicUsize,
    // Inject on guarded precommit validation, not admission acquisition.
    fail_precommit: u8,
    revision: Mutex<()>,
    revision_changed: AtomicBool,
    inside_admission: AtomicBool,
    store: TestWorkspace,
}
impl NativeIndexOwner for SignedOwner {
    fn with_commit_admission(
        &self,
        scope: &NativeIndexScope,
        commit: &mut dyn FnMut(&Value, &dyn NativeIndexCommitAuthority) -> Result<Value>,
    ) -> Result<Value> {
        ensure!(*scope == self.scope, "synthetic owner scope changed");
        let _revision = self.revision.lock().unwrap();
        if self.revision_changed.load(Ordering::SeqCst) {
            return Err(quicksave_tracking::MetadataIndexRevisionChanged.into());
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inside_admission.store(true, Ordering::SeqCst);
        let result = if let Some(native) = &self.store.native {
            native.with_metadata_admission(|admission| commit(&self.authority, admission))
        } else {
            let _operation = self.store.operation.lock().unwrap();
            let authority = TestCommitAuthority {
                store: &self.store,
                failure: self.fail_precommit,
                tracking_checks: std::cell::Cell::new(0),
            };
            commit(&self.authority, &authority)
        };
        self.inside_admission.store(false, Ordering::SeqCst);
        result
    }
    fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value> {
        self.verify_current(scope)?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.authority.clone())
    }
    fn verify_current(&self, scope: &NativeIndexScope) -> Result<()> {
        ensure!(
            !self.inside_admission.load(Ordering::SeqCst),
            "ordinary owner read inside admission"
        );
        ensure!(*scope == self.scope, "synthetic owner scope changed");
        if self.revision_changed.load(Ordering::SeqCst) {
            return Err(quicksave_tracking::MetadataIndexRevisionChanged.into());
        }
        Ok(())
    }
    fn protected_file_ids(&self) -> Result<Vec<NativeId>> {
        ensure!(
            !self.inside_admission.load(Ordering::SeqCst),
            "ordinary owner read inside admission"
        );
        Ok(vec![])
    }
    fn node_page(
        &self,
        scope: &NativeIndexScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FrozenCaptureNode>> {
        self.verify_current(scope)?;
        if let Some(gate) = self.page_gate.as_ref().filter(|_| offset == 0) {
            gate.ready.send(())?;
            gate.resume
                .lock()
                .map_err(poison)?
                .recv_timeout(Duration::from_secs(30))?;
        }
        Ok(self
            .nodes
            .iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }
}
struct AdmissionFixture {
    temp: tempfile::TempDir,
    source: PathBuf,
    private: PathBuf,
    store: TestWorkspace,
    db: StateDb,
    state: Mutex<IndexState>,
    app: AppIdentity,
}
impl AdmissionFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let private = source.join("private");
        std::fs::create_dir_all(&private).unwrap();
        std::fs::write(source.join("save.dat"), b"synthetic").unwrap();
        let store = TestWorkspace::default();
        Self {
            temp,
            source,
            private,
            store,
            db: StateDb::open_in_memory().unwrap(),
            state: Mutex::new(IndexState::default()),
            app: AppIdentity::new(AppId::steam(42), "Synthetic"),
        }
    }
    fn admission(&self) -> IndexAdmission<'_> {
        IndexAdmission {
            db: &self.db,
            workspace: Some(&self.store),
            private: &self.private,
            state: &self.state,
        }
    }
    fn signed(
        &self,
        leaves: bool,
        excluded: Vec<PathBuf>,
        failure: u8,
    ) -> (Value, Arc<SignedOwner>) {
        self.signed_as(leaves, excluded, failure, "synthetic", "installation-a")
    }
    fn signed_as(
        &self,
        leaves: bool,
        excluded: Vec<PathBuf>,
        failure: u8,
        software: &str,
        instance: &str,
    ) -> (Value, Arc<SignedOwner>) {
        let identity = SafeRoot::open(&self.source).unwrap().identity().unwrap();
        let policy = json!({"version":1,"policyId":"synthetic","rolePolicyVersion":1,
            "source":"verified_native_discovery","enabled":true,
            "baseDirectories":[{"id":"synthetic","path":self.source,"identity":identity,
                "allowedRoles":["runtime"],"ownershipRules":["native_executable_handle"]}],
            "appIdentityPolicy":{"allowedAppIds":[instance],"allowNewVerifiedApps":false,
                "allowedEvidenceKinds":["native_executable_handle"],"allowNativeInstallationOnly":false},
            "excludedPaths":excluded});
        let policy_grant = self
            .store
            .issue_grant("app_tracking_policy", &policy)
            .unwrap();
        self.store
            .set_app_tracking_policy(&json!({"policyScope":policy,"policyGrant":policy_grant}))
            .unwrap();
        let discovery = json!({"version":1,"source":"verified_native_discovery",
            "policyHash":full_scope::metadata_digest(&policy).unwrap(),"candidatesHash":"a".repeat(64)});
        let discovery_grant = self
            .store
            .issue_grant("bundle_discovery", &discovery)
            .unwrap();
        let roots = json!([{"id":"save","path":self.source,"role":"manual","identity":identity,
            "allowedFiles":if leaves { json!(["save.dat"]) } else { Value::Null }}]);
        let coverage = json!({"rootsComplete":false,"unresolvedRoots":[],"unresolvedReasons":[]});
        let tracking = json!({"version":1,"softwareId":software,"appId":instance,
            "sourceIdentity":self.app,"roots":roots,"autoEnrollment":{
                "policyHash":full_scope::metadata_digest(&policy).unwrap(),
                "discoveryHash":full_scope::metadata_digest(&discovery).unwrap(),
                "appEvidenceHash":"","candidateHash":"",
                "coverageHash":full_scope::metadata_digest(&coverage).unwrap()}});
        let grant = self.store.issue_grant("tracking", &tracking).unwrap();
        let mut record = json!({"id":software,"appId":instance,"sourceIdentity":self.app,
            "name":"Synthetic","tracked":true,"authorizationPending":false,"roots":roots,"trackingGrant":grant,
            "autoEnrollment":{"policyScope":policy,"policyGrant":policy_grant,
                "discoveryScope":discovery,"discoveryGrant":discovery_grant,
                "appEvidenceHash":"","candidateHash":"","identityEvidence":[],
                "rootsComplete":false,"unresolvedRoots":[],"unresolvedReasons":[]},
            "bundleIndexSource":{"version":1,"revisionId":"revision-a","snapshotIdentity":"b".repeat(64),
                "trackingScopeHash":full_scope::metadata_digest(&tracking).unwrap(),
                "fileCount":1,"directoryCount":0,"symlinkCount":0}});
        for kind in ["index", "manifest"] {
            let signed = json!({"version":1,"tracking":tracking,"revisionId":"revision-a",
                "snapshotIdentity":"b".repeat(64),"kind":kind,"name":format!("{kind}.json"),"hash":"c".repeat(64)});
            record["bundleIndexSource"][kind] = json!({"name":signed["name"],"hash":signed["hash"],
                "grant":self.store.issue_grant(&format!("bundle_{kind}"), &signed).unwrap()});
        }
        self.store.save_record(&record).unwrap();
        let logical = logical_token(&self.app.app_id.0, "save");
        let (_, stamp) = SafeRoot::open(&self.source)
            .unwrap()
            .read_file("save.dat")
            .unwrap();
        let owner = SignedOwner {
            page_gate: None,
            scope: index_scope(&record).unwrap(),
            authority: json!({"softwareId":software,"appId":instance,"sourceIdentity":self.app,
                "scope":tracking,"grant":grant}),
            nodes: vec![FrozenCaptureNode {
                id: file_id(&logical, "save.dat"),
                root_id: "save".into(),
                logical_root: logical,
                path: "save.dat".into(),
                kind: "file".into(),
                size: stamp.size,
                stamp: stamp.into(),
                link_target_hash: None,
            }],
            calls: AtomicUsize::new(0),
            fail_precommit: failure,
            revision: Mutex::new(()),
            revision_changed: AtomicBool::new(false),
            inside_admission: AtomicBool::new(false),
            store: self.store.clone(),
        };
        (record, Arc::new(owner))
    }
    fn stamp(&self) -> Option<NativeWindowsStamp> {
        self.db
            .get_native_metadata_stamp(
                &self.app.app_id,
                "installation-a",
                "revision-a",
                &logical_token(&self.app.app_id.0, "save"),
                "save.dat",
            )
            .unwrap()
    }
}

#[test]
fn tracker_record_revision_is_nested_and_optional_projection_cannot_override_it() {
    let f = AdmissionFixture::new();
    let (mut record, _) = f.signed(true, vec![], 0);
    assert!(record.get("revisionId").is_none());
    assert_eq!(index_scope(&record).unwrap().revision_id, "revision-a");
    record["revisionId"] = json!("revision-a");
    assert!(index_scope(&record).is_ok());
    record["revisionId"] = json!("different-revision");
    assert!(index_scope(&record).is_err());
    record.as_object_mut().unwrap().remove("revisionId");
    record["bundleIndexSource"]
        .as_object_mut()
        .unwrap()
        .remove("revisionId");
    assert!(index_scope(&record).is_err());
    record["revisionId"] = json!("revision-a");
    assert!(
        index_scope(&record).is_err(),
        "top-level revision cannot replace signed source revision"
    );
}

#[test]
fn sixteen_independent_preparations_overlap_without_publication() -> Result<()> {
    const WORKERS: usize = 16;
    let shared = AdmissionFixture::new();
    let (ready, entered) = sync_channel(WORKERS);
    let fixtures = (0..WORKERS)
        .map(|i| {
            let mut fixture = AdmissionFixture::new();
            fixture.app = AppIdentity::new(AppId::steam(100 + i as u32), "Synthetic");
            let (record, mut owner) = fixture.signed_as(
                true,
                vec![],
                0,
                &format!("software-{i}"),
                &format!("installation-{i}"),
            );
            let (resume, wait) = sync_channel(1);
            Arc::get_mut(&mut owner).unwrap().page_gate = Some(PageGate {
                ready: ready.clone(),
                resume: Mutex::new(wait),
            });
            (fixture, record, owner, resume)
        })
        .collect::<Vec<_>>();
    std::thread::scope(|threads| -> Result<()> {
        let mut workers = Vec::new();
        for (fixture, record, owner, _) in &fixtures {
            let shared = &shared;
            workers.push(threads.spawn(move || {
                let admission = IndexAdmission {
                    db: &shared.db,
                    state: &shared.state,
                    ..fixture.admission()
                };
                admission.register_materialized(record)?;
                admission.prepare_native_index(record, owner.clone())
            }));
        }
        let all_entered =
            (0..WORKERS).try_for_each(|_| entered.recv_timeout(Duration::from_secs(10)));
        for (_, _, _, resume) in &fixtures {
            let _ = resume.send(());
        }
        all_entered
            .context("all 16 independent workers must reach frozen pages before any resume")?;
        for worker in workers {
            let prepared = worker.join().expect("metadata worker panicked")?;
            let state = shared.state.lock().unwrap();
            assert!(Arc::ptr_eq(
                &prepared.registration,
                &state.registrations[&prepared.scope.software_id]
            ));
            assert_eq!(prepared.batch.entry_count(), 1);
            assert!(state.admitted.is_empty());
        }
        Ok(())
    })?;
    let counters = shared.db.contention_snapshot();
    assert_eq!(counters.native_import_transactions, 0);
    assert_eq!(counters.native_global_invalidations, 0);
    Ok(())
}

#[test]
fn guarded_publication_reserves_the_exact_registration() -> Result<()> {
    let f = AdmissionFixture::new();
    let admission = f.admission();
    let (record, owner) = f.signed(true, vec![], 0);
    admission.register_materialized(&record)?;
    let prepared = admission.prepare_native_index(&record, owner.clone())?;
    let id = owner.scope.software_id.clone();
    let mut replacement = record.clone();
    replacement["name"] = json!("another registration");
    let publication = {
        let mut state = f.state.lock().unwrap();
        admission.reserve_publication(&mut state, BTreeSet::from([id.clone()]))?
    };
    admission.register_materialized(&record)?;
    assert!(admission.register_materialized(&replacement).is_err());
    assert!(admission.native_release_index_owner(&id).is_err());
    assert!(Arc::ptr_eq(
        &prepared.registration,
        &f.state.lock().unwrap().registrations[&id]
    ));
    drop(publication);
    admission.native_release_index_owner(&id)?;
    admission.register_materialized(&record)?; // Equal bytes are not the retained Arc.
    let authority = TestCommitAuthority {
        store: &f.store,
        failure: 0,
        tracking_checks: std::cell::Cell::new(0),
    };
    let error = admission
        .commit_prepared_native_indices(
            vec![prepared],
            &BTreeMap::from([(id, owner.authority.clone())]),
            &authority,
            &[],
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("registration changed"));
    assert_eq!(authority.tracking_checks.get(), 0);
    assert!(f.stamp().is_none());
    assert_eq!(f.db.contention_snapshot().native_import_transactions, 0);
    Ok(())
}

#[test]
fn prepared_batch_reuses_only_after_guarded_revalidation() -> Result<()> {
    let f = AdmissionFixture::new();
    let (record, owner) = f.signed(true, vec![], 0);
    let admission = f.admission();
    admission.register_materialized(&record)?;
    let prepare = || admission.prepare_native_index(&record, owner.clone());
    let authorities = BTreeMap::from([(owner.scope.software_id.clone(), owner.authority.clone())]);
    let commit = |index, failure| {
        let _revision = owner.revision.lock().unwrap();
        let _operation = f.store.operation.lock().unwrap();
        let authority = TestCommitAuthority {
            store: &f.store,
            failure,
            tracking_checks: std::cell::Cell::new(0),
        };
        let result =
            admission.commit_prepared_native_indices(vec![index], &authorities, &authority, &[]);
        assert_eq!(
            authority.tracking_checks.get(),
            1,
            "final check must run even with no DB write"
        );
        result
    };

    assert!(f.stamp().is_none());
    let imported = commit(prepare()?, 0)?;
    assert_eq!(imported[0]["sourceIndexedNodes"], 1);
    assert_eq!(imported[0]["fileStateTrust"], "VERIFY_REQUIRED");
    assert_eq!(imported[0]["saved"], false);
    let stamp = f.stamp().context("committed metadata missing")?;
    assert_eq!(stamp.file_id, owner.nodes[0].stamp.file_id);
    assert_eq!(f.db.contention_snapshot().native_import_transactions, 1);

    assert_eq!(commit(prepare()?, 0)?, imported);
    assert!(commit(prepare()?, 2).is_err());
    std::fs::write(f.source.join("save.dat"), b"changed")?;
    let error = prepare().err().context("changed source was prepared")?;
    let failure = error
        .downcast_ref::<NativeIndexImportFailure>()
        .context("missing import failure")?;
    assert_eq!(failure.stage(), "source_import_read_frozen_page");
    assert_eq!(failure.reason(), Some("stamp_changed"));
    assert!(!failure.to_string().contains("save.dat"));
    assert_eq!(f.stamp(), Some(stamp));
    assert_eq!(f.db.contention_snapshot().native_import_transactions, 1);
    assert_eq!(f.db.contention_snapshot().native_global_invalidations, 1);
    Ok(())
}

#[test]
fn stale_durable_software_row_blocks_first_commit_and_exact_reuse() -> Result<()> {
    let f = AdmissionFixture::new();
    let (record, owner) = f.signed(true, vec![], 0);
    let admission = f.admission();
    admission.register_materialized(&record)?;
    let authorities = BTreeMap::from([(owner.scope.software_id.clone(), owner.authority.clone())]);
    let prepare = || admission.prepare_native_index(&record, owner.clone());
    let commit = |index| {
        let _revision = owner.revision.lock().unwrap();
        let _operation = f.store.operation.lock().unwrap();
        let workspace = TestCommitAuthority {
            store: &f.store,
            failure: 0,
            tracking_checks: std::cell::Cell::new(0),
        };
        admission.commit_prepared_native_indices(vec![index], &authorities, &workspace, &[])
    };
    // Change the durable pointer after collection, without revoking the old
    // grants or changing the revision ID or the in-process Tracker view.
    let prepared = prepare()?;
    let mut stale = record.clone();
    let manifest = &mut stale["bundleIndexSource"]["manifest"];
    manifest["name"] = json!("different-manifest.json");
    let replacement = json!({"version":1,"tracking":owner.authority["scope"],
        "revisionId":owner.scope.revision_id,"snapshotIdentity":owner.scope.snapshot_identity,
        "kind":"manifest","name":manifest["name"],"hash":manifest["hash"]});
    manifest["grant"] = f.store.issue_grant("bundle_manifest", &replacement)?;
    prepared.verify_tracker_record(&record)?;
    assert!(prepared.verify_tracker_record(&stale).is_err());
    f.store.save_record(&stale)?;
    assert!(commit(prepared).is_err());
    assert!(f.stamp().is_none());
    assert!(f.state.lock().unwrap().admitted.is_empty());
    assert_eq!(f.db.contention_snapshot().native_import_transactions, 0);

    f.store.save_record(&record)?;
    commit(prepare()?)?;
    let stamp = f.stamp().context("committed metadata missing")?;
    let prepared = prepare()?;
    let mut paused = record.clone();
    paused["authorizationPending"] = json!(true);
    f.store.save_record(&paused)?;
    assert!(commit(prepared).is_err());
    assert_eq!(f.stamp(), Some(stamp));
    assert_eq!(f.db.contention_snapshot().native_import_transactions, 1);
    Ok(())
}

#[test]
fn full_admission_allows_absent_exclusions_and_unrelated_private_descendants() {
    let f = AdmissionFixture::new();
    let (record, owner) = f.signed(
        true,
        vec![f.source.join("absent/deep/protected"), f.private.clone()],
        0,
    );
    let admission = f.admission();
    admission.register_materialized(&record).unwrap();
    let ack = admission.native_materialize_index(record, owner).unwrap();
    assert_eq!(ack["sourceIndexedNodes"], 1);
    assert_eq!(ack["fileStateTrust"], "VERIFY_REQUIRED");
    assert_eq!(ack["metadataOnly"], true);
    for key in ["coverageTrusted", "complete", "saved", "cloudWrite"] {
        assert_eq!(ack[key], false);
    }
    assert!(f.stamp().is_some());
    let state = f.state.lock().unwrap();
    assert_eq!(state.admitted.len(), 1);
    assert_eq!(state.metrics.imports, 1);
    assert_eq!(state.metrics.nodes, 1);
}
#[test]
fn full_admission_rejects_selected_exclusions_and_whole_tree_private_overlap() {
    let f = AdmissionFixture::new();
    let (record, owner) = f.signed(true, vec![f.source.join("SAVE.DAT")], 0);
    f.admission().register_materialized(&record).unwrap();
    assert!(f
        .admission()
        .native_materialize_index(record, owner)
        .is_err());
    assert!(f.stamp().is_none());
    let (record, _) = f.signed(false, vec![], 0);
    assert!(f.admission().register_materialized(&record).is_err());
    // A selected private file is rejected at registration too.
    let private_file = f.source.join("save.dat");
    let admission = IndexAdmission {
        private: &private_file,
        ..f.admission()
    };
    let (record, _) = f.signed(true, vec![], 0);
    assert!(admission.register_materialized(&record).is_err());
}
#[test]
fn full_admission_whole_tree_absent_exclusions_preserve_intended_location() {
    let f = AdmissionFixture::new();
    let other_private = f.temp.path().join("other-private");
    std::fs::create_dir(&other_private).unwrap();
    let admission = IndexAdmission {
        private: &other_private,
        ..f.admission()
    };
    let (record, owner) = f.signed(false, vec![f.temp.path().join("not-created/deep")], 0);
    admission.register_materialized(&record).unwrap();
    admission.native_materialize_index(record, owner).unwrap();
    let (record, owner) = f.signed(false, vec![f.source.join("not-created/deep")], 0);
    admission.register_materialized(&record).unwrap();
    assert!(admission.native_materialize_index(record, owner).is_err());
    let (record, owner) = f.signed(false, vec![f.temp.path().to_path_buf()], 0);
    admission.register_materialized(&record).unwrap();
    assert!(admission.native_materialize_index(record, owner).is_err());
}
#[test]
fn full_admission_precommit_preserves_typed_revision_but_not_revocation_retry() {
    for failure in [1, 2] {
        let f = AdmissionFixture::new();
        let (record, owner) = f.signed(true, vec![], failure);
        f.admission().register_materialized(&record).unwrap();
        let error = f
            .admission()
            .native_materialize_index(record, owner.clone())
            .unwrap_err();
        assert_eq!(owner.calls.load(Ordering::SeqCst), 2);
        let import = error.downcast_ref::<NativeIndexImportFailure>().unwrap();
        assert_eq!(import.stage(), "source_import_commit_checked");
        assert_eq!(import.reason(), None);
        assert_eq!(
            error
                .chain()
                .any(|e| e.is::<quicksave_tracking::MetadataIndexRevisionChanged>()),
            failure == 1
        );
        assert!(!error.to_string().contains("save.dat"));
        assert!(f.stamp().is_none(), "precommit rejection must roll back");
        assert!(f.state.lock().unwrap().admitted.is_empty());
    }
}
#[test]
fn full_admission_retains_prior_owner_after_rollback_and_rejects_tampering() {
    let f = AdmissionFixture::new();
    let (record, owner) = f.signed(true, vec![], 0);
    f.admission().register_materialized(&record).unwrap();
    let prior: Arc<dyn NativeIndexOwner> = owner.clone();
    f.admission()
        .native_materialize_index(record.clone(), owner)
        .unwrap();
    let stamp = f.stamp();
    let (replacement, failed) = f.signed(true, vec![], 1);
    f.admission().register_materialized(&replacement).unwrap();
    assert!(f
        .admission()
        .native_materialize_index(replacement, failed)
        .is_err());
    assert!(Arc::ptr_eq(
        &f.state.lock().unwrap().admitted["synthetic"].1,
        &prior
    ));
    assert_eq!(stamp, f.stamp());
    let (mut record, owner) = f.signed(true, vec![], 0);
    record["bundleIndexSource"]["index"]["hash"] = json!("d".repeat(64));
    f.admission().register_materialized(&record).unwrap();
    assert!(f
        .admission()
        .native_materialize_index(record, owner)
        .is_err());
    assert!(Arc::ptr_eq(
        &f.state.lock().unwrap().admitted["synthetic"].1,
        &prior
    ));
    f.admission()
        .native_release_index_owner("synthetic")
        .unwrap();
    assert!(f.state.lock().unwrap().admitted.is_empty());
    assert_eq!(stamp, f.stamp(), "release must not delete metadata history");
}

#[test]
#[ignore = "requires native Windows volume-flush privilege; run explicitly on an elevated synthetic test host"]
fn full_admission_with_durable_workspace_and_memory_vault() {
    let mut f = AdmissionFixture::new();
    f.store.native = Some(
        WorkspaceStore::open_with_vault(
            &f.temp.path().join("workspace"),
            Arc::new(MemoryVault::default()),
        )
        .unwrap(),
    );
    let (record, owner) = f.signed(true, vec![f.source.join("absent/deep")], 0);
    f.admission().register_materialized(&record).unwrap();
    let ack = f
        .admission()
        .native_materialize_index(record, owner)
        .unwrap();
    assert_eq!(ack["sourceIndexMaterialized"], true);
    assert!(f.stamp().is_some());
}

#[test]
fn absent_path_probe_distinguishes_denial_and_checks_missing_components() {
    let f = AdmissionFixture::new();
    let absent = f.source.join("not-created/deep/leaf");
    assert_eq!(
        intended_path(&absent).unwrap(),
        std::fs::canonicalize(&f.source)
            .unwrap()
            .join("not-created/deep/leaf")
    );
    let mut probes = 0;
    let error = intended_path_with(&absent, |_| {
        probes += 1;
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    })
    .unwrap_err();
    assert_eq!(probes, 1, "denial must not cause ascent");
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    for suffix in [
        "missing/../outside",
        "missing/./leaf",
        "missing/CON.txt",
        "missing/COM¹.txt",
        "missing/trailing.",
        "missing/name:stream",
        "missing/SHORT~1",
    ] {
        assert!(intended_path(&f.source.join(suffix)).is_err(), "{suffix}");
    }
}
