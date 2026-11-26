// SPDX-License-Identifier: GPL-3.0-only
//! Privileged Windows acceptance: actual Tracker + WorkspaceAdmission + native
//! engine/SQLite, synthetic roots and MemoryVault only. No production access.
use super::*;
use quicksave_state::MemoryVault;
use quicksave_tracking::{NativeMetadataIndex, Tracker, TrackingPolicy, TrackingStore};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

struct Store {
    workspace: WorkspaceStore,
    audited: SyncSender<()>,
}
impl TrackingStore for Store {
    fn load_records(&self) -> Result<Vec<Value>> {
        self.workspace.software()
    }
    fn save_record(&self, record: &Value) -> Result<()> {
        if record["authorizationPending"] == true {
            self.workspace.pause_tracking_authorization(record)?;
        } else {
            self.workspace.update_software(record)?;
        }
        if std::thread::current().name() == Some("quicksave-tracking")
            && record["status"] == "needs_backup"
            && record["bundleIndexSource"]["contentState"] == "metadata_indexed"
        {
            let _ = self.audited.try_send(());
        }
        Ok(())
    }
    fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
        self.workspace.issue_grant(kind, scope)
    }
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        self.workspace.verify_grant(kind, scope, grant)
    }
    fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()> {
        self.workspace.revoke_grant(kind, scope)
    }
    fn provider_writable(&self, _: &str) -> Result<bool> {
        Ok(false)
    }
}
struct Race {
    enter: SyncSender<()>,
    attempted: Receiver<()>,
    done: Receiver<()>,
}
struct Owner {
    tracker: Arc<Tracker>,
    frozen: Arc<NativeMetadataIndex>,
    workspace: WorkspaceStore,
    scope: NativeIndexScope,
    race: Mutex<Option<Race>>,
}
impl NativeIndexOwner for Owner {
    fn with_commit_admission(
        &self,
        scope: &NativeIndexScope,
        commit: &mut dyn FnMut(&Value, &dyn NativeIndexCommitAuthority) -> Result<Value>,
    ) -> Result<Value> {
        ensure!(scope == &self.scope, "scope changed");
        // Identical lock composition to the service forwarding path. All final
        // bridge reads use this borrowed guard; no ordinary reads in callback.
        self.frozen.with_metadata_admission(|record, authority| {
            ensure!(index_scope(record)? == *scope, "frozen record changed");
            self.workspace.with_metadata_admission(|admission| {
                let race = self.race.lock().unwrap();
                if let Some(race) = race.as_ref() {
                    race.enter.send(())?;
                    race.attempted.recv_timeout(Duration::from_secs(5))?;
                    ensure!(
                        matches!(
                            race.done.recv_timeout(Duration::from_millis(100)),
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                        ),
                        "mutation crossed native guard"
                    );
                }
                let result = commit(authority, admission)?;
                if let Some(race) = race.as_ref() {
                    ensure!(
                        race.done.try_recv().is_err(),
                        "mutation crossed native bookkeeping"
                    );
                }
                Ok(result)
            })
        })
    }
    fn verify_current(&self, scope: &NativeIndexScope) -> Result<()> {
        ensure!(scope == &self.scope, "scope changed");
        self.frozen.revalidate()
    }
    fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value> {
        self.verify_current(scope)?;
        self.tracker.root_authority(&scope.software_id)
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
        ensure!(scope == &self.scope && limit <= 256, "scope/page changed");
        let page = self.frozen.node_page(offset, limit)?;
        ensure!(
            page["revisionId"] == scope.revision_id
                && page["metadataIdentity"] == scope.snapshot_identity,
            "frozen page changed"
        );
        page["nodes"]
            .as_array()
            .context("nodes missing")?
            .iter()
            .map(|node| {
                let root = node["rootId"].as_str().context("root missing")?;
                Ok(FrozenCaptureNode {
                    id: text(&node["id"])?,
                    root_id: root.into(),
                    logical_root: logical_token(&scope.app_id, root),
                    path: text(&node["path"])?,
                    kind: text(&node["kind"])?,
                    size: node["size"].as_u64().context("size missing")?,
                    stamp: serde_json::from_value(node["stamp"].clone())?,
                    link_target_hash: None,
                })
            })
            .collect()
    }
}
struct Fixture {
    _temp: tempfile::TempDir,
    source: PathBuf,
    tracker: Arc<Tracker>,
    workspace: WorkspaceStore,
    engine: NativeEngine,
    record: Value,
    handoff: Option<(Arc<NativeMetadataIndex>, FreshWindowsMetadataIndex)>,
}
impl Fixture {
    fn new() -> Result<Self> {
        Self::build(false)
    }

    fn build(fresh: bool) -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().join("apps");
        let source = base.join("Synthetic");
        let home = temp.path().join("home");
        std::fs::create_dir_all(&source)?;
        std::fs::create_dir(&home)?;
        std::fs::write(source.join("save.dat"), b"synthetic saved bytes")?;
        let data = temp.path().join("data");
        let workspace = WorkspaceStore::open_with_vault(&data, Arc::new(MemoryVault::default()))?;
        let (audited, audit) = sync_channel(1);
        let store = Arc::new(Store {
            workspace: workspace.clone(),
            audited,
        });
        let mut tracking = TrackingPolicy::new(&data);
        tracking.supports_metadata_snapshots = true;
        tracking.audit_interval = Duration::from_secs(3600);
        let tracker = Arc::new(Tracker::open(
            store,
            Arc::new(|_| bail!("fixture prohibits uploads")),
            tracking,
        )?);
        let policy = json!({"version":1,"policyId":"native-admission-fixture","rolePolicyVersion":1,
            "source":"verified_native_discovery","enabled":true,
            "baseDirectories":[{"id":"base","path":base,"identity":SafeRoot::open(&base)?.identity()?,
                "allowedRoles":["runtime"],"ownershipRules":["native_executable_handle"]}],
            "appIdentityPolicy":{"allowedAppIds":["steam:42@fixture"],"allowNewVerifiedApps":false,
                "allowedEvidenceKinds":["native_executable_handle"],"allowNativeInstallationOnly":false},
            "excludedPaths":[data]});
        let grant = workspace.issue_grant("app_tracking_policy", &policy)?;
        workspace.set_app_tracking_policy(&json!({"policyScope":policy,"policyGrant":grant}))?;
        let id = SafeRoot::open(&source)?.identity()?;
        let bytes: Vec<_> = id
            .file_id
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        let native = json!({"platform":"windows","volume_serial":id.device,"file_id":bytes,"kind":"directory"});
        let evidence = json!([{"kind":"native_executable_handle","identifier":"synthetic-only"}]);
        let candidates = json!([{"appId":"steam:42@fixture","productId":"steam:42","displayName":"Synthetic",
            "sourceIdentity":AppIdentity::new(AppId::steam(42), "Synthetic"),"identityEvidence":evidence,
            "rootsComplete":false,"unresolvedRoots":[],"unresolvedReasons":[],
            "sourceRoots":[{"rootId":"save","path":source,"classification":"runtime","roles":["runtime"],
                "status":"verified_candidate","nativeIdentity":native,"evidence":evidence,"ownership":"exact_native_runtime"}]}]);
        let discovery = json!({"version":1,"source":"verified_native_discovery",
            "policyHash":full_scope::metadata_digest(&policy)?,"candidatesHash":full_scope::metadata_digest(&candidates)?});
        let sealed = json!({"policyScope":policy,"policyGrant":grant,"discoveryScope":discovery,
            "discoveryGrant":workspace.issue_grant("bundle_discovery", &discovery)?});
        let candidates = candidates.as_array().unwrap();
        let mut handoff = None;
        let bundles = if fresh {
            tracker.materialize_bundles_with_windows_source_handoff(
                candidates,
                &sealed,
                false,
                &|_| {},
                &mut |_, evidence| handoff = evidence,
            )?
        } else {
            tracker.materialize_bundles(candidates, &sealed)?
        };
        let software = bundles["bundles"][0]["id"]
            .as_str()
            .context("materialization rejected synthetic root")?;
        if !fresh {
            audit.recv_timeout(Duration::from_secs(10))?;
        }
        let record = tracker.bundle_record(software)?;
        let engine = NativeEngine::open(&data, &home)?.with_workspace(workspace.clone())?;
        Ok(Self {
            _temp: temp,
            source,
            tracker,
            workspace,
            engine,
            record,
            handoff,
        })
    }
    fn owner(&self) -> Result<Arc<Owner>> {
        let scope = index_scope(&self.record)?;
        self.owner_for(self.tracker.freeze_metadata_index(&scope.software_id)?)
    }

    fn owner_for(&self, frozen: Arc<NativeMetadataIndex>) -> Result<Arc<Owner>> {
        Ok(Arc::new(Owner {
            frozen,
            tracker: self.tracker.clone(),
            workspace: self.workspace.clone(),
            scope: index_scope(&self.record)?,
            race: Mutex::new(None),
        }))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.tracker.shutdown();
    }
}
#[test]
#[ignore = "requires Windows volume-flush privilege; actual Tracker, WorkspaceStore and native DB"]
fn native_windows_production_metadata_admission_and_db_readback() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.owner()?;
    let scope = owner.scope.clone();
    let nodes = owner.node_page(&scope, 0, 256)?;
    f.engine.register_materialized(&f.record)?;
    let ack = f.engine.native_materialize_index(f.record.clone(), owner)?;
    ensure!(
        ack["sourceIndexedNodes"] == scope.node_count && ack["metadataOnly"] == true,
        "ack mismatch"
    );
    for node in nodes {
        let stored = f
            .engine
            .inner
            .db
            .get_native_metadata_stamp(
                &AppId(scope.app_id.clone()),
                &scope.instance_id,
                &scope.revision_id,
                &node.logical_root,
                &node.path,
            )
            .map_err(source_error)?
            .context("stamp absent")?;
        ensure!(
            stored.volume == node.stamp.device && stored.file_id == node.stamp.file_id,
            "identity truncation"
        );
    }
    ensure!(
        f.engine
            .inner
            .metadata_indices
            .lock()
            .unwrap()
            .admitted
            .contains_key(&scope.software_id),
        "owner not retained"
    );
    Ok(())
}
#[test]
#[ignore = "requires Windows volume-flush privilege; actual fresh census and native WAL DB"]
fn native_windows_fresh_stage_requires_its_guarded_tracker_view() -> Result<()> {
    let f = Fixture::build(true)?;
    let (frozen, proof) = f
        .handoff
        .as_ref()
        .context("no fresh source-qualified census")?;
    let owner = f.owner_for(frozen.clone())?;
    let scope = &owner.scope;
    f.engine.register_materialized(&f.record)?;
    let prepare = || {
        f.engine
            .prepare_fresh_windows_index(&f.record, owner.clone(), frozen, proof)
    };
    let prepared = prepare()?;
    assert!(prepared.uses_fresh_windows_observation());
    let metrics = f.engine.native_index_import_metrics()?;
    assert_eq!(metrics["freshHeaderChecks"], 1);
    assert_eq!(
        metrics["freshRowsAccountedAndFingerprinted"],
        scope.node_count
    );
    assert_eq!(metrics["transactions"], 0);
    let authorities = BTreeMap::from([(scope.software_id.clone(), owner.root_authority(scope)?)]);
    let missing = f.workspace.with_metadata_admission(|admission| {
        f.engine
            .commit_prepared_native_indices(vec![prepared], &authorities, admission, &[])
    });
    assert!(missing
        .unwrap_err()
        .to_string()
        .contains("exact guarded Tracker view"));
    assert_eq!(f.engine.native_index_import_metrics()?["transactions"], 0);
    let prepared = prepare()?;
    let acks = NativeMetadataIndex::with_metadata_admission_batch(&[frozen], |views| {
        prepared.verify_tracker_record(&views[0].record_value()?)?;
        f.workspace.with_metadata_admission(|admission| {
            f.engine
                .commit_prepared_native_indices(vec![prepared], &authorities, admission, views)
        })
    })?;
    assert_eq!(acks[0]["sourceIndexedNodes"], scope.node_count);
    let db = f.engine.native_index_database_timings();
    assert_eq!(db.native_import_transactions, 1);
    assert_eq!(db.native_compact_entries_staged, scope.node_count as u64);
    assert_eq!(db.native_compact_cross_checked_entries, 0);
    Ok(())
}

#[test]
#[ignore = "requires Windows volume-flush privilege; actual engine, Tracker and WorkspaceStore"]
fn native_windows_public_register_and_prepare_do_not_take_submission() -> Result<()> {
    let f = Fixture::new()?;
    let owner = f.owner()?;
    let _submission = f.engine.inner.submission.try_lock()?;
    std::thread::scope(|threads| {
        threads
            .spawn(|| -> Result<()> {
                f.engine.register_materialized(&f.record)?;
                let prepared = f.engine.prepare_native_index(&f.record, owner.clone())?;
                assert_eq!(prepared.scope(), &owner.scope);
                Ok(())
            })
            .join()
            .expect("public preparation worker panicked")
    })?;
    assert_eq!(f.engine.native_index_import_metrics()?["transactions"], 0);
    assert!(f
        .engine
        .inner
        .metadata_indices
        .lock()
        .unwrap()
        .admitted
        .is_empty());
    Ok(())
}

#[test]
#[ignore = "requires Windows volume-flush privilege; real revision and workspace revocation races"]
fn native_windows_production_commit_serializes_revision_and_revocation() -> Result<()> {
    for revision in [false, true] {
        let f = Fixture::new()?;
        let owner = f.owner()?;
        let tracker = f.tracker.clone();
        let workspace = f.workspace.clone();
        let software = owner.scope.software_id.clone();
        let authority = owner.root_authority(&owner.scope)?;
        let source = f.source.clone();
        let (enter, entered) = sync_channel(1);
        let (attempt, attempted) = sync_channel(1);
        let (finish, done) = sync_channel(1);
        let (joined, join) = sync_channel(1);
        *owner.race.lock().unwrap() = Some(Race {
            enter,
            attempted,
            done,
        });
        let worker = std::thread::spawn(move || -> Result<()> {
            entered.recv_timeout(Duration::from_secs(10))?;
            attempt.send(())?;
            if revision {
                std::fs::write(source.join("save.dat"), b"new synthetic revision bytes")?;
                tracker.scan_metadata(&software)?;
            } else {
                workspace.revoke_grant("tracking", &authority["scope"])?;
            }
            finish.send(())?;
            joined.send(())?;
            Ok(())
        });
        f.engine.register_materialized(&f.record)?;
        f.engine
            .native_materialize_index(f.record.clone(), owner.clone())?;
        join.recv_timeout(Duration::from_secs(10))?;
        worker
            .join()
            .map_err(|_| anyhow::anyhow!("race thread panicked"))??;
        *owner.race.lock().unwrap() = None;
        let error = f
            .engine
            .native_materialize_index(f.record.clone(), owner)
            .unwrap_err();
        ensure!(
            error
                .chain()
                .any(|e| e.is::<quicksave_tracking::MetadataIndexRevisionChanged>())
                == revision,
            "revision/revocation classification changed"
        );
    }
    Ok(())
}
