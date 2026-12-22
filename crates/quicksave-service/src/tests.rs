// SPDX-License-Identifier: GPL-3.0-only
//! Synthetic-only orchestration tests. No native account, OS vault, rclone,
//! public application discovery, real No Land state, or live provider is used.

use super::*;
use crate::interfaces::{NativeFuture, SourceGuard};
use quicksave_state::ProviderAccess;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

const SECRET: &str = "DO_NOT_EXPOSE_ACCESS_TOKEN_OR_MASTER_KEY";

// Parser/orchestration fixtures only; these paths are never opened.
fn synthetic_path(path: &str) -> String {
    if cfg!(windows) {
        format!("C:{}", path.replace('/', "\\"))
    } else {
        path.to_owned()
    }
}

struct FakeStore {
    document: Arc<Mutex<Value>>,
    access_reads: AtomicUsize,
    connected: AtomicUsize,
    writable: AtomicBool,
    received_credentials: Mutex<Option<Value>>,
    setup_session_override: Mutex<Option<Value>>,
    grant_failure: Mutex<Option<quicksave_faststore::GrantFailure>>,
}
impl FakeStore {
    fn new(read_only: bool) -> Arc<Self> {
        Arc::new(Self {
            document: Arc::new(Mutex::new(json!({
                "generation":1,
                "providers":[{"id":"provider-1","name":"Synthetic provider","kind":"s3","status":"connected","origin":"noland","readOnly":read_only,"credentialRef":"provider.provider-1","repositoryKeyRef":"repository.import.provider-1","bucket":"synthetic","prefix":"approved"}],
                "software":[{
                    "id":"software-1","appId":"stable.app.identity","name":"Synthetic application",
                    "tracked":true,"providerId":"provider-1","status":"needs_backup","autosave":false,
                    "dirty":true,"dirtyGeneration":1,"trackingGrant":{"opaque":"native signature"},
                    "roots":[{"id":"root-1","path":synthetic_path("/synthetic/approved"),"role":"manual","identity":{"device":7,"fileId":[11,0]},"allowedFiles":null}],
                }],
            }))),
            access_reads: AtomicUsize::new(0),
            connected: AtomicUsize::new(0),
            writable: AtomicBool::new(!read_only),
            received_credentials: Mutex::new(None),
            setup_session_override: Mutex::new(None),
            grant_failure: Mutex::new(None),
        })
    }

    fn add_backup_provider(&self) {
        self.document.lock().unwrap()["providers"]
            .as_array_mut()
            .unwrap()
            .push(
                json!({"id":"provider-2","name":"Alternate fixture destination","kind":"s3",
                "status":"connected","readOnly":false,"bucket":"synthetic","prefix":"alternate"}),
            );
    }
}
impl ServiceStore for FakeStore {
    fn provider_credential_generation(&self, id: &str) -> Result<u64> {
        ensure!(id == "provider-1", "Synthetic provider mismatch");
        Ok(17)
    }
    fn complete_provider_reauthorization(
        &self,
        id: &str,
        expected: u64,
        credentials: &Value,
    ) -> Result<()> {
        ensure!(
            id == "provider-1" && expected == 17,
            "Synthetic native CAS mismatch"
        );
        *self.received_credentials.lock().unwrap() = Some(credentials.clone());
        let mut document = self.document.lock().unwrap();
        document["providers"][0]["status"] = json!("connecting");
        document["software"][0]["autosave"] = json!(false);
        document["software"][0]["autosaveGrant"] = Value::Null;
        Ok(())
    }
    fn snapshot(&self) -> Result<Value> {
        Ok(self.document.lock().unwrap().clone())
    }
    fn provider_types(&self) -> Value {
        json!({"providers":[{"kind":"s3","fields":[{"name":"bucket","required":true}]}]})
    }
    fn connect_faststore(&self, approved: &Value) -> Result<Value> {
        ensure!(
            approved == &faststore_profile(&self.snapshot()?)?,
            "Stale FastStore approval"
        );
        self.connected.fetch_add(1, Ordering::SeqCst);
        let mut document = self.document.lock().unwrap();
        document["providers"][0] = json!({"id":"provider-1", "kind":"faststore", "name":"FastStore", "origin":"quicksave", "status":"connecting", "readOnly":false, "authorityRevision":1});
        Ok(json!({"id":"provider-1"}))
    }
    fn connect_provider(&self, input: &Value) -> Result<Value> {
        self.connected.fetch_add(1, Ordering::SeqCst);
        *self.received_credentials.lock().unwrap() = input.get("credentials").cloned();
        let mut document = self.document.lock().unwrap();
        let profile = &mut document["providers"][0];
        profile["status"] = json!("connecting");
        let oauth = input["credentials"]["type"] == "o_auth2";
        if let Ok(setup) = quicksave_state::ProviderSetup::from_connection(input, oauth) {
            profile["kind"] = json!(setup.kind);
            profile["bucket"] = json!(setup.bucket);
            profile["prefix"] = json!(setup.prefix);
            profile["origin"] = json!("quicksave");
            profile["repositoryKeyRef"] = json!(quicksave_state::REPOSITORY_KEY_ACCOUNT);
        }
        Ok(json!({"id":"provider-1"}))
    }
    fn disconnect_provider(&self, id: &str) -> Result<Value> {
        let mut document = self.document.lock().unwrap();
        let profile = document["providers"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|row| row["id"] == id)
            .context("missing fixture provider")?;
        profile["status"] = json!("disconnected");
        self.writable.store(false, Ordering::SeqCst);
        let profile = profile.clone();
        let mut affected = Vec::new();
        for software in document["software"].as_array_mut().unwrap() {
            if software["providerId"] == id {
                software["autosave"] = json!(false);
                affected.push(software["id"].clone());
            }
        }
        Ok(json!({"provider":profile,"affectedSoftwareIds":affected}))
    }

    fn provider_access(&self, id: &str, _operation: &str) -> Result<ProviderAccess> {
        self.access_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(failure) = *self.grant_failure.lock().unwrap() {
            return Err(anyhow!(failure).context(SECRET));
        }
        let document = self.document.lock().unwrap();
        let provider = dto::provider_record(&document, id)?;
        ensure!(provider["status"] != "disconnected", "disconnected");
        let setup = quicksave_state::ProviderSetup::from_saved_profile(provider)?;
        let session = if let Some(setup) = setup {
            self.setup_session_override.lock().unwrap().clone().unwrap_or_else(|| {
                let root = match setup.bucket.as_deref() {
                    None => setup.prefix.clone(),
                    Some(bucket) if setup.prefix.is_empty() => bucket.into(),
                    Some(bucket) => format!("{bucket}/{}", setup.prefix),
                };
                let backend = match setup.kind.as_str() {
                    "amazon_s3" | "cloudflare_r2" | "wasabi" | "digitalocean_spaces" | "generic_s3" => "s3",
                    "backblaze_b2" => "b2",
                    "google_cloud_storage" => "google cloud storage",
                    "azure_blob" => "azureblob",
                    "google_drive" => "drive",
                    "microsoft_onedrive" => "onedrive",
                    other => other,
                };
                json!({"provider":setup.kind,"backend_type":backend,"root":root,"private":SECRET})
            })
        } else {
            json!({"private":SECRET})
        };
        Ok(ProviderAccess {
            managed: None,
            provider_id: id.into(),
            session,
            repository_key: [0x5a; 32],
            read_only: !self.writable.load(Ordering::SeqCst),
        })
    }
    fn record_provider_health(&self, id: &str, report: &Value) -> Result<()> {
        let healthy = report["canList"] == true
            && report["repositoryAccessible"] == true
            && (report["repositoryEmpty"] == true
                || (report["canRead"] == true && report["keyVerified"] == true));
        let mut document = self.document.lock().unwrap();
        let provider = document["providers"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|provider| provider["id"] == id)
            .unwrap();
        provider["status"] = json!(if healthy { "connected" } else { "error" });
        Ok(())
    }

    fn prepare_faststore_key(
        &self,
        target: &Value,
        source: &Value,
        operation: &str,
    ) -> Result<interfaces::FastStoreProbe> {
        ensure!(source["origin"] == "token", "Expected a token source");
        assert_eq!(source, &self.snapshot()?["providers"][0]);
        assert!(Uuid::parse_str(operation).is_ok());
        let document = self.document.clone();
        let target = target.clone();
        Ok(interfaces::FastStoreProbe {
            access: ProviderAccess {
                managed: None,
                provider_id: "fast-1".into(),
                session: json!({"native_faststore_read_only":true}),
                read_only: true,
                repository_key: [42; 32],
            },
            commit: Box::new(move |report| {
                assert_eq!(report["evidence"], "authenticated_live_catalog");
                let mut doc = document.lock().unwrap();
                let row = &mut doc["providers"][1];
                ensure!(row == &target, "{SECRET}");
                row["repositoryKeyRef"] = json!("repository.import.fast-1");
                row["readOnly"] = json!(true);
                row["status"] = json!("connected");
                row["error"] = Value::Null;
                row["authorityRevision"] = json!(2);
                Ok(())
            }),
        })
    }
    fn grant_provider_write_for_profile(&self, id: &str, profile: &Value) -> Result<()> {
        let mut doc = self.document.lock().unwrap();
        ensure!(
            id == "fast-1" && &doc["providers"][1] == profile,
            "{SECRET}"
        );
        doc["providers"][1]["readOnly"] = json!(false);
        Ok(())
    }
    fn grant_provider_write(&self, _id: &str) -> Result<()> {
        self.writable.store(true, Ordering::SeqCst);
        self.document.lock().unwrap()["providers"][0]["readOnly"] = json!(false);
        Ok(())
    }
    fn provider_writable(&self, id: &str) -> Result<bool> {
        Ok(self.writable.load(Ordering::SeqCst)
            && dto::provider_record(&self.document.lock().unwrap(), id)?["status"] == "connected")
    }
}

#[derive(Clone)]
struct Pending {
    generation: u64,
    selected: BTreeSet<String>,
    snapshot: u64,
}
type SoftwareReadPause = (oneshot::Sender<()>, std::sync::mpsc::Receiver<()>);

struct FakeTracking {
    store: Arc<FakeStore>,
    software_read_pause: Mutex<Option<SoftwareReadPause>>,
    signed: AtomicBool,
    autosave_signed: AtomicBool,
    identity_valid: Arc<AtomicBool>,
    snapshot: AtomicU64,
    acknowledged_revision: AtomicU64,
    require_indexed_capture: AtomicBool,
    pending: Mutex<BTreeMap<String, Pending>>,
    dirty: Mutex<BTreeSet<String>>,
    completed: Mutex<Vec<(String, u64, bool)>>,
    completion_binding_reads: AtomicUsize,
    fail_finalize: AtomicBool,
    preparation_failure: Mutex<Option<quicksave_tracking::UploadPreparationFailure>>,
    source_reads: AtomicUsize,
    finalized: tokio::sync::Notify,
}
impl FakeTracking {
    fn new(store: Arc<FakeStore>) -> Arc<Self> {
        Arc::new(Self {
            store,
            software_read_pause: Mutex::new(None),
            signed: AtomicBool::new(true),
            autosave_signed: AtomicBool::new(false),
            identity_valid: Arc::new(AtomicBool::new(true)),
            snapshot: AtomicU64::new(1),
            acknowledged_revision: AtomicU64::new(0),
            require_indexed_capture: AtomicBool::new(false),
            pending: Mutex::new(BTreeMap::new()),
            dirty: Mutex::new(BTreeSet::from(["file-a".into(), "file-b".into()])),
            completed: Mutex::new(Vec::new()),
            completion_binding_reads: AtomicUsize::new(0),
            fail_finalize: AtomicBool::new(false),
            preparation_failure: Mutex::new(None),
            source_reads: AtomicUsize::new(0),
            finalized: tokio::sync::Notify::new(),
        })
    }
    fn begin(&self, input: &Value) -> Result<Value> {
        if let Some(failure) = *self.preparation_failure.lock().unwrap() {
            return Err(anyhow!(SECRET).context(failure));
        }
        ensure!(self.signed.load(Ordering::SeqCst), "unsigned scope");
        ensure!(self.identity_valid.load(Ordering::SeqCst), "root replaced");
        ensure!(self.pending.lock().unwrap().is_empty(), "already in flight");
        let document = self.store.document.lock().unwrap();
        let record = &document["software"][0];
        let provider = dto::id(input, "providerId")?;
        dto::provider_record(&document, provider)?;
        ensure!(input["softwareId"] == record["id"], "scope changed");
        self.source_reads.fetch_add(1, Ordering::SeqCst);
        let file_ids = input
            .get("fileIds")
            .filter(|value| !value.is_null())
            .cloned()
            .unwrap_or_else(|| json!(["file-a", "file-b"]));
        let selected = file_ids
            .as_array()
            .map(|ids| {
                ids.iter()
                    .map(|id| id.as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_else(|| BTreeSet::from(["file-a".into(), "file-b".into()]));
        ensure!(
            selected
                .iter()
                .all(|id| ["file-a", "file-b"].contains(&id.as_str())),
            "selection outside signed root"
        );
        let work_id = Uuid::new_v4().to_string();
        let generation = record["dirtyGeneration"].as_u64().unwrap();
        let snapshot = self.snapshot.load(Ordering::SeqCst);
        self.pending.lock().unwrap().insert(
            work_id.clone(),
            Pending {
                generation,
                selected,
                snapshot,
            },
        );
        Ok(json!({
            "workId":work_id,"softwareId":"software-1","providerId":provider,
            "generation":generation,"fileIds":file_ids,"roots":native::authority_roots(record)?,
            "captureSource":{"snapshotIdentity":snapshot.to_string(),"changedDirty":true},
        }))
    }
    #[cfg(any(unix, windows))]
    fn acknowledge_revision(&self, revision: u64) {
        let mut document = self.store.document.lock().unwrap();
        let record = &mut document["software"][0];
        record["sourceIdentity"] = json!({"app_id":"stable.product.identity"});
        record["bundleIndexSource"] = json!({
            "revisionId":format!("fixture-revision-{revision}"),"snapshotIdentity":revision.to_string(),
            "trackingScopeHash":"fixture-tracking-scope","fileCount":2,"directoryCount":0,"symlinkCount":0,
        });
        self.require_indexed_capture.store(true, Ordering::SeqCst);
        self.acknowledged_revision.store(revision, Ordering::SeqCst);
    }

    fn changed(&self) {
        self.snapshot.fetch_add(1, Ordering::SeqCst);
        let mut document = self.store.document.lock().unwrap();
        let generation = document["software"][0]["dirtyGeneration"].as_u64().unwrap() + 1;
        document["software"][0]["dirtyGeneration"] = json!(generation);
        document["software"][0]["dirty"] = json!(true);
    }
}
struct FakePin(Arc<AtomicBool>);
impl SourceGuard for FakePin {
    fn verify(&self) -> Result<()> {
        ensure!(self.0.load(Ordering::SeqCst), "native root replaced");
        Ok(())
    }
}
impl ServiceTracking for FakeTracking {
    fn disconnect_provider(
        &self,
        _provider: &str,
        commit: Box<dyn FnOnce() -> Result<Value> + '_>,
    ) -> Result<Value> {
        let result = commit()?;
        self.autosave_signed.store(false, Ordering::SeqCst);
        Ok(result)
    }

    #[cfg(any(unix, windows))]
    fn review_manual_upload(
        &self,
        software: &str,
        provider: &str,
    ) -> Result<Option<interfaces::ManualUploadRevision>> {
        if self.require_indexed_capture.load(Ordering::SeqCst) {
            self.manual_upload_revision(software, provider).map(Some)
        } else {
            Ok(None)
        }
    }
    #[cfg(any(unix, windows))]
    fn manual_upload_revision(
        &self,
        software: &str,
        provider: &str,
    ) -> Result<interfaces::ManualUploadRevision> {
        let revision = self.acknowledged_revision.load(Ordering::SeqCst);
        ensure!(
            software == "software-1" && revision > 0,
            "Synthetic source revision has not been acknowledged"
        );
        native::bound_manual_upload_revision(
            &self.store.document.lock().unwrap()["software"][0],
            provider,
        )
    }
    fn call(&self, method: &str, input: &Value) -> Result<Value> {
        match method {
            "software" => {
                let pause = self.software_read_pause.lock().unwrap().take();
                if let Some((started, resume)) = pause {
                    started.send(()).unwrap();
                    resume.recv_timeout(Duration::from_secs(5)).unwrap();
                }
                let mut record = self.store.document.lock().unwrap()["software"][0].clone();
                if !self.signed.load(Ordering::SeqCst) {
                    record["tracked"] = json!(false);
                    record["autosave"] = json!(false);
                }
                Ok(json!([record]))
            }
            "file_listing" => {
                ensure!(
                    self.signed.load(Ordering::SeqCst),
                    "unsigned persisted roots"
                );
                self.source_reads.fetch_add(1, Ordering::SeqCst);
                Ok(
                    json!({"files":[{"id":"file-a","name":"a.txt","path":"a.txt","directory":false,"size":7,"rootId":"root-1","credentials":SECRET}],"nextCursor":"next-native-page"}),
                )
            }
            "begin_upload" => self.begin(input),
            "prepare_upload_scope" => {
                let mut work = self.begin(input)?;
                work["appId"] = json!("stable.app.identity");
                work["sourceIdentity"] = json!({"app_id":"stable.product.identity"});
                work["automatic"] = json!(false);
                work["captureSource"]["stage"] = json!("awaiting_native_capture_receipt");
                work["captureSource"]["selectionKind"] = json!("selected_nodes");
                work["captureSource"]["metadataSelection"]["metadataIdentity"] =
                    work["captureSource"]["snapshotIdentity"].clone();
                Ok(work)
            }
            "capture_completion_binding" => {
                self.completion_binding_reads.fetch_add(1, Ordering::SeqCst);
                bail!(SECRET);
            }
            "complete_upload" => {
                ensure!(
                    !self.fail_finalize.load(Ordering::SeqCst),
                    "durability failure"
                );
                let id = dto::id(input, "workId")?.to_owned();
                let generation = input["generation"].as_u64().unwrap();
                let success = input["success"].as_bool().unwrap();
                let pending = self
                    .pending
                    .lock()
                    .unwrap()
                    .remove(&id)
                    .ok_or_else(|| anyhow!("unknown work"))?;
                ensure!(generation == pending.generation, "wrong generation");
                if success && self.snapshot.load(Ordering::SeqCst) == pending.snapshot {
                    let mut dirty = self.dirty.lock().unwrap();
                    for selected in pending.selected {
                        dirty.remove(&selected);
                    }
                    self.store.document.lock().unwrap()["software"][0]["dirty"] =
                        json!(!dirty.is_empty());
                }
                self.completed
                    .lock()
                    .unwrap()
                    .push((id, generation, success));
                self.finalized.notify_one();
                Ok(json!({}))
            }
            "set_provider" => {
                let mut document = self.store.document.lock().unwrap();
                document["software"][0]["providerId"] = input["providerId"].clone();
                document["software"][0]["autosave"] = json!(false);
                self.autosave_signed.store(false, Ordering::SeqCst);
                Ok(json!({}))
            }
            "configure_autosave" => {
                ensure!(self.signed.load(Ordering::SeqCst), "tracking unsigned");
                ensure!(self.store.writable.load(Ordering::SeqCst), "read only");
                let enabled = input["enabled"].as_bool().unwrap();
                self.autosave_signed.store(enabled, Ordering::SeqCst);
                self.store.document.lock().unwrap()["software"][0]["autosave"] = json!(enabled);
                Ok(json!({}))
            }
            "verify_autosave_work" => {
                ensure!(
                    self.signed.load(Ordering::SeqCst)
                        && self.autosave_signed.load(Ordering::SeqCst),
                    "no native autosave authority"
                );
                ensure!(
                    self.store.document.lock().unwrap()["software"][0]["providerId"]
                        == input["providerId"],
                    "changed provider"
                );
                Ok(json!({}))
            }
            "verify_upload_authority" => {
                ensure!(
                    self.signed.load(Ordering::SeqCst)
                        && self.identity_valid.load(Ordering::SeqCst),
                    "tracking grant revoked"
                );
                ensure!(
                    self.store
                        .provider_writable(dto::id(input, "providerId")?)?,
                    "provider not writable"
                );
                if input["automatic"] == true {
                    let document = self.store.document.lock().unwrap();
                    let record = &document["software"][0];
                    ensure!(
                        self.autosave_signed.load(Ordering::SeqCst)
                            && record["autosave"] == true
                            && record["providerId"] == input["providerId"],
                        "autosave disabled or provider changed"
                    );
                }
                Ok(json!({}))
            }

            _ => bail!("unsupported synthetic tracker method"),
        }
    }
    fn pin_scope(&self, _record: &Value) -> Result<Arc<dyn SourceGuard>> {
        ensure!(self.signed.load(Ordering::SeqCst), "no tracking grant");
        Ok(Arc::new(FakePin(self.identity_valid.clone())))
    }
    fn shutdown(&self) -> Result<()> {
        Ok(())
    }
}

struct FakeEngine {
    calls: Mutex<Vec<(String, Value)>>,
    statuses: Mutex<BTreeMap<String, Value>>,
    fail_submit: AtomicBool,
    native_capture: AtomicBool,
    hold: AtomicBool,
    healthy: AtomicBool,
    health_failure: Mutex<Option<quicksave_noland::ProviderProbeFailure>>,
    unavailable_status: AtomicBool,
    missing_rclone: AtomicBool,
    oauth_ready: AtomicBool,
    started: tokio::sync::Notify,
    status_seen: tokio::sync::Notify,
    guards: Mutex<BTreeMap<String, PublishGuard>>,
    published: AtomicUsize,
}
impl FakeEngine {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            statuses: Mutex::new(BTreeMap::new()),
            fail_submit: AtomicBool::new(false),
            native_capture: AtomicBool::new(false),
            hold: AtomicBool::new(false),
            healthy: AtomicBool::new(true),
            health_failure: Mutex::new(None),
            unavailable_status: AtomicBool::new(false),
            missing_rclone: AtomicBool::new(false),
            oauth_ready: AtomicBool::new(true),
            started: tokio::sync::Notify::new(),
            status_seen: tokio::sync::Notify::new(),
            guards: Mutex::new(BTreeMap::new()),
            published: AtomicUsize::new(0),
        })
    }
    fn count(&self, method: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(name, _)| name == method)
            .count()
    }
    fn complete(&self) {
        let guards = self.guards.lock().unwrap().clone();
        for (id, status) in self.statuses.lock().unwrap().iter_mut() {
            if dto::terminal(status) {
                continue;
            }
            let allowed = guards.get(id).is_none_or(|guard| guard().is_ok());
            status["state"] = json!(if allowed { "completed" } else { "failed" });
            if allowed {
                self.published.fetch_add(1, Ordering::SeqCst);
            }
            status["canCancel"] = json!(false);
        }
    }
}
impl ServiceEngine for FakeEngine {
    fn rich_catalog_supported(&self) -> bool {
        true
    }

    fn native_capture_supported(&self) -> bool {
        self.native_capture.load(Ordering::SeqCst)
    }
    #[cfg(any(unix, windows))]
    fn upload_captured_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
        _: Arc<dyn quicksave_noland::capture_control::NativeCaptureController>,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            ensure!(
                self.hold.load(Ordering::SeqCst),
                "Fixture never simulates successful receipt capture"
            );
            guard()?;
            self.upload_guarded(access, selection, guard).await
        })
    }
    fn shutdown<'a>(&'a self) -> NativeFuture<'a, ()> {
        Box::pin(async move {
            ensure!(
                self.statuses.lock().unwrap().values().all(dto::terminal),
                "Synthetic native work is still active"
            );
            Ok(())
        })
    }
    fn delete_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            guard()?;
            self.guards
                .lock()
                .unwrap()
                .insert(dto::id(&selection, "operationId")?.to_owned(), guard);
            self.call("delete", Some(access), selection).await
        })
    }
    fn recover_restore_local<'a>(
        &'a self,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            guard()?;
            self.guards
                .lock()
                .unwrap()
                .insert(dto::id(&selection, "operationId")?.to_owned(), guard);
            self.call("recover_restore_local", None, selection).await
        })
    }
    fn download_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            guard()?;
            self.guards
                .lock()
                .unwrap()
                .insert(dto::id(&selection, "operationId")?.to_owned(), guard);
            self.call("download", Some(access), selection).await
        })
    }
    fn prepare_provider_destination<'a>(
        &'a self,
        access: ProviderAccess,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        if access.session["provider"] == "google_drive" {
            return self.create_drive_folder(access, guard);
        }
        Box::pin(async move {
            guard()?;
            ensure!(
                !access.read_only,
                "fixture requires an approved writable profile"
            );
            self.calls.lock().unwrap().push((
                "prepare_provider_destination".into(),
                json!({"kind":access.session["provider"],"root":access.session["root"]}),
            ));
            Ok(
                json!({"providerId":access.provider_id,"canList":true,"canRead":false,
                "repositoryAccessible":true,"repositoryEmpty":true,"keyVerified":false,"error":null}),
            )
        })
    }
    fn create_drive_folder<'a>(
        &'a self,
        access: ProviderAccess,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            guard()?;
            ensure!(
                !access.read_only,
                "fixture requires an approved writable profile"
            );
            self.calls
                .lock()
                .unwrap()
                .push(("create_drive_folder".into(), json!({})));
            Ok(
                json!({"providerId":access.provider_id,"canList":true,"canRead":false,
                "repositoryAccessible":true,"repositoryEmpty":true,"keyVerified":false,"error":null}),
            )
        })
    }
    fn upload_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            self.guards
                .lock()
                .unwrap()
                .insert(dto::id(&selection, "operationId")?.to_owned(), guard);
            self.call("upload", Some(access), selection).await
        })
    }
    fn retry_guarded<'a>(&'a self, id: &'a str, guard: PublishGuard) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            self.guards.lock().unwrap().insert(id.to_owned(), guard);
            self.call("retry", None, json!({"operationId":id})).await
        })
    }
    fn call<'a>(
        &'a self,
        method: &'a str,
        access: Option<ProviderAccess>,
        input: Value,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_owned(), input.clone()));
            match method {
                "preflight" => {
                    ensure!(
                        !self.missing_rclone.load(Ordering::SeqCst),
                        "bundled rclone executable is missing"
                    );
                    Ok(
                        json!({"available":true,"oauthRefreshPersistence":self.oauth_ready.load(Ordering::SeqCst)}),
                    )
                }
                "register" | "reattach" => Ok(json!({})),
                "upload" | "download" | "delete" => {
                    if method == "upload" {
                        ensure!(
                            access
                                .as_ref()
                                .is_some_and(|access| input["providerId"] == access.provider_id),
                            "Synthetic access/selection mismatch"
                        );
                    }
                    if self.fail_submit.load(Ordering::SeqCst) {
                        bail!(SECRET);
                    }
                    let id = input["operationId"].as_str().unwrap().to_owned();
                    let held = self.hold.load(Ordering::SeqCst);
                    let allowed = self
                        .guards
                        .lock()
                        .unwrap()
                        .get(&id)
                        .is_none_or(|guard| guard().is_ok());
                    if !held && allowed {
                        self.published.fetch_add(1, Ordering::SeqCst);
                    }
                    self.statuses.lock().unwrap().insert(id.clone(),json!({
                        "id":id,"kind":if method == "delete" {"delete"} else {method},
                        "state":if held {"running"} else if allowed {"completed"} else {"failed"},
                        "name":"Synthetic storage operation","canCancel":true,
                        "completedBytes":3,"totalBytes":7,"detail":{"private":SECRET},
                    }));
                    self.started.notify_one();
                    Ok(json!({"operationId":id}))
                }
                "status" | "joined_status" => {
                    self.status_seen.notify_one();
                    ensure!(!self.unavailable_status.load(Ordering::SeqCst), SECRET);
                    self.statuses
                        .lock()
                        .unwrap()
                        .get(dto::id(&input, "operationId")?)
                        .cloned()
                        .ok_or_else(|| anyhow!(SECRET))
                }
                "recent" => Ok(json!([])),
                "cancel" => {
                    let id = dto::id(&input, "operationId")?.to_owned();
                    let mut statuses = self.statuses.lock().unwrap();
                    let status = statuses
                        .get_mut(&id)
                        .ok_or_else(|| anyhow!("unknown synthetic op"))?;
                    if !dto::terminal(status) {
                        status["state"] = json!("cancelled");
                    }
                    Ok(status.clone())
                }
                "retry" => {
                    let id = dto::id(&input, "operationId")?.to_owned();
                    let allowed = self
                        .guards
                        .lock()
                        .unwrap()
                        .get(&id)
                        .is_none_or(|guard| guard().is_ok());
                    let mut statuses = self.statuses.lock().unwrap();
                    let status = statuses
                        .get_mut(&id)
                        .ok_or_else(|| anyhow!("unknown synthetic op"))?;
                    status["state"] = json!(if allowed { "completed" } else { "failed" });
                    if allowed {
                        self.published.fetch_add(1, Ordering::SeqCst);
                    }
                    self.started.notify_one();
                    Ok(json!({"operationId":id}))
                }
                "health_check" => {
                    ensure!(
                        !self.missing_rclone.load(Ordering::SeqCst),
                        "bundled rclone executable is missing"
                    );
                    if let Some(failure) = *self.health_failure.lock().unwrap() {
                        return Err(anyhow!(failure).context(SECRET));
                    }
                    let good = self.healthy.load(Ordering::SeqCst);
                    if let Some(candidate) = access.as_ref().filter(|a| a.provider_id == "fast-1") {
                        assert!(candidate.read_only && candidate.repository_key == [42; 32]);
                        return Ok(
                            json!({"providerId":"fast-1","canList":true,"canRead":true,"repositoryAccessible":true,"repositoryEmpty":!good,"keyVerified":true,"evidence":"authenticated_live_catalog"}),
                        );
                    }
                    Ok(
                        json!({"providerId":access.as_ref().map(|access| &access.provider_id),"canList":good,"canRead":good,"repositoryAccessible":good,"repositoryEmpty":false,"keyVerified":good,"credentials":SECRET}),
                    )
                }
                "preview_delete" => Ok(synthetic_deletion_preview(&input)),
                "preview_restore" => Ok(
                    json!({"previewId":"restore-preview-1","requiresOverwriteAcknowledgement":false,"frozenPlanFingerprint":"b".repeat(64),
                    "fileCount":1,"logicalBytes":7,"conflictCount":0,
                    "roots":[{"id":"root-1","path":input["destination"]}]}),
                ),
                "restore_preview_scope" => Ok(
                    json!({"previewId":"restore-preview-1","frozenPlanFingerprint":"b".repeat(64)}),
                ),
                "restore_recovery_scope" => Ok(json!({
                    "operationId":input["operationId"],"providerId":"provider-1",
                    "frozenPlanFingerprint":"c".repeat(64),"roots":[{"path":synthetic_path("/synthetic/original-restore-target")}],
                    "summary":"Recover only original owned local restore outputs. No cloud connection or download is authorized.",
                })),
                "recover_restore_local" => {
                    Ok(json!({"operationId":input["operationId"],"retained":0,"recovered":true}))
                }
                "catalog" => Ok(catalog::tests::provider_fixture("provider-1")),
                "files" => Ok(json!({"files":[],"nextCursor":"2"})),
                _ => bail!("unsupported synthetic engine method"),
            }
        })
    }
}
struct FakeDiscovery;
impl ServiceDiscovery for FakeDiscovery {
    fn tracking_scope(&self) -> Result<Value> {
        Ok(json!({"baseDirectories":[synthetic_path("/synthetic/programs")]}))
    }
    fn applications(&self) -> Result<Value> {
        Ok(json!({"applications":[{
            "identity":{"product":{"kind":"mac_bundle_identifier","id":"discovered.app"},"install":{"location":"/synthetic/not-approved"}},
            "display_name":"Discovered only","root_candidates":[{"path":"/synthetic/not-approved"}],
        }]}))
    }
}
struct Fixture {
    service: Arc<WorkspaceService>,
    store: Arc<FakeStore>,
    tracker: Arc<FakeTracking>,
    engine: Arc<FakeEngine>,
}
impl Fixture {
    fn new(read_only: bool) -> Self {
        let store = FakeStore::new(read_only);
        let tracker = FakeTracking::new(store.clone());
        let engine = FakeEngine::new();
        let service = WorkspaceService::with_components(
            store.clone(),
            engine.clone(),
            tracker.clone(),
            Arc::new(FakeDiscovery),
        )
        .unwrap();
        Self {
            service,
            store,
            tracker,
            engine,
        }
    }
    #[cfg(any(unix, windows))]
    async fn start_receipt_upload(&self) -> (Value, Arc<Mutex<Vec<u8>>>) {
        let (trace, output) = UploadTrace::recording();
        *self.service.test_upload_trace.lock().unwrap() = Some(trace);
        self.engine.native_capture.store(true, Ordering::SeqCst);
        self.engine.hold.store(true, Ordering::SeqCst);
        self.tracker.acknowledge_revision(1);
        let mut params = upload();
        params["fileIds"] = json!(["file-a"]);
        let approval = self
            .service
            .approval_scope("upload", &params)
            .await
            .unwrap();
        params["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
        let operation = self
            .service
            .execute_authorized("upload", params)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), self.engine.started.notified())
            .await
            .unwrap();
        (operation, output)
    }

    async fn join(&self) {
        let tasks = std::mem::take(&mut *self.service.tasks.lock().unwrap());
        for task in tasks {
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("bounded synthetic operation")
                .unwrap();
        }
    }
    async fn idle(&self) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = self.service.lifetime.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if !self.service.shutdown_blocked() {
                    break;
                }
                changed.await;
            }
        })
        .await
        .unwrap();
    }
}
fn upload() -> Value {
    json!({"softwareId":"software-1","providerId":"provider-1"})
}

fn upload_trace_events(output: &Mutex<Vec<u8>>) -> Vec<String> {
    let output = output.lock().unwrap();
    let log = std::str::from_utf8(&output).unwrap();
    assert!(!log.contains(SECRET));
    log.lines()
        .map(|line| {
            assert!(line.len() <= 256);
            let (_, event) = line.split_once(" action=upload ").unwrap();
            let (event, timing) = event.split_once(" elapsed_ms=").unwrap();
            if let Some((_, reason)) = timing.split_once(" reason=") {
                format!("{event} reason={reason}")
            } else {
                event.to_owned()
            }
        })
        .collect()
}

#[test]
fn upload_trace_bounds_outages_and_monitor_cancel_requests() {
    let (mut trace, output) = UploadTrace::recording();
    trace.stage("native_transfer");
    trace.status_available();
    for _ in 0..100 {
        trace.status_unavailable(StatusOutage::Unavailable);
        trace.native_cancel_requested(NativeCancelCause::PublicationGuard);
    }
    trace.status_unavailable(StatusOutage::InvalidProjection);
    trace.status_available();
    trace.status_available();
    for _ in 0..100 {
        trace.status_unavailable(StatusOutage::InvalidProjection);
        trace.status_available();
    }
    trace.native_terminal("cancelled", None);
    trace.worker_result("cancelled");
    assert_eq!(
        upload_trace_events(&output),
        [
            "stage=validate_source_scope outcome=started",
            "stage=native_transfer outcome=started",
            "stage=native_status outcome=unavailable",
            "stage=native_cancel_request outcome=publication_guard",
            "stage=native_status outcome=recovered",
            "stage=native_status outcome=invalid_projection",
            "stage=native_status outcome=recovered",
            "stage=native_status outcome=invalid_projection",
            "stage=native_status outcome=recovered",
            "stage=native_status outcome=outage_reporting_limited",
            "stage=native_terminal outcome=cancelled",
            "stage=upload_result outcome=cancelled",
        ]
    );
}

#[test]
fn upload_trace_separates_native_completion_from_worker_verification() {
    let (mut trace, output) = UploadTrace::recording();
    trace.native_terminal(SECRET, None);
    trace.native_terminal("completed", Some(NativeUploadFailure::Unknown));
    trace.stage("verify_capture_receipt");
    trace.stage_failed();
    trace.worker_result("failed");
    assert_eq!(
        upload_trace_events(&output),
        [
            "stage=validate_source_scope outcome=started",
            "stage=native_terminal outcome=completed",
            "stage=verify_capture_receipt outcome=started",
            "stage=verify_capture_receipt outcome=failed",
            "stage=upload_result outcome=failed",
        ]
    );

    let (mut trace, output) = UploadTrace::recording();
    trace.native_terminal("completed", None);
    trace.stage("finalize_tracking");
    trace.worker_result("completed");
    assert_eq!(
        upload_trace_events(&output),
        [
            "stage=validate_source_scope outcome=started",
            "stage=native_terminal outcome=completed",
            "stage=finalize_tracking outcome=started",
            "stage=upload_result outcome=verified",
        ]
    );
}

#[test]
fn capture_preparation_error_reports_fixed_actionable_reason_without_private_cause() {
    use quicksave_tracking::UploadPreparationFailure as Failure;
    let error = anyhow!(SECRET).context(Failure::UnresolvedRoots);
    let message = dto::engine_error(&error);
    assert_eq!(message, Failure::UnresolvedRoots.message());
    assert_eq!(Failure::approved_message(message), Some(message));
    assert!(Failure::approved_message(&format!("{message} {SECRET}")).is_none());
    let (mut trace, output) = UploadTrace::recording();
    trace.stage("prepare_capture");
    trace.stage_failed_with_reason(
        error
            .downcast_ref::<Failure>()
            .copied()
            .map(Failure::reason),
    );
    trace.worker_result("failed");
    let captured = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    assert!(captured.contains("reason=unresolved_roots"));
    assert!(!captured.contains(SECRET));
}

#[test]
fn native_upload_admission_errors_keep_the_fixed_reason_without_private_details() {
    use NativeUploadFailure as Failure;
    let storage_full = anyhow!(std::io::Error::new(std::io::ErrorKind::StorageFull, SECRET));
    assert_eq!(
        Failure::RetryStorageUnavailable.at_admission(&storage_full),
        Failure::LocalStorageFull
    );
    assert_eq!(
        Failure::RetryStorageUnavailable.at_admission(&anyhow!(SECRET)),
        Failure::RetryStorageUnavailable
    );
    let (mut trace, output) = UploadTrace::recording();
    trace.stage("submit_native_transfer");
    for failure in [
        Failure::RetryAuditExpired,
        Failure::RetryAuthorizationChanged,
        Failure::LocalStorageFull,
        Failure::RetryRecordUnavailable,
        Failure::RetryStorageUnavailable,
        Failure::SubmissionUnverified,
    ] {
        let error = anyhow!(SECRET).context(failure);
        assert_eq!(
            Failure::RetryStorageUnavailable.at_admission(&error),
            failure
        );
        assert_eq!(dto::engine_error(&error), failure.message());
        assert_eq!(Failure::from_message(failure.message()), Some(failure));
        assert!(Failure::from_message(&format!("{} {SECRET}", failure.message())).is_none());
        trace.stage_failed_with_reason(Some(failure.reason()));
    }
    let captured = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    assert!(captured.contains("reason=retry_audit_expired"));
    assert!(captured.contains("reason=local_storage_full"));
    assert!(!captured.contains(SECRET));
}

#[test]
fn upload_trace_records_native_guard_rejection_once_without_changing_the_guard_result() {
    let (trace, output) = UploadTrace::recording();
    let calls = Arc::new(AtomicUsize::new(0));
    let guard = trace.watch_native_guard({
        let calls = calls.clone();
        Arc::new(move || {
            ensure!(calls.fetch_add(1, Ordering::SeqCst) == 0, SECRET);
            Ok(())
        })
    });
    guard().unwrap();
    for _ in 0..10 {
        assert_eq!(guard().unwrap_err().to_string(), SECRET);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 11);
    trace.native_terminal(
        "failed",
        Some(NativeUploadFailure::PublicationAuthorityUnverified),
    );
    trace.worker_result("failed");
    assert_eq!(
        upload_trace_events(&output),
        [
            "stage=validate_source_scope outcome=started",
            "stage=native_publication_guard outcome=rejected",
            "stage=native_terminal outcome=failed reason=publication_authority_unverified",
            "stage=upload_result outcome=failed",
        ]
    );
}

#[tokio::test]
async fn unavailable_history_does_not_hide_local_tracking_or_admit_new_data_operations() {
    let fixture = Fixture::new(false);
    fixture
        .service
        .history_initialization_failed
        .store(true, Ordering::Release);
    let dashboard = fixture.service.dashboard().await.unwrap();
    assert_eq!(dashboard["activityUnavailable"], true);
    assert!(dashboard["activityIssue"]
        .as_str()
        .unwrap()
        .contains("retained"));
    assert!(!dashboard["software"].as_array().unwrap().is_empty());
    assert!(fixture.service.activities().await.is_err());
    assert!(fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .is_err());
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn configuration_is_not_connection_and_discovery_is_not_tracking() {
    let fixture = Fixture::new(false);
    fixture.store.document.lock().unwrap()["providers"][0]["status"] = json!("connecting");
    let dashboard = fixture.service.query("dashboard", json!({})).await.unwrap();
    assert_eq!(dashboard["providers"][0]["status"], "connecting");
    assert_eq!(dashboard["summary"]["connectedProviders"], 0);
    assert!(!dashboard["software"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["name"] == "Discovered only"));
    assert_eq!(dashboard["software"].as_array().unwrap().len(), 1);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert!(!dashboard.to_string().contains(SECRET));
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn removed_noland_import_actions_and_preview_are_rejected() {
    let fixture = Fixture::new(false);
    let service = &fixture.service;
    let before = fixture.store.snapshot().unwrap();
    for (action, params) in [
        ("discover_noland_import", json!({})),
        ("import_noland", json!({"sourceId":"native-source-1"})),
        (
            "import_noland",
            json!({"stateFile":synthetic_path("/synthetic/source/state.json")}),
        ),
    ] {
        assert!(service.approval_scope(action, &params).await.is_err());
        assert!(service.execute_authorized(action, params).await.is_err());
    }
    assert!(service
        .query("noland_import_preview", json!({}))
        .await
        .is_err());
    assert_eq!(fixture.store.snapshot().unwrap(), before);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn local_restore_recovery_never_connects_or_retries_a_disconnected_provider() {
    let fixture = Fixture::new(true);
    fixture.engine.missing_rclone.store(true, Ordering::SeqCst);
    fixture.store.document.lock().unwrap()["providers"][0]["status"] = json!("disconnected");
    let original = uuid::Uuid::new_v4().to_string();
    let params = json!({"operationId":original});
    let scope = fixture
        .service
        .approval_scope("recover_restore", &params)
        .await
        .unwrap();
    assert_eq!(scope["restore"]["operationId"], original);
    assert_eq!(scope["restore"]["requestedOperationId"], original);
    assert!(scope.get("provider").is_none());
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    let result = fixture
        .service
        .execute_authorized("recover_restore", params)
        .await
        .unwrap();
    assert_eq!(result["recovery"]["operationId"], original);
    assert_eq!(result["recovery"]["recovered"], true);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.engine.published.load(Ordering::SeqCst), 0);
    {
        let calls = fixture.engine.calls.lock().unwrap();
        assert!(calls.iter().all(|(method, _)| matches!(
            method.as_str(),
            "restore_recovery_scope" | "recover_restore_local"
        )));
    }
    assert!(
        fixture.engine.guards.lock().unwrap()[&original]().is_err(),
        "Recovery authority must expire when the owned local recovery returns"
    );
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn faststore_preview_never_authorizes_a_download() {
    let f = Fixture::new(true);
    f.store.document.lock().unwrap()["providers"][0]["kind"] = json!("faststore");
    let mut plan = json!({"providerId":"provider-1","bundleId":"b","appId":"a",
        "destination":synthetic_path("/synthetic/native-target"),"mode":"replace"});
    assert!(f.service.prepare_restore(plan.clone()).await.is_err());
    assert_eq!(f.store.access_reads.load(Ordering::SeqCst), 0);
    plan["mode"] = json!("create_new");
    let preview = f.service.prepare_restore(plan).await.unwrap();
    assert_eq!(preview["files"], 1);
    let request = json!({"restorePreviewId":preview["previewId"],"overwriteAcknowledgement":false});
    assert!(f
        .service
        .approval_scope("download", &request)
        .await
        .is_err());
    assert!(f
        .service
        .execute_authorized("download", request)
        .await
        .is_err());
    assert_eq!(f.engine.count("restore_preview_scope"), 0);
    f.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn native_previews_match_renderer_contract_without_exposing_engine_authority() {
    let fixture = Fixture::new(true);
    let disabled = fixture
        .service
        .query("app_tracking", json!({}))
        .await
        .unwrap();
    assert_eq!(disabled["enabled"], false);
    assert_eq!(disabled["scanning"], false);
    assert_eq!(disabled["completedApps"], 0);
    assert_eq!(disabled["totalApps"], 0);
    let preview = fixture
        .service
        .execute_authorized(
            "preview_restore",
            json!({
                "providerId":"provider-1","bundleId":"b","appId":"a",
                "destination":synthetic_path("/synthetic/native-target"),"mode":"create_new",
            }),
        )
        .await
        .unwrap();
    assert_eq!(preview["files"], 1);
    assert_eq!(preview["bytes"], 7);
    assert_eq!(preview["conflicts"], json!([]));
    assert_eq!(preview["requiresOverwriteAcknowledgement"], false);
    assert!(preview.get("device_mac").is_none());
    assert!(preview.get("manifest").is_none());
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn reauthorization_keeps_provider_scope_private_and_requires_fresh_health() {
    let fixture = Fixture::new(true);
    let request = json!({"providerId":"provider-1","credentials":{"type":"access_key",
        "value":{"access_key_id":"synthetic","secret_access_key":SECRET}}});
    let approved = fixture
        .service
        .approval_scope("reauthorize_provider", &request)
        .await
        .unwrap();
    assert_eq!(approved["provider"]["id"], "provider-1");
    assert!(!approved.to_string().contains(SECRET));
    let result = fixture
        .service
        .execute_authorized("reauthorize_provider", request)
        .await
        .unwrap();
    fixture.join().await;
    let activity = fixture
        .service
        .operation(result["operationId"].as_str().unwrap())
        .await
        .unwrap();
    assert_eq!(activity["state"], "completed", "{activity}");
    assert!(!activity.to_string().contains(SECRET));
    assert_eq!(
        fixture.store.document.lock().unwrap()["software"][0]["autosave"],
        false
    );
    assert_eq!(
        fixture.store.document.lock().unwrap()["providers"][0]["readOnly"],
        true
    );
    assert!(fixture
        .engine
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|(method, _)| method == "health_check"));
    assert!(!fixture
        .engine
        .calls
        .lock()
        .unwrap()
        .iter()
        .any(|(_, input)| input.to_string().contains(SECRET)));
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn approved_boolean_is_not_authority_and_oauth_never_fakes_success() {
    let fixture = Fixture::new(false);
    let mut params = upload();
    params["approved"] = json!(true);
    assert!(fixture
        .service
        .execute_authorized("upload", params)
        .await
        .is_err());
    let error = fixture
        .service
        .execute_authorized(
            "connect_oauth",
            json!({"kind":"drive","name":"Synthetic OAuth"}),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("PKCE"));
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.engine.count("upload"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn approval_scope_is_deterministic_vault_free_and_binds_scope() {
    let fixture = Fixture::new(false);
    let before = fixture
        .service
        .approval_scope("upload", &upload())
        .await
        .unwrap();
    let again = fixture
        .service
        .approval_scope("upload", &upload())
        .await
        .unwrap();
    assert_eq!(before, again);
    assert_eq!(
        before["software"]["roots"][0]["path"],
        synthetic_path("/synthetic/approved")
    );
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    fixture.store.document.lock().unwrap()["software"][0]["roots"][0]["allowedFiles"] =
        json!(["one.txt"]);
    let after = fixture
        .service
        .approval_scope("upload", &upload())
        .await
        .unwrap();
    assert_ne!(before["scopeFingerprint"], after["scopeFingerprint"]);
    let mut stale = upload();
    stale["_scopeFingerprint"] = before["scopeFingerprint"].clone();
    assert!(fixture
        .service
        .execute_authorized("upload", stale)
        .await
        .is_err());
    assert_eq!(fixture.engine.count("upload"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_new_tracking_approval_shows_default_installation_and_runtime_scope() {
    let fixture = Fixture::new(false);
    let default = fixture
        .service
        .approval_scope("enable_app_tracking", &json!({"enabled":true}))
        .await
        .unwrap();
    let opt_out = fixture
        .service
        .approval_scope(
            "enable_app_tracking",
            &json!({
                "enabled":true,"roles":["save","config"],
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        default["enrollment"]["roles"],
        json!(["config", "installation", "runtime", "save"])
    );
    assert!(default["enrollment"]["summary"]
        .as_str()
        .unwrap()
        .contains("installation files, runtime files, saves, settings"));
    assert_eq!(opt_out["enrollment"]["roles"], json!(["config", "save"]));
    assert!(opt_out["enrollment"]["summary"]
        .as_str()
        .unwrap()
        .starts_with("Selected coverage: saves, settings."));
    assert_ne!(default["scopeFingerprint"], opt_out["scopeFingerprint"]);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn tracking_reapproval_scope_binds_prior_policy_and_inherited_provider() {
    let fixture = Fixture::new(false);
    let request = json!({"enabled":true,"roles":["installation","save","config","runtime"]});
    fixture.store.document.lock().unwrap()["settings"] = json!({"appTracking":{
        "policyScope":{"policyId":"prior-policy","providerId":"provider-1"},
        "policyGrant":{"opaque":"prior-grant"}
    }});
    let before = fixture
        .service
        .approval_scope("enable_app_tracking", &request)
        .await
        .unwrap();
    assert_eq!(before["provider"]["id"], "provider-1");
    assert_eq!(
        before,
        fixture
            .service
            .approval_scope("enable_app_tracking", &request)
            .await
            .unwrap()
    );
    fixture.store.document.lock().unwrap()["providers"][0]["prefix"] = json!("changed");
    let changed_provider = fixture
        .service
        .approval_scope("enable_app_tracking", &request)
        .await
        .unwrap();
    assert_ne!(
        before["scopeFingerprint"],
        changed_provider["scopeFingerprint"]
    );
    fixture.store.document.lock().unwrap()["settings"]["appTracking"]["policyGrant"] =
        json!({"opaque":"replacement-grant"});
    let changed_policy = fixture
        .service
        .approval_scope("enable_app_tracking", &request)
        .await
        .unwrap();
    assert_ne!(
        changed_provider["scopeFingerprint"],
        changed_policy["scopeFingerprint"]
    );
    let mut stale = request;
    stale["_scopeFingerprint"] = changed_provider["scopeFingerprint"].clone();
    let error = fixture
        .service
        .execute_authorized("enable_app_tracking", stale)
        .await
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("approved workspace scope changed"));
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    fixture.service.shutdown().await.unwrap();
}

async fn provider_ticket(
    service: &WorkspaceService,
    action: &str,
    mut params: Value,
) -> (Value, Value) {
    let scope = service.approval_scope(action, &params).await.unwrap();
    params["_scopeFingerprint"] = scope["scopeFingerprint"].clone();
    (params, scope)
}

#[tokio::test]
async fn signed_credentials_connect_prepares_exact_native_destinations() {
    for (kind, bucket, path, fields, expected_prefix) in [
        ("amazon_s3", Some("fixture-bucket"), None, json!({}), ""),
        (
            "backblaze_b2",
            Some("fixture-bucket"),
            Some("///"),
            json!({}),
            "",
        ),
        (
            "cloudflare_r2",
            Some("fixture-bucket"),
            Some("/Backups/"),
            json!({"account_id":"0123456789abcdef0123456789abcdef"}),
            "Backups",
        ),
        (
            "wasabi",
            Some("fixture-bucket"),
            Some("/Backup Data/"),
            json!({}),
            "Backup Data",
        ),
        (
            "digital_ocean_spaces",
            Some("fixture-bucket"),
            Some(""),
            json!({"region":"nyc3"}),
            "",
        ),
        (
            "generic_s3",
            Some("fixture-bucket"),
            Some("nested/exact/"),
            json!({"endpoint":"https://storage.invalid"}),
            "nested/exact",
        ),
        (
            "google_cloud_storage",
            Some("fixture-bucket"),
            Some("   "),
            json!({"project_number":"123456789"}),
            "",
        ),
        ("azure_blob", Some("fixture-bucket"), None, json!({}), ""),
        (
            "sftp",
            None,
            None,
            json!({"remote_path":"/srv/backup///","host":"sftp.invalid"}),
            "/srv/backup",
        ),
        (
            "webdav",
            None,
            None,
            json!({"url":"https://storage.invalid"}),
            "QuickSave",
        ),
    ] {
        let fixture = Fixture::new(false);
        let request = json!({"kind":kind,"name":"Synthetic", "bucket":bucket,"prefix":path,
            "fields":fields,"credentials":{"secret":SECRET}});
        let (params, scope) = provider_ticket(&fixture.service, "connect_provider", request).await;
        let canonical = if kind == "digital_ocean_spaces" {
            "digitalocean_spaces"
        } else {
            kind
        };
        assert_eq!(
            scope["providerSetup"],
            json!({"kind":canonical,"bucket":bucket,"prefix":expected_prefix})
        );
        assert!(!scope.to_string().contains(SECRET));
        assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
        let accepted = fixture
            .service
            .execute_authorized("connect_provider", params)
            .await
            .unwrap();
        fixture.join().await;
        assert_eq!(
            fixture.service.query("operation", accepted).await.unwrap()["state"],
            "completed",
            "{kind}"
        );
        let expected_root = match (bucket, expected_prefix) {
            (None, prefix) => prefix.to_owned(),
            (Some(bucket), "") => bucket.to_owned(),
            (Some(bucket), prefix) => format!("{bucket}/{prefix}"),
        };
        assert!(fixture
            .engine
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|(method, scope)| method == "prepare_provider_destination"
                && *scope == json!({"kind":canonical,"root":expected_root})));
        assert_eq!(fixture.engine.count("health_check"), 0);
        assert_eq!(fixture.engine.count("upload"), 0);
        fixture.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn setup_rejects_tampered_action_kind_destination_and_native_session_before_transport() {
    let fixture = Fixture::new(false);
    let (params, _) = provider_ticket(
        &fixture.service,
        "connect_provider",
        json!({
            "kind":"generic_s3","name":"Synthetic","bucket":"fixture-bucket","prefix":"approved",
            "fields":{"endpoint":"https://storage.invalid"},"credentials":{"secret":SECRET},
        }),
    )
    .await;
    for (field, changed) in [
        ("kind", "amazon_s3"),
        ("bucket", "wrong-bucket"),
        ("prefix", "changed"),
    ] {
        let mut tampered = params.clone();
        tampered[field] = json!(changed);
        assert!(fixture
            .service
            .execute_authorized("connect_provider", tampered)
            .await
            .is_err());
    }
    assert!(fixture
        .service
        .execute_authorized(
            "verify_provider",
            json!({
                "providerId":"provider-1","_scopeFingerprint":params["_scopeFingerprint"],
            })
        )
        .await
        .is_err());
    let mut injected = params.clone();
    injected["_approvedProviderSetup"] =
        json!({"kind":"generic_s3","bucket":"wrong-bucket","prefix":"changed"});
    assert!(fixture
        .service
        .execute_authorized("connect_provider", injected)
        .await
        .is_err());
    assert_eq!(fixture.engine.count("preflight"), 0);
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);

    *fixture.store.setup_session_override.lock().unwrap() = Some(json!({
        "provider":"generic_s3","backend_type":"s3","root":"wrong-bucket/approved",
    }));
    let accepted = fixture
        .service
        .execute_authorized("connect_provider", params)
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(
        fixture.service.query("operation", accepted).await.unwrap()["state"],
        "failed"
    );
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.engine.count("prepare_provider_destination"), 0);
    assert_eq!(fixture.engine.count("health_check"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn connect_requires_actual_native_health_evidence() {
    let fixture = Fixture::new(false);
    fixture.engine.healthy.store(false, Ordering::SeqCst);
    let result = fixture
        .service
        .execute_authorized(
            "connect_provider",
            json!({"kind":"s3","name":"Synthetic","credentials":{"secret":SECRET}}),
        )
        .await
        .unwrap();
    fixture.join().await;
    let activity = fixture.service.query("operation", result).await.unwrap();
    assert_eq!(activity["state"], "failed");
    let dashboard = fixture.service.query("dashboard", json!({})).await.unwrap();
    assert_ne!(dashboard["providers"][0]["status"], "connected");
    assert_eq!(fixture.engine.count("health_check"), 1);
    assert!(!activity.to_string().contains(SECRET));
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn disconnect_returns_committed_provider_without_reading_dashboard() {
    let fixture = Fixture::new(false);
    let (started, _software_read) = oneshot::channel();
    let (resume, blocked) = std::sync::mpsc::channel();
    *fixture.tracker.software_read_pause.lock().unwrap() = Some((started, blocked));
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        fixture
            .service
            .execute_authorized("disconnect_provider", json!({"providerId":"provider-1"})),
    )
    .await;
    let _ = resume.send(());
    assert!(fixture
        .tracker
        .software_read_pause
        .lock()
        .unwrap()
        .take()
        .is_some());
    let receipt = result.unwrap().unwrap();
    assert_eq!(receipt["provider"]["id"], "provider-1");
    assert_eq!(receipt["provider"]["status"], "disconnected");
    assert!(receipt["affectedSoftwareIds"].is_array());
    assert!(receipt.get("summary").is_none());
    assert!(!fixture.store.writable.load(Ordering::SeqCst));
}

#[tokio::test]
async fn initial_provider_check_shows_repository_recovery_on_the_saved_profile() {
    use quicksave_noland::ProviderProbeFailure::MissingCatalogHead;
    let fixture = Fixture::new(false);
    *fixture.engine.health_failure.lock().unwrap() = Some(MissingCatalogHead);
    let accepted = fixture.service.execute_authorized("connect_provider", json!({
        "kind":"backblaze_b2","name":"Synthetic","bucket":"test-bucket","credentials":{"secret":SECRET},
    })).await.unwrap();
    fixture.join().await;
    let operation = fixture.service.query("operation", accepted).await.unwrap();
    let dashboard = fixture.service.query("dashboard", json!({})).await.unwrap();
    let profile = &dashboard["providers"][0];
    assert_eq!(operation["state"], "failed");
    assert_eq!(operation["providerId"], profile["id"]);
    assert_eq!(operation["error"], MissingCatalogHead.message());
    assert_eq!(profile["status"], "error");
    assert_eq!(profile["error"], MissingCatalogHead.message());
    assert_eq!(profile["repositoryRecoveryRequired"], true);
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.engine.count("health_check"), 1);
    assert!(!dashboard.to_string().contains(SECRET));
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn real_health_completion_can_report_connected() {
    let fixture = Fixture::new(false);
    fixture
        .service
        .execute_authorized(
            "connect_provider",
            json!({"kind":"s3","name":"Synthetic","credentials":{"secret":SECRET}}),
        )
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(
        fixture.service.query("dashboard", json!({})).await.unwrap()["providers"][0]["status"],
        "connected"
    );
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn dashboard_uses_verified_provider_state_when_connection_finishes_during_inventory_read() {
    let fixture = Fixture::new(false);
    fixture.store.document.lock().unwrap()["providers"][0]["status"] = json!("connecting");
    let (started, wait_started) = oneshot::channel();
    let (resume, blocked) = std::sync::mpsc::channel();
    *fixture.tracker.software_read_pause.lock().unwrap() = Some((started, blocked));
    let service = fixture.service.clone();
    let reading = tokio::spawn(async move { service.query("dashboard", json!({})).await });
    tokio::time::timeout(Duration::from_secs(5), wait_started)
        .await
        .unwrap()
        .unwrap();

    let accepted = fixture
        .service
        .execute_authorized(
            "connect_provider",
            json!({"kind":"s3","name":"Synthetic","credentials":{"secret":SECRET}}),
        )
        .await
        .unwrap();
    fixture.join().await;
    let completed = fixture.service.query("operation", accepted).await.unwrap();
    assert_eq!(completed["state"], "completed");
    resume.send(()).unwrap();

    let dashboard = tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(dashboard["activity"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == completed["id"] && row["state"] == "completed"));
    assert_eq!(dashboard["providers"][0]["id"], completed["providerId"]);
    assert_eq!(dashboard["providers"][0]["status"], "connected");
    assert_eq!(dashboard["summary"]["connectedProviders"], 1);
    assert_eq!(fixture.engine.count("health_check"), 1);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn restore_browses_catalog_and_previews_removal_without_root_listing() {
    use quicksave_noland::{ProviderProbeClass, ProviderProbeFailure};
    let fixture = Fixture::new(false);
    fixture.store.document.lock().unwrap()["providers"][0]["kind"] = json!("google_drive");
    *fixture.engine.health_failure.lock().unwrap() = Some(ProviderProbeFailure::RootListing(
        ProviderProbeClass::Permanent,
    ));
    let service = &fixture.service;
    let page = service
        .query("bundles", json!({"providerId":"provider-1","limit":1}))
        .await
        .unwrap();
    let backup = &page["bundles"][0];
    assert_eq!(backup["name"], "Original Game");
    for query in ["history", "pending_deletions", "bundles"] {
        let mut request = json!({"providerId":"provider-1","revision":page["revision"],"limit":1});
        if query == "history" {
            request["appId"] = backup["appId"].clone();
        }
        let cached = service.query(query, request).await.unwrap();
        assert_eq!(cached["revision"], page["revision"]);
    }
    assert_eq!(fixture.engine.count("catalog"), 1);
    let scope = json!({"providerId":"provider-1","appId":backup["appId"],"bundleId":backup["id"]});
    service.query("bundle_files", scope.clone()).await.unwrap();
    service
        .execute_authorized("preview_delete", scope)
        .await
        .unwrap();
    assert_eq!(fixture.engine.count("catalog"), 1);
    assert_eq!(fixture.engine.count("health_check"), 0);
    assert_eq!(fixture.engine.count("preview_delete"), 1);
    assert_eq!(fixture.engine.count("delete"), 0);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn saved_oauth_connection_is_verified_once_without_another_consent_or_probe() {
    let fixture = Fixture::new(false);
    fixture.store.document.lock().unwrap()["providers"][0]["kind"] = json!("google_drive");
    let service = &fixture.service;
    let saved = service.query("dashboard", json!({})).await.unwrap();
    assert_eq!(saved["providers"][0]["status"], "connecting");
    assert_eq!(saved["providers"][0]["verifyOnUse"], true);
    assert_eq!(saved["summary"]["connectedProviders"], 1);
    assert_eq!(fixture.engine.count("health_check"), 0);
    let (startup, joined) = tokio::join!(
        service.query("resume_saved_connections", json!({})),
        service.query("resume_saved_connections", json!({})),
    );
    assert_eq!(startup.unwrap()["checked"], true);
    assert_eq!(joined.unwrap()["checked"], true);
    assert_eq!(
        service.query("dashboard", json!({})).await.unwrap()["providers"][0]["status"],
        "connected"
    );
    service.ensure_provider_health("provider-1").await.unwrap();
    assert_eq!(fixture.engine.count("health_check"), 1);
    assert_eq!(fixture.engine.count("create_drive_folder"), 0);
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
    assert!(service
        .query("resume_saved_connections", json!({"providerId":"foreign"}))
        .await
        .is_err());
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn saved_oauth_reports_repository_failure_without_resetting_the_account() {
    use quicksave_noland::ProviderProbeFailure::MissingCatalogHead;
    let fixture = Fixture::new(false);
    fixture.store.document.lock().unwrap()["providers"][0]["kind"] = json!("google_drive");
    let before = fixture.store.snapshot().unwrap()["providers"].clone();
    *fixture.engine.health_failure.lock().unwrap() = Some(MissingCatalogHead);
    fixture
        .service
        .query("resume_saved_connections", json!({}))
        .await
        .unwrap();
    let report = fixture.service.query("dashboard", json!({})).await.unwrap();
    assert_eq!(report["providers"][0]["status"], "error");
    assert_eq!(report["providers"][0]["repositoryRecoveryRequired"], true);
    assert_eq!(report["summary"]["connectedProviders"], 0);
    assert!(report["providers"][0].get("verifyOnUse").is_none());
    assert_eq!(
        report["providers"][0]["error"],
        MissingCatalogHead.message()
    );
    assert!(!report.to_string().contains(SECRET));
    assert_eq!(fixture.store.snapshot().unwrap()["providers"], before);
    fixture
        .service
        .query("resume_saved_connections", json!({}))
        .await
        .unwrap();
    assert_eq!(fixture.engine.count("health_check"), 1);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn verify_provider_recovers_retained_credentials_only_after_real_read_only_health() {
    let fixture = Fixture::new(false);
    let original_key =
        fixture.store.document.lock().unwrap()["providers"][0]["repositoryKeyRef"].clone();
    fixture.store.document.lock().unwrap()["providers"][0]["status"] = json!("error");
    fixture.engine.healthy.store(false, Ordering::SeqCst);
    assert!(fixture
        .service
        .execute_authorized("verify_provider", json!({"providerId":"provider-1"}))
        .await
        .is_err());
    assert_eq!(
        fixture.store.document.lock().unwrap()["providers"][0]["status"],
        "error"
    );
    assert_eq!(fixture.engine.count("health_check"), 1);
    fixture.engine.healthy.store(true, Ordering::SeqCst);
    let dashboard = fixture
        .service
        .execute_authorized("verify_provider", json!({"providerId":"provider-1"}))
        .await
        .unwrap();
    assert_eq!(dashboard["providers"][0]["status"], "connected");
    assert_eq!(fixture.engine.count("health_check"), 2);
    assert_eq!(fixture.engine.count("upload"), 0);
    assert_eq!(fixture.engine.count("delete"), 0);
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
    assert_eq!(
        fixture.store.document.lock().unwrap()["providers"][0]["repositoryKeyRef"],
        original_key
    );
    assert!(!dashboard.to_string().contains(SECRET));
    // Explicit verification must not pass solely from the successful cache.
    fixture.engine.healthy.store(false, Ordering::SeqCst);
    assert!(fixture
        .service
        .execute_authorized("verify_provider", json!({"providerId":"provider-1"}))
        .await
        .is_err());
    assert_eq!(fixture.engine.count("health_check"), 3);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn drive_folder_check_creates_automatically_only_with_unchanged_native_consent() {
    let fixture = Fixture::new(false);
    {
        let mut doc = fixture.store.document.lock().unwrap();
        doc["providers"][0]["kind"] = json!("google_drive");
        doc["providers"][0]["status"] = json!("error");
        doc["providers"][0]["origin"] = json!("quicksave");
        doc["providers"][0]["repositoryKeyRef"] = json!(quicksave_state::REPOSITORY_KEY_ACCOUNT);
        doc["providers"][0]["bucket"] = Value::Null;
        doc["providers"][0]["prefix"] = json!("/QuickSave/");
        doc["providers"][0]["readOnly"] = json!(false);
    }
    fixture.store.writable.store(true, Ordering::SeqCst);
    let params = json!({"providerId":"provider-1"});
    let prepared = fixture
        .service
        .approval_scope("verify_provider", &params)
        .await
        .unwrap();
    assert_eq!(
        prepared["providerSetup"],
        json!({"kind":"google_drive","bucket":null,"prefix":"QuickSave"})
    );
    let mut approved = params.clone();
    approved["_scopeFingerprint"] = prepared["scopeFingerprint"].clone();
    fixture.store.document.lock().unwrap()["providers"][0]["prefix"] = json!("Changed");
    assert!(fixture
        .service
        .execute_authorized("verify_provider", approved.clone())
        .await
        .is_err());
    assert_eq!(fixture.engine.count("create_drive_folder"), 0);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    fixture.store.document.lock().unwrap()["providers"][0]["prefix"] = json!("/QuickSave/");
    let dashboard = fixture
        .service
        .execute_authorized("verify_provider", approved)
        .await
        .unwrap();
    assert_eq!(dashboard["providers"][0]["status"], "connected");
    assert!(!dashboard.to_string().contains(SECRET));
    assert_eq!(fixture.engine.count("create_drive_folder"), 1);
    assert_eq!(fixture.engine.count("upload"), 0);
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
    fixture.store.document.lock().unwrap()["providers"][0]["status"] = json!("error");
    fixture.store.document.lock().unwrap()["providers"][0]["origin"] = json!("noland");
    let prepared = fixture
        .service
        .approval_scope("verify_provider", &params)
        .await
        .unwrap();
    assert!(prepared["providerSetup"].is_null());
    let mut imported = params;
    imported["_scopeFingerprint"] = prepared["scopeFingerprint"].clone();
    fixture
        .service
        .execute_authorized("verify_provider", imported)
        .await
        .unwrap();
    assert_eq!(fixture.engine.count("create_drive_folder"), 1);
    assert_eq!(fixture.engine.count("health_check"), 1);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn provider_setup_checks_every_unverified_native_profile() {
    for (kind, bucket, raw_prefix, effective_prefix) in [
        ("amazon_s3", Some("fixture-bucket"), None, ""),
        ("backblaze_b2", Some("fixture-bucket"), Some("///"), ""),
        (
            "cloudflare_r2",
            Some("fixture-bucket"),
            Some("/backups/"),
            "backups",
        ),
        (
            "wasabi",
            Some("fixture-bucket"),
            Some("/backups/"),
            "backups",
        ),
        (
            "digitalocean_spaces",
            Some("fixture-bucket"),
            Some("/backups/"),
            "backups",
        ),
        (
            "generic_s3",
            Some("fixture-bucket"),
            Some("/backups/"),
            "backups",
        ),
        (
            "google_cloud_storage",
            Some("fixture-bucket"),
            Some("/backups/"),
            "backups",
        ),
        (
            "azure_blob",
            Some("fixture-container"),
            Some("/backups/"),
            "backups",
        ),
        ("sftp", None, Some("/srv/backups///"), "/srv/backups"),
        ("webdav", None, Some("QuickSave"), "QuickSave"),
        ("google_drive", None, Some("/QuickSave/"), "QuickSave"),
        ("microsoft_onedrive", None, Some("/QuickSave/"), "QuickSave"),
        ("dropbox", None, Some("/QuickSave/"), "QuickSave"),
        ("box", None, Some("/QuickSave/"), "QuickSave"),
    ] {
        let fixture = Fixture::new(false);
        {
            let mut document = fixture.store.document.lock().unwrap();
            let profile = &mut document["providers"][0];
            profile["kind"] = json!(kind);
            profile["origin"] = json!("quicksave");
            profile["repositoryKeyRef"] = json!(quicksave_state::REPOSITORY_KEY_ACCOUNT);
            profile["status"] = json!("error");
            profile["bucket"] = json!(bucket);
            profile["prefix"] = json!(raw_prefix);
        }
        let action = "verify_provider";
        let (approved, scope) =
            provider_ticket(&fixture.service, action, json!({"providerId":"provider-1"})).await;
        assert_eq!(
            scope["providerSetup"],
            json!({"kind":kind,"bucket":bucket,"prefix":effective_prefix})
        );
        assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
        let dashboard = fixture
            .service
            .execute_authorized(action, approved)
            .await
            .unwrap();
        assert_eq!(dashboard["providers"][0]["status"], "connected", "{kind}");
        let setup_method = if kind == "google_drive" {
            "create_drive_folder"
        } else {
            "prepare_provider_destination"
        };
        assert_eq!(fixture.engine.count(setup_method), 1, "{kind}");
        assert_eq!(fixture.engine.count("health_check"), 0);
        assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
        fixture.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn saved_object_setup_needs_an_eligible_unchanged_profile_and_explicit_approval() {
    for (status, origin, read_only, revision, expected_setup) in [
        ("error", "quicksave", false, 0, true),
        ("connecting", "quicksave", false, 0, true),
        ("error", "noland", false, 0, false),
        ("error", "quicksave", true, 0, false),
        ("connected", "quicksave", false, 0, false),
        ("connecting", "quicksave", false, 1, false),
    ] {
        let fixture = Fixture::new(read_only);
        {
            let mut document = fixture.store.document.lock().unwrap();
            let profile = &mut document["providers"][0];
            profile["kind"] = json!("backblaze_b2");
            profile["status"] = json!(status);
            profile["origin"] = json!(origin);
            profile["authorityRevision"] = json!(revision);
            profile["repositoryKeyRef"] = json!(quicksave_state::REPOSITORY_KEY_ACCOUNT);
            profile["prefix"] = Value::Null;
        }
        fixture.service.query("dashboard", json!({})).await.unwrap();
        assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
        let action = "verify_provider";
        let unsigned = json!({"providerId":"provider-1"});
        let (approved, scope) = provider_ticket(&fixture.service, action, unsigned).await;
        if expected_setup {
            assert_eq!(
                scope["providerSetup"],
                json!({"kind":"backblaze_b2","bucket":"synthetic","prefix":""})
            );
            fixture.store.document.lock().unwrap()["providers"][0]["bucket"] = json!("changed");
            assert!(fixture
                .service
                .execute_authorized(action, approved.clone())
                .await
                .is_err());
            assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
            fixture.store.document.lock().unwrap()["providers"][0]["bucket"] = json!("synthetic");
        } else {
            assert!(scope.get("providerSetup").is_none());
        }
        let dashboard = fixture
            .service
            .execute_authorized(action, approved)
            .await
            .unwrap();
        assert_eq!(dashboard["providers"][0]["status"], "connected");
        assert_eq!(
            fixture.engine.count("prepare_provider_destination"),
            usize::from(expected_setup)
        );
        assert_eq!(
            fixture.engine.count("health_check"),
            usize::from(!expected_setup)
        );
        fixture.service.shutdown().await.unwrap();
    }
}

#[test]
fn provider_report_preserves_catalog_failures_without_trusting_error_text() {
    use quicksave_noland::ProviderProbeFailure as Failure;
    for (evidence, expected) in [
        (
            "catalog_metadata_authentication_failed",
            Failure::CatalogAuthentication,
        ),
        ("catalog_metadata_invalid", Failure::CatalogInvalid),
        ("catalog_history_incomplete", Failure::CatalogIncomplete),
        ("catalog_access_denied", Failure::CatalogAccessDenied),
        ("catalog_read_rate_limited", Failure::CatalogRateLimited),
        ("catalog_read_retryable", Failure::CatalogTemporaryFailure),
        (
            "catalog_session_unavailable",
            Failure::CatalogSessionUnavailable,
        ),
        ("catalog_read_transport_failed", Failure::CatalogTransport),
        ("catalog_read_failed", Failure::CatalogReadFailed),
        (
            "catalog_authentication_or_read_failed",
            Failure::CatalogVerification,
        ),
        (SECRET, Failure::ReportedUnverified),
    ] {
        let report = json!({
            "canList":true,"canRead":false,"keyVerified":false,
            "repositoryAccessible":false,"repositoryEmpty":false,
            "evidence":evidence,"error":SECRET,
        });
        assert!(!verified_health(&report));
        let failure = provider_control::unverified_report(&report);
        assert_eq!(failure, expected);
        assert_ne!(failure, Failure::MissingCatalogHead);
        let error = anyhow!(failure);
        assert_eq!(provider_health_diagnostic(&error), Some(expected.message()));
        assert!(!error.to_string().contains(SECRET));
    }
}

#[tokio::test]
async fn faststore_grant_failure_is_not_a_vault_or_catalog_failure() {
    use quicksave_faststore::GrantFailure;
    use quicksave_noland::ProviderProbeFailure as Failure;
    let f = Fixture::new(false);
    let profile = f.store.provider_profile("provider-1").unwrap();
    let operation = Uuid::new_v4().to_string();
    let trace = provider_control::ProviderTrace::new(&operation, "check_provider");
    for (grant, expected) in [
        (GrantFailure::SignIn, Failure::FastStoreSignIn),
        (GrantFailure::EnrolledKey, Failure::FastStoreEnrolledKey),
        (
            GrantFailure::TemporaryAccess,
            Failure::FastStoreTemporaryAccess,
        ),
    ] {
        *f.store.grant_failure.lock().unwrap() = Some(grant);
        let error = f
            .service
            .probe_connection_health("provider-1", &operation, &profile, &trace)
            .await
            .unwrap_err();
        assert_eq!(provider_health_diagnostic(&error), Some(expected.message()));
        assert!(!format!("{error:#}").contains(SECRET));
    }
    assert_eq!(f.engine.count("health_check"), 0);
    f.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn provider_check_returns_the_typed_probe_failure_without_private_context() {
    use quicksave_noland::{ProviderProbeClass, ProviderProbeFailure};
    let fixture = Fixture::new(false);
    let failure = ProviderProbeFailure::RootListing(ProviderProbeClass::NotFound);
    *fixture.engine.health_failure.lock().unwrap() = Some(failure);
    let error = fixture
        .service
        .execute_authorized("verify_provider", json!({"providerId":"provider-1"}))
        .await
        .unwrap_err();
    assert_eq!(provider_health_diagnostic(&error), Some(failure.message()));
    assert!(!format!("{error:#}").contains(SECRET));
    let dashboard = fixture.service.query("dashboard", json!({})).await.unwrap();
    assert_eq!(dashboard["providers"][0]["status"], "error");
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn disconnected_provider_requires_fresh_connection_without_attempting_vault_access() {
    let fixture = Fixture::new(false);
    fixture.store.document.lock().unwrap()["providers"][0]["status"] = json!("disconnected");
    let error = fixture
        .service
        .execute_authorized("verify_provider", json!({"providerId":"provider-1"}))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("connect it again or reimport"));
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.engine.count("health_check"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn read_only_json_edit_does_not_grant_upload_authority() {
    let fixture = Fixture::new(true);
    fixture.store.document.lock().unwrap()["providers"][0]["readOnly"] = json!(false);
    let operation = fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    assert!(matches!(
        fixture.service.query("operation", operation).await.unwrap()["state"].as_str(),
        Some("failed" | "cancelled")
    ));
    assert_eq!(fixture.engine.count("upload"), 0);
    assert!(fixture.tracker.pending.lock().unwrap().is_empty());
    assert!(fixture
        .tracker
        .completed
        .lock()
        .unwrap()
        .iter()
        .all(|(_, _, success)| !*success));
    assert!(!fixture.service.shutdown_blocked());
    fixture
        .service
        .execute_authorized(
            "authorize_provider_writes",
            json!({"providerId":"provider-1"}),
        )
        .await
        .unwrap();
    fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(fixture.engine.count("upload"), 1);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn unsigned_manual_tracking_cannot_browse_or_capture() {
    let fixture = Fixture::new(false);
    fixture.tracker.signed.store(false, Ordering::SeqCst);
    assert!(fixture
        .service
        .query("software_files", json!({"softwareId":"software-1"}))
        .await
        .is_err());
    fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(fixture.tracker.source_reads.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.engine.count("upload"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn manual_upload_readiness_rejects_pending_apps_stale_tickets_and_revoked_publication() {
    let fixture = Fixture::new(false);
    fixture.store.add_backup_provider();
    let service = &fixture.service;
    let mut params = upload();
    params["providerId"] = json!("provider-2");
    params["fileIds"] = json!(["file-a"]);
    let mut pending = params.clone();
    pending["softwareId"] = json!("software-2");
    fixture.engine.native_capture.store(true, Ordering::SeqCst);
    fixture.engine.hold.store(true, Ordering::SeqCst);
    service.app_tracking.lock().unwrap()["scanning"] = json!(true);
    fixture
        .tracker
        .require_indexed_capture
        .store(true, Ordering::SeqCst);
    assert!(service.approval_scope("upload", &params).await.is_err());
    fixture.tracker.acknowledge_revision(1);
    let stale_scope = service.approval_scope("upload", &params).await.unwrap();
    assert!(service.approval_scope("upload", &pending).await.is_err());
    assert!(service.execute_authorized("upload", pending).await.is_err());
    assert_eq!(fixture.engine.count("upload"), 0);
    assert_eq!(fixture.tracker.source_reads.load(Ordering::SeqCst), 0);

    fixture.tracker.changed();
    fixture.tracker.acknowledge_revision(2);
    let mut stale = params.clone();
    stale["_scopeFingerprint"] = stale_scope["scopeFingerprint"].clone();
    assert!(service.execute_authorized("upload", stale).await.is_err());
    assert_eq!(fixture.engine.count("upload"), 0);

    params["_scopeFingerprint"] =
        service.approval_scope("upload", &params).await.unwrap()["scopeFingerprint"].clone();
    let admitted = service.execute_authorized("upload", params).await.unwrap();
    if tokio::time::timeout(Duration::from_secs(5), fixture.engine.started.notified())
        .await
        .is_err()
    {
        let status = service
            .query("operation", json!({"operationId":admitted["operationId"]}))
            .await
            .unwrap();
        panic!("Manual upload did not reach guarded capture: {status}");
    }
    assert!(service.inventory_scanning().unwrap());
    {
        let calls = fixture.engine.calls.lock().unwrap();
        let selection = &calls
            .iter()
            .find(|(method, _)| method == "upload")
            .unwrap()
            .1;
        assert_eq!(selection["softwareId"], "software-1");
        assert_eq!(selection["providerId"], "provider-2");
        assert_eq!(selection["fileIds"], json!(["file-a"]));
        assert_eq!(selection["automatic"], false);
        let registration = &calls
            .iter()
            .find(|(method, _)| method == "register")
            .unwrap()
            .1;
        assert_eq!(registration["providerId"], "provider-1");
        assert_eq!(registration["revisionId"], "fixture-revision-2");
    }

    fixture
        .tracker
        .acknowledged_revision
        .store(0, Ordering::SeqCst);
    fixture.engine.complete();
    fixture.join().await;
    assert_eq!(fixture.engine.count("upload"), 1);
    assert_eq!(fixture.engine.published.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.tracker.completed.lock().unwrap().len(), 1);
    assert!(!fixture.tracker.completed.lock().unwrap()[0].2);
    assert!(fixture.tracker.dirty.lock().unwrap().contains("file-a"));
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn fresh_upload_uses_native_admission_without_separate_health_probe() {
    use quicksave_noland::ProviderProbeFailure::MissingCatalogHead;
    let fixture = Fixture::new(false);
    *fixture.engine.health_failure.lock().unwrap() = Some(MissingCatalogHead);
    let mut params = upload();
    let approval = fixture
        .service
        .approval_scope("upload", &params)
        .await
        .unwrap();
    assert!(!serde_json::to_string(&approval)
        .unwrap()
        .contains("retryStorage"));
    params["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
    let accepted = fixture
        .service
        .execute_authorized("upload", params)
        .await
        .unwrap();
    fixture.join().await;
    let status = fixture.service.query("operation", accepted).await.unwrap();
    assert_eq!(status["state"], "completed");
    assert_eq!(fixture.engine.count("health_check"), 0);
    assert_eq!(fixture.engine.count("upload"), 1);
    for (method, selection) in fixture.engine.calls.lock().unwrap().iter() {
        if method == "upload" {
            assert!(selection.get("_nativeRetryPolicy").is_none());
        }
    }
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 1);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn manual_selected_backup_does_not_depend_on_the_other_app_scan_phase() {
    let fixture = Fixture::new(false);
    let service = &fixture.service;
    let mut params = upload();
    params["fileIds"] = json!(["file-a"]);
    let approval = service.approval_scope("upload", &params).await.unwrap();
    service.app_tracking.lock().unwrap()["scanning"] = json!(true);
    let during = service.approval_scope("upload", &params).await.unwrap();
    assert_eq!(during["scopeFingerprint"], approval["scopeFingerprint"]);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.tracker.source_reads.load(Ordering::SeqCst), 0);
    params["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
    let accepted = service.execute_authorized("upload", params).await.unwrap();
    fixture.join().await;
    assert_eq!(
        service.query("operation", accepted).await.unwrap()["state"],
        "completed"
    );
    assert!(service.inventory_scanning().unwrap());
    assert_eq!(fixture.engine.count("upload"), 1);
    assert!(fixture.tracker.dirty.lock().unwrap().contains("file-b"));
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn manual_upload_and_retry_keep_the_approved_target_not_the_autosave_default() {
    let fixture = Fixture::new(false);
    fixture.store.add_backup_provider();
    let service = &fixture.service;
    *service.app_tracking.lock().unwrap() = json!({
        "enabled":true,"state":"ready","scanning":false,"canRefresh":true,
        "refreshRecommended":true,"phase":"saved_index_check_complete","diagnostics":[],
    });
    assert_eq!(
        service.query("app_tracking", json!({})).await.unwrap()["refreshRecommended"],
        true
    );
    fixture
        .tracker
        .autosave_signed
        .store(true, Ordering::SeqCst);
    let autosave_grant = json!({"opaque":"synthetic persistent grant"});
    {
        let mut document = fixture.store.document.lock().unwrap();
        let record = &mut document["software"][0];
        record["autosave"] = json!(true);
        record["autosaveGrant"] = autosave_grant.clone();
        record["backupDestinations"] = json!({"provider-2":{"unverifiedProjection":true}});
    }
    let mut manual = upload();
    manual["providerId"] = json!("provider-2");
    let approval = service.approval_scope("upload", &manual).await.unwrap();
    assert_eq!(approval["provider"]["id"], "provider-2");
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);

    let mut wrong_target = upload();
    wrong_target["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
    assert!(service
        .execute_authorized("upload", wrong_target)
        .await
        .is_err());
    manual["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
    fixture.engine.fail_submit.store(true, Ordering::SeqCst);
    let original = service.execute_authorized("upload", manual).await.unwrap();
    fixture.join().await;
    assert_eq!(
        service.query("operation", original.clone()).await.unwrap()["canRetry"],
        true
    );
    {
        let document = fixture.store.document.lock().unwrap();
        assert_eq!(document["software"][0]["providerId"], "provider-1");
        assert_eq!(document["software"][0]["autosave"], true);
        assert_eq!(document["software"][0]["autosaveGrant"], autosave_grant);
    }

    // A change to unrelated preferences cannot rebind or block this retry.
    fixture
        .tracker
        .call(
            "set_provider",
            &json!({"softwareId":"software-1","providerId":null}),
        )
        .unwrap();
    fixture.engine.fail_submit.store(false, Ordering::SeqCst);
    let retried = service.execute_authorized("retry", original).await.unwrap();
    fixture.join().await;
    assert_eq!(
        service.query("operation", retried).await.unwrap()["state"],
        "completed"
    );
    {
        let calls = fixture.engine.calls.lock().unwrap();
        let targets: Vec<_> = calls
            .iter()
            .filter(|(method, _)| method == "upload")
            .map(|(_, input)| input["providerId"].as_str().unwrap())
            .collect();
        assert_eq!(targets, ["provider-2", "provider-2"]);
        let records: Vec<_> = calls
            .iter()
            .filter(|(method, _)| method == "register")
            .map(|(_, record)| record)
            .collect();
        assert_eq!(records[0]["providerId"], "provider-1");
        assert!(records[1]["providerId"].is_null());
        assert!(records
            .iter()
            .all(|record| record.get("backupDestinations").is_none()));
    }
    assert!(fixture.store.document.lock().unwrap()["software"][0]["providerId"].is_null());
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn retained_work_reports_the_fixed_preparation_failure_without_a_duplicate_retry() {
    use quicksave_tracking::UploadPreparationFailure::{self, RetainedWork};
    let fixture = Fixture::new(false);
    *fixture.tracker.preparation_failure.lock().unwrap() = Some(RetainedWork);
    let error = fixture
        .service
        .tracking_call("begin_upload", upload())
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<UploadPreparationFailure>(),
        Some(RetainedWork)
    ));
    assert_eq!(format!("{error:#}"), RetainedWork.message());
    let operation = fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    let status = fixture
        .service
        .query("operation", operation.clone())
        .await
        .unwrap();
    assert_eq!(status["state"], "failed");
    assert_eq!(status["error"], RetainedWork.message());
    assert_eq!(status["canRetry"], false);
    assert!(fixture
        .service
        .execute_authorized("retry", operation)
        .await
        .is_err());
    assert_eq!(fixture.engine.count("upload"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn accepted_native_upload_failure_reports_only_the_approved_reason_and_keeps_dirty() {
    use NativeUploadFailure as Failure;

    let private = format!(
        "{} {SECRET} https://private.invalid/signed /private/fixture/save.dat",
        Failure::ProviderAccessRejected.message()
    );
    for (engine_message, expected) in [
        (
            Failure::ProviderAccessRejected.message(),
            Failure::ProviderAccessRejected,
        ),
        (
            Failure::CaptureReceiptRejected.message(),
            Failure::CaptureReceiptRejected,
        ),
        (private.as_str(), Failure::Unknown),
    ] {
        let fixture = Fixture::new(false);
        let (operation, output) = fixture.start_receipt_upload().await;
        {
            let mut statuses = fixture.engine.statuses.lock().unwrap();
            let id = operation["operationId"].as_str().unwrap();
            let status = statuses.get_mut(id).unwrap();
            assert_eq!(status["state"], "running");
            status["state"] = json!("failed");
            status["error"] = json!(engine_message);
            status["last_error"] = json!(private.as_str());
        }
        fixture.join().await;

        let activity = fixture.service.query("operation", operation).await.unwrap();
        assert_eq!(activity["state"], "failed");
        assert_eq!(activity["error"], expected.message());
        assert_eq!(activity["canCancel"], false);
        assert!(activity.get("last_error").is_none());
        let events = upload_trace_events(&output);
        assert!(events.ends_with(&[
            "stage=native_transfer outcome=started".into(),
            format!(
                "stage=native_terminal outcome=failed reason={}",
                expected.reason()
            ),
            "stage=finalize_tracking outcome=started".into(),
            "stage=upload_result outcome=failed".into(),
        ]));
        assert_eq!(
            events
                .iter()
                .filter(|event| event.starts_with("stage=native_terminal "))
                .count(),
            1
        );
        assert!(!std::str::from_utf8(&output.lock().unwrap())
            .unwrap()
            .contains("private.invalid"));
        assert_eq!(fixture.engine.count("upload"), 1);
        assert_eq!(fixture.engine.count("cancel"), 0);
        assert_eq!(
            fixture
                .tracker
                .completion_binding_reads
                .load(Ordering::SeqCst),
            0
        );
        {
            let completed = fixture.tracker.completed.lock().unwrap();
            assert_eq!(completed.len(), 1);
            assert!(!completed[0].2);
        }
        assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
        fixture.service.shutdown().await.unwrap();
    }
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn native_completion_without_a_capture_receipt_does_not_confirm_saved_generation() {
    let fixture = Fixture::new(false);
    let (operation, output) = fixture.start_receipt_upload().await;

    // The fake journal can report completion, but the fixture has no native receipt binding.
    fixture.engine.complete();
    fixture.join().await;
    let native_id = operation["operationId"].as_str().unwrap();
    assert_eq!(
        fixture.engine.statuses.lock().unwrap()[native_id]["state"],
        "completed"
    );
    let activity = fixture.service.query("operation", operation).await.unwrap();
    assert_eq!(activity["state"], "failed");
    assert_eq!(activity["error"], dto::UNVERIFIED_CAPTURE_COMPLETION);
    assert!(upload_trace_events(&output).ends_with(&[
        "stage=native_terminal outcome=completed".into(),
        "stage=verify_post_native_authority outcome=started".into(),
        "stage=verify_capture_receipt outcome=started".into(),
        "stage=verify_capture_receipt outcome=failed".into(),
        "stage=finalize_tracking outcome=started".into(),
        "stage=upload_result outcome=failed".into(),
    ]));
    assert_eq!(
        fixture
            .tracker
            .completion_binding_reads
            .load(Ordering::SeqCst),
        1
    );
    {
        let completed = fixture.tracker.completed.lock().unwrap();
        assert_eq!(completed.len(), 1);
        assert!(!completed[0].2);
    }
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn partial_success_does_not_clear_other_dirty_files() {
    let fixture = Fixture::new(false);
    let mut params = upload();
    params["fileIds"] = json!(["file-a"]);
    fixture
        .service
        .execute_authorized("upload", params)
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(
        *fixture.tracker.dirty.lock().unwrap(),
        BTreeSet::from(["file-b".to_owned()])
    );
    assert_eq!(
        fixture.store.document.lock().unwrap()["software"][0]["dirty"],
        true
    );
    {
        let calls = fixture.engine.calls.lock().unwrap();
        let (_, input) = calls.iter().find(|(method, _)| method == "upload").unwrap();
        assert_eq!(input["fileIds"], json!(["file-a"]));
    }
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn changes_during_upload_remain_pending_and_shutdown_guard_is_nonblocking() {
    let fixture = Fixture::new(false);
    fixture.engine.hold.store(true, Ordering::SeqCst);
    fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), fixture.engine.started.notified())
        .await
        .unwrap();
    {
        let _held = fixture.service.operations.lock().unwrap();
        assert!(fixture.service.shutdown_blocked()); // Must not lock or perform I/O.
    }
    assert!(fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .is_err());
    assert!(fixture.service.shutdown().await.is_err());
    fixture.tracker.changed();
    fixture.engine.complete();
    fixture.join().await;
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    assert!(!fixture.service.shutdown_blocked());
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_submission_releases_flight_retains_dirty_and_redacts_errors() {
    let fixture = Fixture::new(false);
    fixture.engine.fail_submit.store(true, Ordering::SeqCst);
    let operation = fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    assert!(fixture.tracker.pending.lock().unwrap().is_empty());
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    assert!(!fixture.service.shutdown_blocked());
    let activity = fixture
        .service
        .query("operation", operation.clone())
        .await
        .unwrap();
    assert_eq!(activity["state"], "failed");
    assert!(!activity.to_string().contains(SECRET));
    fixture.engine.fail_submit.store(false, Ordering::SeqCst);
    fixture
        .service
        .execute_authorized("retry", operation)
        .await
        .unwrap();
    fixture.join().await;
    assert!(!fixture.service.shutdown_blocked());
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn changed_full_scope_retry_does_not_capture_new_files() {
    let fixture = Fixture::new(false);
    fixture.engine.fail_submit.store(true, Ordering::SeqCst);
    let operation = fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    let before = fixture.engine.count("upload");
    fixture.engine.fail_submit.store(false, Ordering::SeqCst);
    fixture.tracker.changed();
    fixture
        .service
        .execute_authorized("retry", operation)
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(fixture.engine.count("upload"), before);
    assert!(fixture.tracker.pending.lock().unwrap().is_empty());
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    fixture.idle().await;
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancellation_waits_for_real_native_terminal_state() {
    let fixture = Fixture::new(false);
    fixture.engine.hold.store(true, Ordering::SeqCst);
    let operation = fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), fixture.engine.started.notified())
        .await
        .unwrap();
    fixture
        .service
        .execute_authorized("cancel", operation.clone())
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(
        fixture.service.query("operation", operation).await.unwrap()["state"],
        "cancelled"
    );
    assert!(!fixture.tracker.completed.lock().unwrap()[0].2);
    assert!(!fixture.service.shutdown_blocked());
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn provider_or_root_scope_change_cannot_confirm_saved_generation() {
    let fixture = Fixture::new(false);
    fixture.engine.hold.store(true, Ordering::SeqCst);
    let operation = fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), fixture.engine.started.notified())
        .await
        .unwrap();
    fixture.store.document.lock().unwrap()["software"][0]["roots"][0]["allowedFiles"] =
        json!(["new-unapproved.txt"]);
    fixture.engine.complete();
    fixture.join().await;
    assert!(matches!(
        fixture.service.query("operation", operation).await.unwrap()["state"].as_str(),
        Some("failed" | "cancelled")
    ));
    assert!(!fixture.tracker.completed.lock().unwrap()[0].2);
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_durable_finalization_keeps_close_blocked() {
    let fixture = Fixture::new(false);
    fixture.tracker.fail_finalize.store(true, Ordering::SeqCst);
    fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    assert!(fixture.service.shutdown_blocked());
    assert!(fixture.service.shutdown().await.is_err());
    assert!(fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .is_err());
    // Explicit test cleanup only; production has no forged-success escape.
    fixture
        .service
        .lifetime
        .finalization_blocked
        .store(false, Ordering::SeqCst);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn autosave_callback_enqueues_bounded_work_and_unsigned_grant_is_denied() {
    let fixture = Fixture::new(false);
    let request = fixture.tracker.begin(&upload()).unwrap();
    fixture.service.autosave_enqueue()(request).unwrap();
    // The watcher callback itself performs no access/cloud writes.
    assert_eq!(fixture.engine.count("upload"), 0);
    tokio::time::timeout(Duration::from_secs(5), fixture.tracker.finalized.notified())
        .await
        .unwrap();
    assert_eq!(fixture.engine.count("upload"), 0);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert!(fixture.tracker.pending.lock().unwrap().is_empty());
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    fixture.idle().await;
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn autosave_work_is_verified_off_callback_before_cloud_access() {
    let fixture = Fixture::new(false);
    fixture
        .tracker
        .autosave_signed
        .store(true, Ordering::SeqCst);
    fixture.store.document.lock().unwrap()["software"][0]["autosave"] = json!(true);
    let mut request = fixture.tracker.begin(&upload()).unwrap();
    request["automatic"] = json!(true);
    fixture.service.autosave_enqueue()(request).unwrap();
    tokio::time::timeout(Duration::from_secs(5), fixture.engine.started.notified())
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(fixture.engine.count("upload"), 1);
    assert!(fixture.tracker.completed.lock().unwrap()[0].2);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn file_pagination_is_bounded_and_cursor_scope_cannot_be_reused() {
    let fixture = Fixture::new(false);
    let first = fixture
        .service
        .query(
            "software_files",
            json!({"softwareId":"software-1","limit":1}),
        )
        .await
        .unwrap();
    assert!(!first.to_string().contains(SECRET));
    let cursor = first["nextCursor"].clone();
    fixture.store.document.lock().unwrap()["software"][0]["roots"][0]["identity"]["fileId"] =
        json!([22, 0]);
    assert!(fixture
        .service
        .query(
            "software_files",
            json!({"softwareId":"software-1","cursor":cursor,"limit":1})
        )
        .await
        .is_err());
    assert!(fixture
        .service
        .query(
            "software_files",
            json!({"softwareId":"software-1","limit":501})
        )
        .await
        .is_err());
    let cursor = fixture
        .service
        .query(
            "bundle_files",
            json!({"providerId":"provider-1","bundleId":"bundle-1","appId":"app-1","limit":1}),
        )
        .await
        .unwrap()["nextCursor"]
        .clone();
    assert!(fixture.service.query("bundle_files",json!({"providerId":"provider-1","bundleId":"bundle-2","appId":"app-1","cursor":cursor,"limit":1})).await.is_err());
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn token_profiles_stay_read_only_without_a_separate_native_write_action() {
    let fixture = Fixture::new(true);
    {
        let mut document = fixture.store.document.lock().unwrap();
        let profile = &mut document["providers"][0];
        profile["origin"] = json!("token");
        profile["status"] = json!("connecting");
    }
    let result = fixture.service.query("dashboard", json!({})).await.unwrap();
    assert_eq!(result["providers"][0]["origin"], "token");
    assert_eq!(result["providers"][0]["readOnly"], true);
    assert_ne!(result["providers"][0]["status"], "connected");
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(fixture.engine.count("upload"), 0);
    assert!(fixture
        .service
        .execute_authorized(
            "set_autosave",
            json!({"softwareId":"software-1","providerId":"provider-1","enabled":true})
        )
        .await
        .is_err());
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn editing_a_verified_provider_profile_invalidates_connected_projection() {
    let fixture = Fixture::new(false);
    fixture
        .service
        .execute_authorized(
            "connect_provider",
            json!({"kind":"s3","name":"Synthetic","credentials":{"secret":SECRET}}),
        )
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(
        fixture.service.query("dashboard", json!({})).await.unwrap()["providers"][0]["status"],
        "connected"
    );
    fixture.store.document.lock().unwrap()["providers"][0]["prefix"] =
        json!("unapproved-new-prefix");
    assert_ne!(
        fixture.service.query("dashboard", json!({})).await.unwrap()["providers"][0]["status"],
        "connected"
    );
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn revoked_autosave_provider_scope_releases_work_without_cloud_access() {
    let fixture = Fixture::new(false);
    fixture.store.add_backup_provider();
    fixture
        .tracker
        .autosave_signed
        .store(true, Ordering::SeqCst);
    let request = fixture.tracker.begin(&upload()).unwrap();
    fixture
        .tracker
        .call(
            "set_provider",
            &json!({"softwareId":"software-1","providerId":"provider-2"}),
        )
        .unwrap();
    fixture
        .tracker
        .autosave_signed
        .store(true, Ordering::SeqCst);
    fixture.service.autosave_enqueue()(request).unwrap();
    tokio::time::timeout(Duration::from_secs(5), fixture.tracker.finalized.notified())
        .await
        .unwrap();
    fixture.idle().await;
    assert_eq!(fixture.engine.count("upload"), 0);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert!(fixture.tracker.pending.lock().unwrap().is_empty());
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn unavailable_native_status_never_fakes_terminal_failure_or_releases_admission() {
    let fixture = Fixture::new(false);
    fixture.engine.hold.store(true, Ordering::SeqCst);
    fixture
        .engine
        .unavailable_status
        .store(true, Ordering::SeqCst);
    let operation = fixture
        .service
        .execute_authorized("upload", upload())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture.engine.status_seen.notified(),
    )
    .await
    .unwrap();
    assert!(fixture.service.shutdown_blocked());
    assert!(fixture.tracker.completed.lock().unwrap().is_empty());
    let status = fixture
        .service
        .query("operation", operation.clone())
        .await
        .unwrap();
    assert_ne!(status["state"], "completed");
    assert_ne!(status["state"], "failed");
    fixture
        .engine
        .unavailable_status
        .store(false, Ordering::SeqCst);
    fixture.engine.complete();
    fixture.join().await;
    assert_eq!(
        fixture.service.query("operation", operation).await.unwrap()["state"],
        "completed"
    );
    fixture.service.shutdown().await.unwrap();
}

struct FakeOAuth(Arc<AtomicUsize>);
impl ServiceOAuth for FakeOAuth {
    fn supports(&self, kind: &str) -> bool {
        matches!(
            kind,
            "google_drive" | "microsoft_one_drive" | "microsoft_onedrive" | "dropbox" | "box"
        )
    }
    fn authorize<'a>(&'a self, mut input: Value) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            let object = input.as_object_mut().unwrap();
            let client = object.remove("clientId").unwrap_or(Value::Null);
            object.remove("clientSecret");
            let fields = object.entry("fields").or_insert_with(|| json!({}));
            fields["client_id"] = client;
            if matches!(
                input["kind"].as_str(),
                Some("microsoft_one_drive" | "microsoft_onedrive")
            ) {
                input["kind"] = json!("microsoft_onedrive");
                input["fields"]["drive_id"] = json!("synthetic-drive");
                input["fields"]["drive_type"] = json!("personal");
            }
            input["credentials"] = json!({"type":"o_auth2","value":{"access_token":SECRET,"refresh_token":SECRET,"expires_at":4_000_000_000_i64}});
            Ok(input)
        })
    }
}

fn oauth_setup_fixture(oauth: Arc<dyn ServiceOAuth>) -> Fixture {
    let store = FakeStore::new(false);
    let tracker = FakeTracking::new(store.clone());
    let engine = FakeEngine::new();
    let service = WorkspaceService::with_oauth_components(
        store.clone(),
        engine.clone(),
        tracker.clone(),
        Arc::new(FakeDiscovery),
        oauth,
    )
    .unwrap();
    Fixture {
        service,
        store,
        tracker,
        engine,
    }
}

#[cfg(all(debug_assertions, feature = "faststore-staging"))]
#[tokio::test]
async fn faststore_candidate_requires_exact_consent_nonempty_history_and_separate_writes() {
    assert!(faststore_available());
    let f = Fixture::new(false);
    let s = &f.service;
    let action = "use_faststore_key";
    let target = json!({"id":"fast-1","name":"FastStore","kind":"faststore","origin":"quicksave","status":"error","readOnly":true,"authorityRevision":1,"repositoryKeyRef":"repository.managed.fast-1"});
    f.store.document.lock().unwrap()["providers"]
        .as_array_mut()
        .unwrap()
        .push(target.clone());
    let request = json!({"providerId":"fast-1"});
    let imported = json!({"providerId":"fast-1","sourceProviderId":"provider-1"});
    assert!(s.approval_scope(action, &imported).await.is_err());
    f.store.document.lock().unwrap()["providers"][0]["origin"] = json!("token");
    let path = synthetic_path("/synthetic/key");
    for invalid in [
        json!({}),
        json!({"sourceProviderId":null}),
        json!({"sourceProviderId":"missing"}),
        json!({"keyFile":path}),
        json!({"keyFile":"relative"}),
        json!({"keyFile":path,"sourceProviderId":"provider-1"}),
        json!({"sourceProviderId":"fast-1"}),
        json!({"key":SECRET}),
    ] {
        let mut p = invalid;
        p["providerId"] = json!("fast-1");
        assert!(s.approval_scope(action, &p).await.is_err());
    }
    assert!(s
        .execute_authorized(action, imported.clone())
        .await
        .is_err());
    let (stale, scope) = provider_ticket(s, action, imported.clone()).await;
    assert_eq!(scope["source"]["origin"], "token");
    assert_eq!(scope["source"]["id"], "provider-1");
    assert!(!scope.to_string().contains("repositoryKeyRef"));
    f.store.document.lock().unwrap()["providers"][0]["authorityRevision"] = json!(7);
    assert!(s.execute_authorized(action, stale).await.is_err());
    assert_eq!(f.engine.count("health_check"), 0);
    f.engine.healthy.store(false, Ordering::SeqCst);
    let (empty, _) = provider_ticket(s, action, imported.clone()).await;
    assert!(s.execute_authorized(action, empty).await.is_err());
    assert_eq!(f.engine.count("health_check"), 1);
    assert_eq!(f.store.snapshot().unwrap()["providers"][1], target);
    f.engine.healthy.store(true, Ordering::SeqCst);
    let (approved, _) = provider_ticket(s, action, imported.clone()).await;
    let dashboard = s.execute_authorized(action, approved).await.unwrap();
    assert!(!dashboard.to_string().contains(SECRET));
    let row = dto::provider_record(&dashboard, "fast-1").unwrap();
    assert_eq!(row["faststoreKeyBound"], true);
    assert_eq!(row["readOnly"], true);
    assert_eq!(row["status"], "connected");
    assert!(s.approval_scope(action, &imported).await.is_err());
    let writes = "authorize_provider_writes";
    assert!(s.execute_authorized(writes, request.clone()).await.is_err());
    let (approved, _) = provider_ticket(s, writes, request).await;
    s.execute_authorized(writes, approved).await.unwrap();
    assert_eq!(
        f.store.snapshot().unwrap()["providers"][1]["readOnly"],
        false
    );
    s.shutdown().await.unwrap();
}

#[tokio::test]
async fn faststore_requires_exact_native_ticket_and_only_probes_the_bound_repository() {
    let fixture = Fixture::new(false);
    let service = &fixture.service;
    let error = service
        .access("faststore-fixture", "upload", true)
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.downcast_ref::<quicksave_noland::ProviderProbeFailure>(),
        Some(&quicksave_noland::ProviderProbeFailure::FastStoreTransferUnavailable)
    );
    let request = json!({"kind":"faststore", "name":"FastStore (staging)"});
    for field in [
        "clientId",
        "clientSecret",
        "fields",
        "bucket",
        "prefix",
        "credentials",
    ] {
        let mut invalid = request.clone();
        invalid[field] = json!(SECRET);
        assert!(service
            .approval_scope("connect_oauth", &invalid)
            .await
            .is_err());
    }
    assert!(service
        .approval_scope("connect_provider", &request)
        .await
        .is_err());
    assert!(service
        .execute_authorized("connect_oauth", request.clone())
        .await
        .is_err());
    let scope = service.approval_scope("connect_oauth", &request).await;
    assert_eq!(scope.is_ok(), faststore_available());
    if faststore_available() {
        let (approved, scope) = provider_ticket(service, "connect_oauth", request).await;
        assert!(scope.get("providerSetup").is_none());
        assert!(scope["faststoreProfile"].is_null());
        let accepted = service
            .execute_authorized("connect_oauth", approved.clone())
            .await
            .unwrap();
        fixture.join().await;
        let receipt = service.query("operation", accepted).await.unwrap();
        assert_eq!(receipt["state"], "completed", "{receipt}");
        assert!(!receipt.to_string().contains(SECRET));
        assert_eq!(fixture.engine.count("health_check"), 1);
        assert_eq!(fixture.engine.count("prepare_provider_destination"), 0);
        assert_eq!(fixture.engine.count("preflight"), 0);
        assert!(service
            .execute_authorized("connect_oauth", approved)
            .await
            .is_err());
        assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 1);
    }
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn signed_oauth_connect_prepares_normalized_paths_for_every_oauth_provider() {
    for (kind, field, canonical, prefix) in [
        ("google_drive", None, "google_drive", "QuickSave"),
        (
            "microsoft_one_drive",
            Some("/My backups///"),
            "microsoft_onedrive",
            "My backups",
        ),
        (
            "dropbox",
            Some("/Backup/nested/"),
            "dropbox",
            "Backup/nested",
        ),
        ("box", Some("QuickSave/"), "box", "QuickSave"),
        ("box", Some("///"), "box", ""),
    ] {
        let called = Arc::new(AtomicUsize::new(0));
        let fixture = oauth_setup_fixture(Arc::new(FakeOAuth(called.clone())));
        let mut request =
            json!({"kind":kind,"name":"Synthetic OAuth","clientId":"synthetic-client"});
        if let Some(field) = field {
            request["fields"] = json!({"folder":field});
        }
        let (approved, scope) = provider_ticket(&fixture.service, "connect_oauth", request).await;
        assert_eq!(
            scope["providerSetup"],
            json!({"kind":canonical,"bucket":null,"prefix":prefix})
        );
        assert_eq!(called.load(Ordering::SeqCst), 0);
        let mut tampered = approved.clone();
        tampered["fields"] = json!({"folder":"different"});
        assert!(fixture
            .service
            .execute_authorized("connect_oauth", tampered)
            .await
            .is_err());
        assert_eq!(called.load(Ordering::SeqCst), 0);
        let accepted = fixture
            .service
            .execute_authorized("connect_oauth", approved)
            .await
            .unwrap();
        fixture.join().await;
        assert_eq!(
            fixture.service.query("operation", accepted).await.unwrap()["state"],
            "completed",
            "{kind}"
        );
        assert_eq!(called.load(Ordering::SeqCst), 1);
        if prefix.is_empty() {
            assert_eq!(fixture.engine.count("prepare_provider_destination"), 0);
            assert_eq!(fixture.engine.count("health_check"), 1);
        } else if kind == "google_drive" {
            assert_eq!(fixture.engine.count("create_drive_folder"), 1);
            assert_eq!(fixture.engine.count("health_check"), 0);
        } else {
            assert!(fixture
                .engine
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|(method, scope)| method == "prepare_provider_destination"
                    && *scope == json!({"kind":canonical,"root":prefix})));
            assert_eq!(fixture.engine.count("health_check"), 0);
        }
        fixture.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn oauth_setup_rejects_a_redirected_destination_before_saving_or_probing() {
    struct RedirectingOAuth(FakeOAuth);
    impl ServiceOAuth for RedirectingOAuth {
        fn supports(&self, kind: &str) -> bool {
            self.0.supports(kind)
        }
        fn authorize(&self, input: Value) -> NativeFuture<'_, Value> {
            Box::pin(async move {
                let mut response = self.0.authorize(input).await?;
                response["fields"]["folder"] = json!("different");
                Ok(response)
            })
        }
    }
    let called = Arc::new(AtomicUsize::new(0));
    let fixture = oauth_setup_fixture(Arc::new(RedirectingOAuth(FakeOAuth(called.clone()))));
    let (approved, _) = provider_ticket(
        &fixture.service,
        "connect_oauth",
        json!({
            "kind":"dropbox","name":"Synthetic OAuth","clientId":"synthetic-client",
        }),
    )
    .await;
    let accepted = fixture
        .service
        .execute_authorized("connect_oauth", approved)
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(
        fixture.service.query("operation", accepted).await.unwrap()["state"],
        "failed"
    );
    assert_eq!(called.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.engine.count("prepare_provider_destination"), 0);
    assert_eq!(fixture.engine.count("health_check"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn oauth_tokens_go_only_into_private_store_then_actual_health_not_ipc_or_history() {
    let store = FakeStore::new(false);
    let tracker = FakeTracking::new(store.clone());
    let engine = FakeEngine::new();
    let service = WorkspaceService::with_oauth_components(
        store.clone(),
        engine.clone(),
        tracker.clone(),
        Arc::new(FakeDiscovery),
        Arc::new(FakeOAuth(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    let fixture = Fixture {
        service,
        store,
        tracker,
        engine,
    };
    let result = fixture
        .service
        .execute_authorized(
            "connect_oauth",
            json!({"kind":"google_drive","name":"Synthetic OAuth","clientId":"synthetic-client"}),
        )
        .await
        .unwrap();
    fixture.join().await;
    let private = fixture
        .store
        .received_credentials
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert_eq!(private["type"], "o_auth2");
    assert_eq!(private["value"]["access_token"], SECRET);
    assert_eq!(fixture.engine.count("health_check"), 1);
    let dashboard = fixture.service.query("dashboard", json!({})).await.unwrap();
    let operation = fixture
        .service
        .query("operation", result.clone())
        .await
        .unwrap();
    assert_eq!(dashboard["providers"][0]["status"], "connected");
    assert_eq!(operation["state"], "completed");
    assert!(!dashboard.to_string().contains(SECRET));
    assert!(!operation.to_string().contains(SECRET));
    assert!(!result.to_string().contains(SECRET));
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn oauth_drive_folder_is_provisioned_from_the_normal_connect_ticket() {
    let store = FakeStore::new(false);
    let tracker = FakeTracking::new(store.clone());
    let engine = FakeEngine::new();
    let oauth_calls = Arc::new(AtomicUsize::new(0));
    let service = WorkspaceService::with_oauth_components(
        store.clone(),
        engine.clone(),
        tracker.clone(),
        Arc::new(FakeDiscovery),
        Arc::new(FakeOAuth(oauth_calls.clone())),
    )
    .unwrap();
    let fixture = Fixture {
        service,
        store,
        tracker,
        engine,
    };
    {
        let mut doc = fixture.store.document.lock().unwrap();
        doc["providers"][0]["kind"] = json!("google_drive");
        doc["providers"][0]["origin"] = json!("quicksave");
        doc["providers"][0]["prefix"] = json!("QuickSave");
        doc["providers"][0]["readOnly"] = json!(false);
    }
    fixture.store.writable.store(true, Ordering::SeqCst);
    let mut params =
        json!({"kind":"google_drive","name":"Google Drive","clientId":"synthetic-desktop"});
    let scope = fixture
        .service
        .approval_scope("connect_oauth", &params)
        .await
        .unwrap();
    assert_eq!(
        scope["providerSetup"],
        json!({"kind":"google_drive","bucket":null,"prefix":"QuickSave"})
    );
    params["_scopeFingerprint"] = scope["scopeFingerprint"].clone();
    let operation = fixture
        .service
        .execute_authorized("connect_oauth", params)
        .await
        .unwrap();
    fixture.join().await;
    assert_eq!(
        fixture.service.query("operation", operation).await.unwrap()["state"],
        "completed"
    );
    assert_eq!(oauth_calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.engine.count("create_drive_folder"), 1);
    assert_eq!(fixture.engine.count("health_check"), 0);
    assert_eq!(fixture.engine.count("upload"), 0);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn oauth_saved_profile_failure_reports_the_probe_stage_without_private_context() {
    use quicksave_noland::{ProviderProbeClass, ProviderProbeFailure};
    let store = FakeStore::new(false);
    let tracker = FakeTracking::new(store.clone());
    let engine = FakeEngine::new();
    let failure = ProviderProbeFailure::RootListing(ProviderProbeClass::Authentication);
    *engine.health_failure.lock().unwrap() = Some(failure);
    let service = WorkspaceService::with_oauth_components(
        store.clone(),
        engine.clone(),
        tracker.clone(),
        Arc::new(FakeDiscovery),
        Arc::new(FakeOAuth(Arc::new(AtomicUsize::new(0)))),
    )
    .unwrap();
    let fixture = Fixture {
        service,
        store,
        tracker,
        engine,
    };
    let operation = fixture
        .service
        .execute_authorized(
            "connect_oauth",
            json!({"kind":"google_drive","name":"Google Drive","clientId":"synthetic-client"}),
        )
        .await
        .unwrap();
    fixture.join().await;
    let activity = fixture.service.query("operation", operation).await.unwrap();
    assert_eq!(activity["state"], "failed");
    assert_eq!(activity["error"], failure.message());
    assert!(!activity.to_string().contains(SECRET));
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 1);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn oauth_storage_preflight_blocks_before_authorization_vault_or_master_key_creation() {
    for missing_tool in [false, true] {
        let store = FakeStore::new(false);
        let tracker = FakeTracking::new(store.clone());
        let engine = FakeEngine::new();
        engine.oauth_ready.store(false, Ordering::SeqCst);
        engine.missing_rclone.store(missing_tool, Ordering::SeqCst);
        let called = Arc::new(AtomicUsize::new(0));
        let service = WorkspaceService::with_oauth_components(
            store.clone(),
            engine.clone(),
            tracker.clone(),
            Arc::new(FakeDiscovery),
            Arc::new(FakeOAuth(called.clone())),
        )
        .unwrap();
        let fixture = Fixture {
            service,
            store,
            tracker,
            engine,
        };
        let operation=fixture.service.execute_authorized("connect_oauth",json!({"kind":"google_drive","name":"Synthetic OAuth","clientId":"synthetic-client"})).await.unwrap();
        fixture.join().await;
        let activity = fixture.service.query("operation", operation).await.unwrap();
        assert_eq!(activity["state"], "failed");
        assert_eq!(
            activity["error"],
            if missing_tool {
                dto::MISSING_RCLONE
            } else {
                dto::OAUTH_STORAGE_UNAVAILABLE
            }
        );
        assert_eq!(called.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
        assert!(fixture.store.received_credentials.lock().unwrap().is_none());
        assert_eq!(fixture.engine.count("health_check"), 0);
        fixture.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn oauth_failure_and_missing_refresh_have_safe_distinct_messages_and_save_nothing() {
    struct IncompleteOAuth(Option<&'static str>);
    impl ServiceOAuth for IncompleteOAuth {
        fn supports(&self, kind: &str) -> bool {
            kind == "google_drive"
        }
        fn authorize<'a>(&'a self, mut input: Value) -> NativeFuture<'a, Value> {
            Box::pin(async move {
                if let Some(reason) = self.0 {
                    bail!(reason);
                }
                input["credentials"] = json!({"type":"o_auth2","value":{"access_token":SECRET,"refresh_token":null,"expires_at":4_000_000_000_i64}});
                Ok(input)
            })
        }
    }
    for (failure, expected) in [
        (Some(SECRET), dto::OAUTH_SIGN_IN_FAILED),
        (
            Some(dto::OAUTH_BROWSER_UNAVAILABLE),
            dto::OAUTH_BROWSER_UNAVAILABLE,
        ),
        (None, dto::OAUTH_REFRESH_TOKEN_REQUIRED),
    ] {
        let store = FakeStore::new(false);
        let tracker = FakeTracking::new(store.clone());
        let engine = FakeEngine::new();
        let service = WorkspaceService::with_oauth_components(
            store.clone(),
            engine.clone(),
            tracker.clone(),
            Arc::new(FakeDiscovery),
            Arc::new(IncompleteOAuth(failure)),
        )
        .unwrap();
        let fixture = Fixture {
            service,
            store,
            tracker,
            engine,
        };
        let operation = fixture
            .service
            .execute_authorized(
                "connect_oauth",
                json!({"kind":"google_drive","name":"Google Drive","clientId":"synthetic-client"}),
            )
            .await
            .unwrap();
        fixture.join().await;
        let activity = fixture.service.query("operation", operation).await.unwrap();
        assert_eq!(activity["state"], "failed");
        assert_eq!(activity["error"], expected);
        assert!(!activity.to_string().contains(SECRET));
        assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
        assert_eq!(fixture.engine.count("health_check"), 0);
        fixture.service.shutdown().await.unwrap();
    }
}

#[cfg(windows)]
#[test]
fn missing_windows_rclone_package_is_reported_after_both_redaction_boundaries() {
    let error = anyhow!(quicksave_noland::WindowsRclonePackageUnavailable).context(SECRET);
    assert_eq!(
        provider_control::preflight_failure_reason(&error),
        "rclone_package_unavailable"
    );
    let once = dto::engine_error(&error);
    assert_eq!(once, dto::WINDOWS_RCLONE_PACKAGE_UNAVAILABLE);
    let twice = dto::engine_error(&anyhow!(once));
    let activity =
        dto::activity(&json!({"id":"fixture","kind":"connect","state":"failed","error":twice}))
            .unwrap();
    assert_eq!(activity["error"], dto::WINDOWS_RCLONE_PACKAGE_UNAVAILABLE);
    assert!(!activity.to_string().contains(SECRET));
}

#[test]
fn watcher_enqueue_is_nonblocking_bounded_and_stopping_safe() {
    let queue = Queue::new();
    let enqueue = queue.enqueue();
    for index in 0..AUTOSAVE_QUEUE {
        enqueue(json!({"workId":format!("work-{index}")})).unwrap();
    }
    assert!(enqueue(json!({"workId":"overflow"})).is_err());
    assert_eq!(queue.lifetime.queued.load(Ordering::SeqCst), AUTOSAVE_QUEUE);
    queue.lifetime.stopping.store(true, Ordering::SeqCst);
    assert!(enqueue(json!({"workId":"after-stop"})).is_err());
    assert_eq!(queue.lifetime.queued.load(Ordering::SeqCst), AUTOSAVE_QUEUE);
}

fn synthetic_deletion_preview(input: &Value) -> Value {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();
    let d = Uuid::new_v4();
    json!({"previewId":Uuid::new_v4(),"providerId":input["providerId"],"planDigest":"a".repeat(64),
        "fullDeletion":true,"packCount":1,"retainsSharedPacks":false,
        "affectedBundles":[{"bundleId":input["bundleId"],"appId":input["appId"],"commitId":Uuid::new_v4()},
            {"bundleId":a,"appId":"app-1","commitId":c},{"bundleId":b,"appId":"app-2","commitId":d}],
        "dependentBundles":[{"id":a,"appId":"app-1","commitId":c},{"id":b,"appId":"app-2","commitId":d}],
        "dependentBundleCount":2,"items":3,"logicalBytes":7,"physicalBytes":11})
}

#[test]
fn deletion_preview_requires_exact_scope_and_complete_dependencies() {
    let scope = json!({"providerId":"provider-1","bundleId":Uuid::new_v4(),"appId":"app-1"});
    let raw = synthetic_deletion_preview(&scope);
    assert_eq!(dto::deletion_dependencies(&raw, &scope).unwrap().len(), 2);
    for key in [
        "affectedBundles",
        "dependentBundles",
        "dependentBundleCount",
        "planDigest",
        "providerId",
        "items",
        "retainsSharedPacks",
        "physicalBytes",
    ] {
        let mut bad = raw.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(dto::deletion_dependencies(&bad, &scope).is_err(), "{key}");
    }
    for (path, value) in [
        ("/dependentBundles/0", raw["dependentBundles"][1].clone()),
        ("/dependentBundles/1/commitId", json!(Uuid::new_v4())),
        ("/affectedBundles/0/bundleId", json!(Uuid::new_v4())),
        ("/items", json!(2)),
        ("/dependentBundleCount", json!(0)),
        ("/providerId", json!("other")),
    ] {
        let mut bad = raw.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(dto::deletion_dependencies(&bad, &scope).is_err(), "{path}");
    }
    let app = json!({"providerId":"provider-1","entireApplication":true,"appId":"app-1"});
    let mut review = raw;
    review["dependentBundles"] = json!([]);
    review["dependentBundleCount"] = json!(0);
    assert!(dto::deletion_dependencies(&review, &scope).is_err());
    assert!(dto::deletion_dependencies(&review, &app).is_err());
    review["affectedBundles"][2]["appId"] = json!("app-1");
    assert!(dto::deletion_dependencies(&review, &app)
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn deletion_preview_replacement_and_authority_changes_invalidate_consent() {
    let fixture = Fixture::new(false);
    let service = &fixture.service;
    let scope = json!({"providerId":"provider-1","bundleId":Uuid::new_v4(),"appId":"app-1"});
    let busy = Active::acquire(&service.lifetime, true).unwrap();
    assert!(service.prepare_delete(scope.clone()).await.is_err());
    assert_eq!(fixture.engine.count("preview_delete"), 0);
    drop(busy);
    let first = service.prepare_delete(scope.clone()).await.unwrap();
    let second = service.prepare_delete(scope.clone()).await.unwrap();
    let request = |preview: &Value| json!({"providerId":"provider-1","previewId":preview["previewId"],"acknowledgeDependencies":true});
    assert!(service
        .approval_scope("delete_cloud", &request(&first))
        .await
        .is_err());
    assert!(service
        .execute_authorized("delete_cloud", request(&first))
        .await
        .is_err());
    assert!(service
        .prepare_delete(json!({"providerId":"provider-1","appId":"app-1","bundleId":"invalid"}))
        .await
        .is_err());
    assert!(service
        .execute_authorized("delete_cloud", request(&second))
        .await
        .is_err());
    let latest = service.prepare_delete(scope).await.unwrap();
    fixture.store.document.lock().unwrap()["providers"][0]["authorityRevision"] = json!("changed");
    assert!(service
        .approval_scope("delete_cloud", &request(&latest))
        .await
        .is_err());
    assert!(service
        .execute_authorized("delete_cloud", request(&latest))
        .await
        .is_err());
    assert_eq!(fixture.engine.count("delete"), 0);
    service.shutdown().await.unwrap();
}

#[tokio::test]
async fn deletion_confirmation_uses_frozen_counts_and_never_invokes_delete() {
    let fixture = Fixture::new(false);
    let preview = fixture
        .service
        .execute_authorized(
            "preview_delete",
            json!({"providerId":"provider-1","bundleId":Uuid::new_v4(),"appId":"app-1"}),
        )
        .await
        .unwrap();
    let mut input = json!({"providerId":"provider-1","previewId":preview["previewId"],"acknowledgeDependencies":false});
    let context = fixture
        .service
        .approval_scope("delete_cloud", &input)
        .await
        .unwrap();
    assert_eq!(context["deletion"]["previewId"], preview["previewId"]);
    assert_eq!(context["deletion"]["dependentBundleCount"], 2);
    let summary = context["deletion"]["summary"].as_str().unwrap();
    assert!(
        summary.contains("3 item(s)")
            && summary.contains("7 logical bytes")
            && summary.contains("2 dependent backup(s)")
    );
    assert!(!summary.chars().any(char::is_control));
    assert_eq!(fixture.engine.count("delete"), 0);
    assert!(fixture
        .service
        .execute_authorized("delete_cloud", input.clone())
        .await
        .is_err());
    input["acknowledgeDependencies"] = json!(true);
    let approved = fixture
        .service
        .approval_scope("delete_cloud", &input)
        .await
        .unwrap();
    input["_scopeFingerprint"] = approved["scopeFingerprint"].clone();
    // Removing a cloud backup does not depend on loading a local software index.
    fixture.store.document.lock().unwrap()["software"] = Value::Null;
    let submitted = fixture
        .service
        .execute_authorized("delete_cloud", input.clone())
        .await
        .unwrap();
    assert_eq!(submitted["operationId"], preview["previewId"]);
    fixture.join().await;
    let status = fixture.service.query("operation", submitted).await.unwrap();
    assert_eq!(status["state"], "completed");
    assert!(fixture
        .service
        .execute_authorized("delete_cloud", input)
        .await
        .is_err());
    assert_eq!(fixture.engine.count("delete"), 1);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn disabled_autosave_is_rejected_at_actual_publication_barrier() {
    let fixture = Fixture::new(false);
    fixture.engine.hold.store(true, Ordering::SeqCst);
    fixture
        .tracker
        .autosave_signed
        .store(true, Ordering::SeqCst);
    fixture.store.document.lock().unwrap()["software"][0]["autosave"] = json!(true);
    let mut request = fixture.tracker.begin(&upload()).unwrap();
    request["automatic"] = json!(true);
    fixture.service.autosave_enqueue()(request).unwrap();
    tokio::time::timeout(Duration::from_secs(5), fixture.engine.started.notified())
        .await
        .unwrap();
    // Revoke immediately before the fake engine's publication, without relying
    // on any monitor tick/cancellation to win the race.
    fixture
        .tracker
        .autosave_signed
        .store(false, Ordering::SeqCst);
    fixture.store.document.lock().unwrap()["software"][0]["autosave"] = json!(false);
    fixture.engine.complete();
    fixture.join().await;
    fixture.idle().await;
    assert_eq!(fixture.engine.published.load(Ordering::SeqCst), 0);
    assert!(fixture
        .tracker
        .completed
        .lock()
        .unwrap()
        .iter()
        .all(|(_, _, success)| !*success));
    assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn disconnected_provider_or_revoked_manual_roots_cannot_publish_cached_credentials() {
    for revoke_roots in [false, true] {
        let fixture = Fixture::new(false);
        fixture.engine.hold.store(true, Ordering::SeqCst);
        fixture
            .service
            .execute_authorized("upload", upload())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), fixture.engine.started.notified())
            .await
            .unwrap();
        if revoke_roots {
            fixture.tracker.signed.store(false, Ordering::SeqCst);
        } else {
            fixture.store.document.lock().unwrap()["providers"][0]["status"] =
                json!("disconnected");
        }
        fixture.engine.complete();
        fixture.join().await;
        assert_eq!(fixture.engine.published.load(Ordering::SeqCst), 0);
        assert!(fixture
            .tracker
            .completed
            .lock()
            .unwrap()
            .iter()
            .all(|(_, _, success)| !*success));
        assert_eq!(fixture.tracker.dirty.lock().unwrap().len(), 2);
        fixture.service.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn missing_rclone_is_actionable_fixed_failure_not_fake_connection_or_raw_output() {
    let fixture = Fixture::new(false);
    fixture.engine.missing_rclone.store(true, Ordering::SeqCst);
    let before = fixture.store.document.lock().unwrap()["providers"].clone();
    let operation = fixture
        .service
        .execute_authorized(
            "connect_provider",
            json!({"kind":"s3","name":"Synthetic","credentials":{"secret":SECRET}}),
        )
        .await
        .unwrap();
    fixture.join().await;
    let activity = fixture.service.query("operation", operation).await.unwrap();
    assert_eq!(activity["state"], "failed");
    assert_eq!(activity["error"], dto::MISSING_RCLONE);
    assert!(!activity.to_string().contains(SECRET));
    assert_eq!(fixture.store.connected.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.store.access_reads.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.engine.count("health_check"), 0);
    assert_eq!(fixture.store.document.lock().unwrap()["providers"], before);
    fixture.service.shutdown().await.unwrap();
}

#[test]
fn source_native_listing_preserves_literal_backslashes_without_turning_them_into_paths() {
    let raw = json!({"files":[
        {"id":"literal","name":"a\\b","path":"a\\b","directory":false,"size":1},
        {"id":"nested","name":"b","path":"a/b","directory":false,"size":2},
        {"id":"colon","name":"a:b","path":"a:b","directory":false,"size":3},
    ],"nextCursor":null});
    let page = dto::files(&raw, 3).unwrap();
    assert_eq!(page["files"][0]["path"], "a\\b");
    assert_eq!(page["files"][1]["path"], "a/b");
    for path in ["../escape", "a/../escape", "/absolute", "bad\0name"] {
        let mut invalid = raw.clone();
        invalid["files"][0]["path"] = json!(path);
        assert!(dto::files(&invalid, 3).is_err());
    }
}

#[test]
fn error_categories_never_echo_private_bodies() {
    assert_eq!(
        dto::engine_error(&anyhow!("rclone is not installed: {SECRET}")),
        dto::MISSING_RCLONE
    );
    assert_eq!(
        dto::engine_error(&anyhow!(
            "native bridge unsupported on this platform: {SECRET}"
        )),
        dto::UNSUPPORTED_PLATFORM
    );
    assert_eq!(
        dto::engine_error(&anyhow!("provider is read-only: {SECRET}")),
        dto::READ_ONLY_PROVIDER
    );
    assert_eq!(dto::engine_error(&anyhow!("{SECRET}")), dto::NATIVE_FAILURE);
}

#[tokio::test]
async fn approved_download_preserves_native_pins_during_partial_index_reconciliation() {
    let fixture = Fixture::new(false);
    *fixture.service.app_tracking.lock().unwrap() = json!({
        "state":"ready", "scanning":false, "enabled":true, "incomplete":true,
        "phase":"reconciliation_required",
        "error":"Some saved local indexes could not be verified. Existing records are retained.",
    });
    let preview = fixture.service.execute_authorized("preview_restore",
        json!({"providerId":"provider-1","bundleId":"bundle-1","appId":"app-1","destination":synthetic_path("/synthetic/approved-destination"),"mode":"create_new"}))
        .await.unwrap();
    let mut params =
        json!({"restorePreviewId":preview["previewId"],"overwriteAcknowledgement":false});
    let before = fixture
        .service
        .approval_scope("download", &params)
        .await
        .unwrap();
    let proofs = json!([{"path":synthetic_path("/synthetic/approved-destination"),"kind":"directory","identity":{"device":7,"fileId":[42,0]}}]);
    params["_approvedPaths"] = proofs.clone();
    let after = fixture
        .service
        .approval_scope("download", &params)
        .await
        .unwrap();
    assert_eq!(before, after);
    params["_scopeFingerprint"] = before["scopeFingerprint"].clone();
    fixture
        .service
        .execute_authorized("download", params)
        .await
        .unwrap();
    fixture.join().await;
    {
        let calls = fixture.engine.calls.lock().unwrap();
        let selection = &calls
            .iter()
            .find(|(method, _)| method == "download")
            .unwrap()
            .1;
        assert_eq!(selection["_approvedPaths"], proofs);
    }
    fixture.service.shutdown().await.unwrap();
}

#[tokio::test]
async fn one_atomic_outstanding_counter_covers_queue_handoff_and_shutdown_barrier() {
    let fixture = Fixture::new(false);
    fixture
        .service
        .lifetime
        .outstanding
        .store(1, Ordering::SeqCst);
    fixture.service.lifetime.queued.store(1, Ordering::SeqCst);
    assert!(fixture.service.shutdown_blocked());
    fixture.service.lifetime.active.store(1, Ordering::SeqCst);
    fixture.service.lifetime.queued.store(0, Ordering::SeqCst);
    assert!(fixture.service.shutdown_blocked());
    assert!(fixture.service.shutdown().await.is_err());
    fixture.service.lifetime.active.store(0, Ordering::SeqCst);
    fixture
        .service
        .lifetime
        .outstanding
        .store(0, Ordering::SeqCst);
    fixture.service.shutdown().await.unwrap();
    assert!(fixture
        .service
        .lifetime
        .shutdown_complete
        .load(Ordering::Acquire));
}

#[test]
fn bounded_parameters_reject_deep_large_and_ambiguous_inputs() {
    let mut deep = json!(null);
    for _ in 0..30 {
        deep = json!({"nested":deep});
    }
    assert!(dto::bounded(&deep, dto::MAX_INPUT_BYTES).is_err());
    assert!(dto::bounded(
        &json!({"credentials":"x".repeat(dto::MAX_INPUT_BYTES)}),
        dto::MAX_INPUT_BYTES
    )
    .is_err());
    assert!(dto::validate_action(
        "download",
        &json!({"providerId":"p","bundleId":"b","appId":"a","destination":"/synthetic/../escape"})
    )
    .is_err());
    assert!(dto::validate_action(
        "upload",
        &json!({"softwareId":"s","providerId":"p","fileIds":[]})
    )
    .is_err());
    assert!(dto::validate_action(
        "upload",
        &json!({"softwareId":"s","providerId":"p","fileIds":["same","same"]})
    )
    .is_err());
}

#[cfg(unix)]
#[test]
fn owned_native_root_guard_rejects_replacement_and_symlinks() {
    use std::os::unix::fs::{symlink, MetadataExt};
    let temporary = tempfile::tempdir().unwrap();
    let base = temporary.path().canonicalize().unwrap();
    let root = base.join("root");
    std::fs::create_dir(&root).unwrap();
    let metadata = std::fs::metadata(&root).unwrap();
    let record = json!({"roots":[{"path":root,"identity":{"device":metadata.dev(),"fileId":[metadata.ino(),0]}}]});
    let guard = root_guard::pin(&record).unwrap();
    guard.verify().unwrap();
    let moved = base.join("moved");
    std::fs::rename(&root, &moved).unwrap();
    std::fs::create_dir(&root).unwrap();
    assert!(guard.verify().is_err());
    assert!(root_guard::pin(&record).is_err());
    let link = base.join("link");
    symlink(&moved, &link).unwrap();
    let mut symlink_record = record;
    symlink_record["roots"][0]["path"] = json!(link);
    assert!(root_guard::pin(&symlink_record).is_err());
}
