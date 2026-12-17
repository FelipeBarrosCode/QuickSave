// SPDX-License-Identifier: GPL-3.0-only
//! Source-to-restore tests for the production Windows pipeline. The transport
//! and paths are isolated; the Tracker, device authority and receipts are real.
use super::*;
use noland_restore::{
    NativeConflictMode, NativeObjectId, NativeRestoreControl, NativeRestorePreview,
};
use noland_state_core::{native_layout, pack_key, RestoreMode};
use noland_storage::{DownloadObserver, DownloadStreamConsumer, ProviderRootIdentity};

struct LocalTransport {
    storage: LocalStorage,
    marker: RemoteKey,
    fail_pack_once: AtomicBool,
    fail_marker_once: AtomicBool,
    sent: Mutex<Vec<(RemoteKey, blake3::Hash)>>,
    fetched: Mutex<Vec<RemoteKey>>,
}

impl LocalTransport {
    fn new(fixture: &FrozenCapture, fail_once: bool) -> Self {
        let (app, bundle, _) = revision(&fixture.job.plan);
        Self {
            storage: LocalStorage::new(fixture._fixture.root.join("remote")),
            marker: RemoteKey::new(format!("{}/{COMMITTED_MARKER}", bundle_dir(app, bundle))),
            fail_pack_once: AtomicBool::new(fail_once),
            fail_marker_once: AtomicBool::new(fail_once),
            sent: Mutex::default(),
            fetched: Mutex::default(),
        }
    }
}

#[async_trait]
impl SharedStorageProvider for &LocalTransport {
    async fn health_check(&self) -> StorageResult<Health> {
        self.storage.health_check().await
    }
    async fn ensure_root(&self) -> StorageResult<()> {
        self.storage.ensure_root().await
    }
    async fn stat(&self, key: &RemoteKey) -> StorageResult<Option<RemoteMeta>> {
        self.storage.stat(key).await
    }
    async fn upload_immutable(&self, path: &Path, key: &RemoteKey) -> StorageResult<RemoteMeta> {
        assert!(key.as_str().starts_with("packs/"));
        // Verify exact sealed ciphertext, not just a reused destination UUID.
        const LIMIT: u64 = 64 * 1024;
        let mut bytes = Vec::new();
        File::open(path)?.take(LIMIT).read_to_end(&mut bytes)?;
        assert!(
            bytes.len() < LIMIT as usize,
            "fixture pack unexpectedly large"
        );
        self.sent
            .lock()
            .unwrap()
            .push((key.clone(), blake3::hash(&bytes)));
        if self.fail_pack_once.swap(false, Ordering::AcqRel) {
            return Err(StateError::Storage(
                "injected fixture pack transfer failure".into(),
            ));
        }
        self.storage.upload_immutable(path, key).await
    }
    async fn download(&self, key: &RemoteKey, dest: &Path) -> StorageResult<()> {
        if key.as_str().starts_with("packs/") {
            self.fetched.lock().unwrap().push(key.clone());
        }
        self.storage.download(key, dest).await
    }
    async fn download_stream_observed(
        &self,
        key: &RemoteKey,
        scratch: &Path,
        consumer: &dyn DownloadStreamConsumer,
        observer: Option<&(dyn DownloadObserver + '_)>,
    ) -> StorageResult<()> {
        if key.as_str().starts_with("packs/") {
            self.fetched.lock().unwrap().push(key.clone());
        }
        self.storage
            .download_stream_observed(key, scratch, consumer, observer)
            .await
    }
    async fn read_small(&self, key: &RemoteKey, limit: u64) -> StorageResult<Vec<u8>> {
        self.storage.read_small(key, limit).await
    }
    async fn list_prefix(&self, prefix: &RemoteKey) -> StorageResult<Vec<RemoteEntry>> {
        self.storage.list_prefix(prefix).await
    }
    async fn put_small_versioned(
        &self,
        bytes: Bytes,
        key: &RemoteKey,
    ) -> StorageResult<RemoteMeta> {
        if key == &self.marker && self.fail_marker_once.swap(false, Ordering::AcqRel) {
            return Err(StateError::Storage(
                "injected fixture COMMITTED write failure".into(),
            ));
        }
        self.storage.put_small_versioned(bytes, key).await
    }
    fn storage_identity(&self) -> Option<ProviderRootIdentity> {
        self.storage.storage_identity()
    }
    fn supports_targeted_uploads(&self) -> bool {
        self.storage.supports_targeted_uploads()
    }
    fn supports_streaming_downloads(&self) -> bool {
        self.storage.supports_streaming_downloads()
    }
}

fn revision(plan: &FrozenPlan) -> (&AppId, Uuid, Uuid) {
    let Work::Upload {
        app,
        bundle,
        commit,
        ..
    } = &plan.work
    else {
        unreachable!()
    };
    (app, *bundle, *commit)
}

fn checked<'a>(
    fixture: &FrozenCapture,
    job: &Job,
    transport: &'a LocalTransport,
) -> CheckedProvider<&'a LocalTransport> {
    let inner = &fixture.engine.inner;
    check_access(&job.plan, &job.access, inner.instance).unwrap();
    let write = matches!(&job.plan.work, Work::Upload { .. });
    let guard = write.then(|| {
        inner
            .bound_upload_guard(&job.plan, Arc::new(|| Ok(())))
            .unwrap()
    });
    let publication = job.controller.clone().map(|controller| -> Check {
        Arc::new(move || {
            controller
                .verify_publication()
                .map_err(|_| StateError::Conflict("fixture Tracker rejected publication".into()))
        })
    });
    CheckedProvider {
        inner: transport,
        check: inner.check(job.plan.provider.clone(), write, guard, job.stop.clone()),
        read_only: job.access.read_only,
        stream_stop: job.stop.clone(),
        lifecycle: job.access.lifecycle.clone(),
        publication,
        upload: UploadLog(None),
    }
}

async fn upload(fixture: &FrozenCapture, transport: &LocalTransport) -> Result<()> {
    // `enqueue` normally seeds (and resets on retry) the progress row before
    // dispatch. This fixture starts at the worker's provider boundary.
    let inner = &fixture.engine.inner;
    inner.db.set_operation_progress(
        fixture.job.plan.operation,
        Some(&OperationProgress::new("queued", 0)),
    )?;
    let provider = checked(fixture, &fixture.job, transport);
    provider.ensure_root().await?;
    pipeline::upload(
        &fixture.engine.inner,
        &fixture.job,
        &provider,
        UploadLog(None),
    )
    .await
}

fn access(fixture: &FrozenCapture, id: Uuid) -> Arc<PrivateAccess> {
    let access = fixture
        .store
        .provider_access(&fixture.job.plan.provider, &id.to_string())
        .unwrap();
    Arc::new(fixture.engine.private_access(&access, Some(id)).unwrap())
}

fn receipt(fixture: &FrozenCapture, name: &str) -> Option<Value> {
    let job = &fixture.job;
    let directory = directory(&fixture.engine.inner, job.plan.operation).unwrap();
    pipeline::read_document(&directory, name, &job.access.master, job.plan.operation).unwrap()
}

async fn assert_not_published(fixture: &FrozenCapture, transport: &LocalTransport) {
    let job = &fixture.job;
    let inner = &fixture.engine.inner;
    assert!(transport
        .storage
        .stat(&transport.marker)
        .await
        .unwrap()
        .is_none());
    let catalog = noland_storage::load_catalog(&transport.storage, &job.access.master)
        .await
        .unwrap();
    assert!(catalog.apps.is_empty());
    for name in [POST_COMMIT, DRAINED] {
        assert!(receipt(fixture, name).is_none());
    }
    assert!(finalize(inner, job).is_err());
}

fn reopen_original(fixture: &mut FrozenCapture, expected_plan: &[u8]) {
    let id = fixture.job.plan.operation;
    let inner = &fixture.engine.inner;
    if let Some(lifecycle) = &fixture.job.access.lifecycle {
        lifecycle.invalidate().unwrap();
    }
    if let Some(sink) = &fixture.job.access._sink {
        sink.invalidate().unwrap();
    }
    inner
        .state(id, "FAILED", Some("injected isolated upload failure"))
        .unwrap();
    discard_pending(inner, id).unwrap();
    let access = access(fixture, id);
    let plan = inner.read_plan(id, &access.master).unwrap();
    assert_eq!(serde_json::to_vec(&plan).unwrap().as_slice(), expected_plan);
    fixture.job = Job {
        plan: Arc::new(plan),
        access,
        guard: None,
        stop: Arc::new(AtomicBool::new(false)),
        controller: fixture.job.controller.clone(),
        restore: None,
    };
    inner.state(id, "RUNNING", None).unwrap();
}

async fn finish_and_restore(fixture: &FrozenCapture, transport: &LocalTransport, mutated: bool) {
    let inner = &fixture.engine.inner;
    let job = &fixture.job;
    let id = job.plan.operation;
    let (app, bundle, commit) = revision(&job.plan);
    let master = &job.access.master;
    let (mut manifest, index) = (
        noland_storage::read_committed_manifest(&transport.storage, master, app, bundle)
            .await
            .unwrap(),
        noland_storage::read_pack_index(&transport.storage, master, app, bundle)
            .await
            .unwrap(),
    );
    assert_eq!(manifest.bundle_id, bundle);
    assert_eq!(manifest.commit_id, commit);
    assert_eq!(manifest.files.len(), 1);
    assert_eq!(manifest.files[0].relative_path, "save.dat");
    assert_eq!(manifest.files[0].file_hash, noland_cas::blake3_hex(PAYLOAD));
    assert_eq!(index.len(), 1);
    let pack = RemoteKey::new(pack_key(&index[0].pack_id));
    assert_eq!(transport.sent.lock().unwrap().last().unwrap().0, pack);
    let catalog = noland_storage::load_catalog(&transport.storage, master)
        .await
        .unwrap();
    let application = catalog
        .apps
        .iter()
        .find(|entry| &entry.app_id == app)
        .unwrap();
    assert_eq!(application.latest_bundle_id, bundle);
    assert_eq!(application.bundles.len(), 1);
    assert_eq!(application.bundles[0].commit_id, commit);
    let progress = inner.db.get_operation_progress(id).unwrap().unwrap();
    assert_eq!(progress.phase, "completed");
    assert_eq!(
        receipt(fixture, "header.enc").unwrap()["capture_layout"],
        "retry_storage_v5"
    );

    let work = job.plan.work_capture_id_for_test();
    let binding = fixture.tracker.capture_completion_binding(work).unwrap();
    drain_publication(fixture);
    let proof = fixture
        .engine
        .verify_capture_completion(&id.to_string(), binding.clone())
        .await
        .unwrap();
    assert_eq!(proof["verified"], true);
    assert_eq!(proof["workId"], work);
    assert_eq!(proof["generation"], binding["generation"]);
    assert!(proof["committedManifestAuth"]
        .as_str()
        .is_some_and(full_scope::raw_hash));
    let generation = proof["generation"].as_u64().unwrap();
    let result = fixture
        .tracker
        .complete_upload(work, generation, true)
        .unwrap();
    if mutated {
        assert_eq!(result["sourceConfirmed"], false);
        let record = fixture.store.software_record(SOFTWARE).unwrap();
        assert_eq!(record["dirty"], true);
        assert_ne!(record["status"], "saved");
        let dirty = record["dirtyGeneration"].as_u64().unwrap();
        assert!(
            dirty > generation
                && record["lastConfirmedUploadedGeneration"].as_u64().unwrap() < dirty
        );
    }

    let destination = fixture._fixture.root.join("restored");
    SafeRoot::open(&fixture._fixture.root)
        .unwrap()
        .create_dir("restored")
        .unwrap();
    let root = SafeRoot::open(&destination).unwrap();
    let identity = root.identity().unwrap();
    let restore_id = Uuid::new_v4();
    let preview_id = Uuid::new_v4();
    let access = access(fixture, restore_id);
    let stop = Arc::new(AtomicBool::new(false));
    let manifest_hash = noland_storage::compact_json_hash(&manifest).unwrap();
    restore::select_payload(&mut manifest, None, false).unwrap();
    let layout = native_layout::native_restore_layout(&manifest, &destination).unwrap();
    let mappings = native_layout::logical_root_map(&layout.roots).unwrap();
    let preview = NativeRestorePreview::prepare_for_mode(
        restore_id,
        &manifest,
        &mappings,
        &destination,
        NativeObjectId {
            device: identity.device,
            file_id: identity.file_id,
        },
        NativeConflictMode::CreateOnly,
        RestoreMode::CompleteApplication,
    )
    .unwrap();
    assert_eq!(preview.entries.len(), 1);
    let relative = preview.entries[0].destination_relative.clone();
    let plan = FrozenPlan {
        version: 1,
        api: 22,
        operation: restore_id,
        instance: inner.instance,
        provider: access.provider.clone(),
        storage: access.session.root_cache_key(),
        created_at: chrono::Utc::now(),
        work: Work::Download {
            app: app.clone(),
            bundle,
            commit,
            manifest_hash,
            preview_id,
            frozen_plan_fingerprint: restore::fingerprint(&access.provider, preview_id, &preview)
                .unwrap(),
            files: None,
            destination,
            identity,
        },
    };
    plan.validate().unwrap();
    let control = NativeRestoreControl::approve(
        preview,
        restore::authority(inner).unwrap(),
        inner.check(access.provider.clone(), false, None, stop.clone()),
    )
    .unwrap();
    let control = Arc::new(control);
    let mut operation = OperationRecord {
        operation_id: restore_id,
        kind: "restore".into(),
        app_id: Some(app.clone()),
        state: "RUNNING".into(),
        created_at: plan.created_at,
        updated_at: plan.created_at,
        last_error: None,
        detail_json: json!({}),
    };
    // The fixture starts at the worker boundary, after enqueue normally
    // persists the exact approved selection and registers its live control.
    NativeEngine::bind_restore_selection(&plan, &control, &mut operation).unwrap();
    inner.db.upsert_operation(&operation).unwrap();
    inner
        .native_install_restore_control(restore_id, Arc::clone(&control))
        .unwrap();
    inner
        .db
        .set_operation_progress(restore_id, Some(&OperationProgress::new("queued", 0)))
        .unwrap();
    let restore_job = Job {
        plan: Arc::new(plan),
        access,
        guard: None,
        stop,
        controller: None,
        restore: Some(control),
    };
    // Discard observations from retry replay; only the restore can satisfy this.
    transport.fetched.lock().unwrap().clear();
    pipeline::download(
        inner,
        &restore_job,
        &checked(fixture, &restore_job, transport),
    )
    .await
    .unwrap();
    assert!(transport.fetched.lock().unwrap().contains(&pack));
    let (file, stamp) = root.read_file(&relative).unwrap();
    let mut bytes = Vec::new();
    assert_eq!(stamp.size, PAYLOAD.len() as u64);
    file.take(PAYLOAD.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes.as_slice(), PAYLOAD);
}

#[tokio::test]
async fn production_v5_source_to_verified_commit_and_native_restore() {
    let fixture = freeze_capture_fixture(false, false, None).await;
    let transport = LocalTransport::new(&fixture, false);
    upload(&fixture, &transport).await.unwrap();
    assert_eq!(transport.sent.lock().unwrap().len(), 1);
    finish_and_restore(&fixture, &transport, false).await;
}

#[tokio::test]
async fn production_v5_reopens_exact_pack_and_prepared_plan_without_saving_newer_source() {
    let mut fixture = freeze_capture_fixture(false, false, None).await;
    let transport = LocalTransport::new(&fixture, true);
    let original = serde_json::to_vec(&fixture.job.plan.as_ref()).unwrap();
    assert!(upload(&fixture, &transport).await.is_err());
    assert!(!transport.fail_pack_once.load(Ordering::Acquire));
    assert!(transport.fail_marker_once.load(Ordering::Acquire));
    assert_eq!(transport.sent.lock().unwrap().len(), 1);
    assert_not_published(&fixture, &transport).await;
    assert!(receipt(&fixture, "prepared.enc").is_none());
    let pack = transport.sent.lock().unwrap()[0].0.clone();
    assert!(transport.storage.stat(&pack).await.unwrap().is_none());
    reopen_original(&mut fixture, &original);

    assert!(upload(&fixture, &transport).await.is_err());
    assert!(!transport.fail_marker_once.load(Ordering::Acquire));
    {
        let sent = transport.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], sent[1], "retry sent a different immutable pack");
    }
    assert_not_published(&fixture, &transport).await;
    assert!(transport.storage.stat(&pack).await.unwrap().is_some());
    let prepared_manifest = receipt(&fixture, "prepared.enc").unwrap();
    let work = fixture.job.plan.work_capture_id_for_test().to_owned();
    let prepared = fixture.tracker.capture_completion_binding(&work).unwrap();
    assert!(fixture
        .engine
        .verify_capture_completion(&fixture.job.plan.operation.to_string(), prepared.clone())
        .await
        .is_err());

    const NEWER: &[u8] = b"newer local bytes, not any part of the original frozen upload";
    let path = fixture._fixture.root.join("software/save.dat");
    std::fs::write(&path, NEWER).unwrap();
    fixture.tracker.scan_metadata(SOFTWARE).unwrap();
    let record = fixture.store.software_record(SOFTWARE).unwrap();
    assert!(record["dirtyGeneration"].as_u64().unwrap() > prepared["generation"].as_u64().unwrap());
    reopen_original(&mut fixture, &original);
    upload(&fixture, &transport).await.unwrap();
    assert_eq!(
        transport.sent.lock().unwrap().len(),
        2,
        "prepared retry must not upload another pack"
    );
    assert_eq!(
        receipt(&fixture, "prepared.enc").unwrap(),
        prepared_manifest
    );
    assert_eq!(
        fixture.tracker.capture_completion_binding(&work).unwrap(),
        prepared
    );
    finish_and_restore(&fixture, &transport, true).await;
    assert_eq!(std::fs::read(path).unwrap().as_slice(), NEWER);
}
