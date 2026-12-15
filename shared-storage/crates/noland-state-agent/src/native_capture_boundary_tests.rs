// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::native_capture::{
    self, resume, NativeCaptureNode, NativeCaptureReceipt, NativeCaptureScope, NativeCaptureSink,
    NativeCaptureStamp,
};
use crate::native_host::{
    native_file_id, native_root_token, ApprovedNativeRoot, NativeCoverage, NativeRootRole,
    NativeSelection,
};
use noland_cas::native::PrivateRoot;
use noland_storage::retry_storage::{self, JournalKey, Limits, ReplayPolicy};
use serde_json::json;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

// Fixture-only checkpoint oracle held independently of the source filesystem;
// the production device-owner CAS/barriers are tested by the bridge.
struct Owner {
    op: Uuid,
    data: PrivateRoot,
    checkpoint: Mutex<Option<Vec<u8>>>,
    header: Mutex<Option<Header>>,
    stop_before_checkpoint: AtomicBool,
}

impl NativeRetryAuthority for Owner {
    fn operation(&self) -> Uuid {
        self.op
    }
    fn revision(&self) -> u64 {
        19
    }
    fn directory(&self) -> Result<PrivateRoot> {
        self.data.check()?;
        Ok(self.data.clone())
    }
    fn journal_key(&self) -> Result<JournalKey> {
        Ok(JournalKey::from_native_secret(&[18; 32]))
    }
    fn authorize(&self, header: &Header) -> Result<()> {
        if self.stop_before_checkpoint.load(Ordering::Acquire) {
            return Err(blocked("fixture stopped before first checkpoint"));
        }
        header.validate()?;
        let mut frozen = self.header.lock().unwrap();
        if header.operation != self.op
            || header.revision != self.revision()
            || frozen.as_ref().is_some_and(|original| original != header)
        {
            return Err(blocked("fixture header changed"));
        }
        *frozen = Some(header.clone());
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.checkpoint.lock().unwrap().clone())
    }
    fn store(&self, previous: Option<Digest>, bytes: &[u8]) -> Result<()> {
        let mut checkpoint = self.checkpoint.lock().unwrap();
        if checkpoint.as_deref().map(hash) != previous {
            return Err(blocked("fixture checkpoint CAS failed"));
        }
        *checkpoint = Some(bytes.to_vec());
        Ok(())
    }
    fn checkpoint_allocation_bound(&self, _: u64) -> Result<u64> {
        Ok(64 << 20)
    }
    fn checkpoint_allocated_bytes(&self) -> Result<u64> {
        Ok(0)
    }
    fn verify_never_prepared(&self) -> Result<()> {
        let header = self.header.lock().unwrap();
        let checkpoint = self.checkpoint.lock().unwrap();
        if header.is_some() || checkpoint.is_some() {
            return Err(blocked("fixture left generation zero"));
        }
        match self.data.names()?.as_slice() {
            [] => {}
            [name] if name == ".cas.lock" && self.data.read(name)?.metadata()?.len() == 0 => {}
            _ => return Err(blocked("retained fixture retry artifacts")),
        }
        self.data.check()?;
        Ok(())
    }
    fn prepared_boundary_mac(&self, bytes: &[u8]) -> Result<Option<Digest>> {
        self.data.check()?;
        Ok(Some(*blake3::keyed_hash(&[37; 32], bytes).as_bytes()))
    }
}

struct Sink {
    node: NativeCaptureNode,
    stop_before_receipt: AtomicBool,
    receipt: Mutex<Option<Arc<NativeCaptureReceipt>>>,
}

impl NativeCaptureSink for Sink {
    fn node_page(
        &self,
        _: &NativeCaptureScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<NativeCaptureNode>> {
        assert_eq!((offset, limit), (0, 1));
        Ok(vec![self.node.clone()])
    }
    fn accept(&self, receipt: Arc<NativeCaptureReceipt>) -> Result<()> {
        receipt.revalidate()?;
        if self.stop_before_receipt.load(Ordering::Acquire) {
            return Err(blocked("fixture stopped before first receipt"));
        }
        *self.receipt.lock().unwrap() = Some(receipt);
        Ok(())
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn rejected<T: std::fmt::Debug>(result: Result<T>, expected: &str) {
    let error = result.unwrap_err().to_string();
    assert!(
        error.contains(expected),
        "expected {expected:?}, got {error}"
    );
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Fixture {
    // Drop held roots and the agent before removing the fixture directory.
    agent: StateAgent,
    owner: Arc<Owner>,
    sink: Arc<Sink>,
    master: MasterKey,
    provider: LocalStorage,
    app: AppId,
    app_path: PathBuf,
    root_identity: (u64, u64),
    selection: crate::native_host::NativeSelection,
    temp: Temp,
}

impl Fixture {
    fn config(temp: &Temp, instance: Uuid) -> crate::AgentConfig {
        let mut config = crate::AgentConfig::isolated(temp.0.join("agent"));
        config.instance_id = instance;
        config.native_host = true;
        config.converge_complete_backups = false;
        config
    }
    fn register(agent: &StateAgent, app: &AppId, path: &Path, root_identity: (u64, u64), op: Uuid) {
        agent
            .native_register(
                AppIdentity::new(app.clone(), "Synthetic native boundary"),
                vec![ApprovedNativeRoot {
                    id: "saves".into(),
                    path: path.into(),
                    allowed_files: None,
                    expected_identity: Some(root_identity),
                    role: NativeRootRole::Save,
                }],
            )
            .unwrap();
        agent
            .native_set_publication_guard(op, Arc::new(|| Ok(())))
            .unwrap();
    }
    fn new() -> Self {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("quicksave-retry-boundary-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let temp = Temp(root);
        let app_path = temp.0.join("source");
        std::fs::create_dir(&app_path).unwrap();
        let data = b"the original synthetic bytes";
        let source = app_path.join("save.bin");
        std::fs::write(&source, data).unwrap();
        let root_meta = app_path.metadata().unwrap();
        let root_identity = (root_meta.dev(), root_meta.ino());
        let app = AppId("quicksave.synthetic.prepared-boundary".into());
        let op = Uuid::new_v4();
        let config = Self::config(&temp, Uuid::new_v4());
        for directory in [&config.paths.state_root, &config.paths.run_root] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory)
                .unwrap();
        }
        let agent = StateAgent::boot(config).unwrap();
        set_mode(&agent.config.paths.packs, 0o700);
        Self::register(&agent, &app, &app_path, root_identity, op);
        let logical_root = native_root_token(&app, "saves");
        let sink = Arc::new(Sink {
            node: NativeCaptureNode {
                id: native_file_id(&logical_root, "save.bin"),
                root_id: "saves".into(),
                logical_root,
                path: "save.bin".into(),
                kind: "file".into(),
                size: data.len() as u64,
                stamp: NativeCaptureStamp::from_metadata(&source.metadata().unwrap()).unwrap(),
                link_target_hash: None,
            },
            stop_before_receipt: AtomicBool::new(false),
            receipt: Mutex::new(None),
        });
        let scope = NativeCaptureScope {
            version: 1,
            work_id: Uuid::new_v4().to_string(),
            metadata_identity: "5".repeat(64),
            node_count: 1,
            full_scope: None,
        };
        let keys = native_capture::install(&agent, op, &app, scope.clone(), sink.clone()).unwrap();
        let selection = NativeSelection {
            version: 1,
            file_keys: Some(keys),
            roots_fingerprint: agent.native_binding_fingerprint(&app).unwrap(),
            destination: None,
            destination_identity: None,
            snapshot_identity: Some(scope.metadata_identity.clone()),
            expected_files: None,
            capture_scope: Some(scope),
            coverage: NativeCoverage::SelectedNodes,
            software_instance_id: Some("boundary-installation".into()),
        };
        let now = Utc::now();
        agent.db.upsert_operation(&OperationRecord {
            operation_id: op, kind: "backup".into(), app_id: Some(app.clone()), state: "QUEUED".into(), created_at: now, updated_at: now, last_error: None,
            detail_json: serde_json::json!({"app_id": app, "mode": "custom", "performance_mode": "automatic", "regenerable_caches": "include", "native_selection": selection, "client_operation_id": op, "_historical_test_fixture": true}),
        }).unwrap();
        let owner = Arc::new(Owner {
            op,
            data: PrivateRoot::create(&temp.0.join("authority-data")).unwrap(),
            checkpoint: Mutex::new(None),
            header: Mutex::new(None),
            stop_before_checkpoint: AtomicBool::new(true),
        });
        agent.native_set_retry_authority(owner.clone()).unwrap();
        let provider = LocalStorage::new(temp.0.join("provider"));
        Self {
            agent,
            owner,
            sink,
            master: MasterKey::generate(),
            provider,
            app,
            app_path,
            root_identity,
            selection,
            temp,
        }
    }
    async fn run(&self) -> Result<BundleManifest> {
        run_backup(
            &self.agent,
            &self.app,
            BackupMode::Custom,
            BackupPerformanceMode::Automatic,
            &self.provider,
            &self.master,
            Some(self.owner.op),
        )
        .await
    }
    fn restart(mut self) -> Self {
        let config = Self::config(&self.temp, self.agent.config.instance_id);
        drop(self.agent);
        self.agent = StateAgent::boot(config).unwrap();
        self.agent.recover().unwrap();
        Self::register(
            &self.agent,
            &self.app,
            &self.app_path,
            self.root_identity,
            self.owner.op,
        );
        self.agent
            .native_set_retry_authority(self.owner.clone())
            .unwrap();
        self
    }
    fn reattach(&self) -> Result<()> {
        native_capture::resume::reattach_pending_prepared_capture(
            &self.agent,
            self.owner.op,
            &self.selection,
            &self.provider.storage_identity().unwrap().cache_key(),
            &self.master,
            self.sink.clone(),
        )
    }
    fn dir(&self) -> Dir {
        Dir::open(&self.agent, self.owner.op, false)
            .unwrap()
            .unwrap()
    }

    fn operation(&self) -> OperationRecord {
        self.agent.db.get_operation(self.owner.op).unwrap().unwrap()
    }

    fn probe(&self) -> Result<bool> {
        resume::pending_capture_never_prepared(&self.agent, self.owner.op, &self.selection)
    }

    fn arm(&self) -> Result<()> {
        resume::arm_never_prepared_retry(&self.agent, self.owner.op, &self.selection)
    }

    fn install_scope(&self, scope: NativeCaptureScope) {
        let keys = native_capture::install(
            &self.agent,
            self.owner.op,
            &self.app,
            scope,
            self.sink.clone(),
        )
        .unwrap();
        assert!(Some(keys) == self.selection.file_keys);
    }

    fn queue_retry(&self) {
        // LocalStorage bypasses RPC admission; model its same-ID queue transition.
        let mut record = self.operation();
        assert_eq!(record.state, "FAILED");
        record.state = "QUEUED".into();
        record.last_error = None;
        record.updated_at = Utc::now();
        crate::operation_diagnostics::begin_retry(&mut record);
        let retry_count = record.detail_json["retry_count"].as_u64().unwrap_or(0);
        record.detail_json["retry_count"] = json!(retry_count + 1);
        self.agent.db.upsert_operation(&record).unwrap();
        self.agent
            .db
            .set_operation_progress(self.owner.op, Some(&OperationProgress::new("queued", 0)))
            .unwrap();
    }

    fn assert_no_preparation(&self) {
        let dir = self.dir();
        for ext in ["enc", "partial", "native-start"] {
            assert!(dir.metadata(ext).unwrap().is_none(), "unexpected {ext}");
        }
        assert!(self.owner.verify_never_prepared().is_ok());
        assert!(self.sink.receipt.lock().unwrap().is_none());
        assert!(self
            .agent
            .db
            .associations_for_app(&self.app)
            .unwrap()
            .is_empty());
    }

    async fn failed_before_preparation() -> Self {
        let fixture = Self::new();
        let resume_dir = fixture.agent.config.paths.packs.join("resume");
        std::fs::create_dir(&resume_dir).unwrap();
        set_mode(&resume_dir, 0o770);
        let error = fixture.run().await.unwrap_err().to_string();
        assert!(
            error.contains("prepared directory changed or is not owner-controlled"),
            "{error}"
        );
        // The direct worker returns its real error; the RPC wrapper normally persists it.
        let mut record = fixture.operation();
        record.state = "FAILED".into();
        record.updated_at = Utc::now();
        record.last_error = Some(error);
        fixture.agent.db.upsert_operation(&record).unwrap();

        let fixture = fixture.restart();
        rejected(
            fixture.probe(),
            "prepared directory changed or is not owner-controlled",
        );
        set_mode(&resume_dir, 0o700);
        fixture.assert_no_preparation();
        assert!(fixture.probe().unwrap());
        fixture
    }
}

#[tokio::test]
async fn pre_checkpoint_resume_promotes_only_the_device_bound_original_plan() {
    let fixture = Fixture::new();
    let error = fixture.run().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("fixture stopped before first checkpoint"),
        "{error}"
    );
    assert!(fixture.owner.load().unwrap().is_none());
    let dir = fixture.dir();
    let original = load(&dir, &fixture.agent, &fixture.master, fixture.owner.op)
        .unwrap()
        .unwrap()
        .prepared
        .manifest;
    std::fs::rename(
        dir.path.join(dir.name("enc")),
        dir.path.join(dir.name("partial")),
    )
    .unwrap();
    dir.file.sync_all().unwrap();
    drop(dir);
    let fixture = fixture.restart();
    let dir = fixture.dir();
    let (ticket_bytes, _) = dir.read("native-start", TICKET_LIMIT, true).unwrap();
    let mut forged: Start = serde_json::from_slice(&ticket_bytes).unwrap();
    forged.ciphertext[0] ^= 1;
    let ticket_path = dir.path.join(dir.name("native-start"));
    std::fs::write(&ticket_path, serde_json::to_vec(&forged).unwrap()).unwrap();
    assert!(fixture.reattach().is_err());
    assert!(!native_capture::is_installed(
        &fixture.agent,
        fixture.owner.op
    ));
    std::fs::write(&ticket_path, ticket_bytes).unwrap();
    drop(dir);
    fixture
        .owner
        .data
        .create_file("unexpected-payload")
        .unwrap();
    assert!(fixture.reattach().is_err());
    let artifact = fixture
        .owner
        .data
        .source("unexpected-payload")
        .unwrap()
        .native_identity()
        .unwrap();
    fixture
        .owner
        .data
        .remove_file("unexpected-payload", artifact)
        .unwrap();
    fixture.reattach().unwrap();
    let counts = native_capture::counters(&fixture.agent, fixture.owner.op)
        .unwrap()
        .unwrap();
    assert_eq!(counts.metadata_file_opens, 0);
    assert_eq!(counts.inventory_nodes, 0);
    assert!(fixture.sink.receipt.lock().unwrap().is_none());
    assert!(fixture.dir().metadata("enc").unwrap().is_none());
    fixture
        .owner
        .stop_before_checkpoint
        .store(false, Ordering::Release);
    let completed = fixture.run().await.unwrap();
    assert_eq!(completed.bundle_id, original.bundle_id);
    assert_eq!(completed.commit_id, original.commit_id);
    assert!(fixture.sink.receipt.lock().unwrap().is_some());
}

#[tokio::test]
async fn final_checkpoint_promotes_authenticated_stage_and_accepts_first_receipt_without_source() {
    let fixture = Fixture::new();
    let error = fixture.run().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("fixture stopped before first checkpoint"),
        "{error}"
    );
    let dir = fixture.dir();
    let (initial, _) = dir.read("enc", ENVELOPE_LIMIT, true).unwrap();
    fixture
        .owner
        .stop_before_checkpoint
        .store(false, Ordering::Release);
    fixture
        .sink
        .stop_before_receipt
        .store(true, Ordering::Release);
    let error = fixture.run().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("fixture stopped before first receipt"),
        "{error}"
    );
    assert!(fixture.sink.receipt.lock().unwrap().is_none());
    let original = load(&dir, &fixture.agent, &fixture.master, fixture.owner.op)
        .unwrap()
        .unwrap();
    assert!(matches!(original.phase, Some(Phase::Final(..))));
    let original = original.prepared.manifest;
    // Model the stable namespace immediately after the final CAS and before rename.
    std::fs::rename(
        dir.path.join(dir.name("enc")),
        dir.path.join(dir.name("partial")),
    )
    .unwrap();
    dir.write_new("enc", &initial).unwrap();
    drop(dir);
    std::fs::remove_file(fixture.app_path.join("save.bin")).unwrap();
    let fixture = fixture.restart();
    let proof_path = fixture
        .agent
        .config
        .paths
        .packs
        .join(format!("{}.native-capture.enc", fixture.owner.op));
    let saved_proof = proof_path.with_extension("fixture-hold");
    std::fs::rename(&proof_path, &saved_proof).unwrap();
    assert!(fixture.reattach().is_err());
    assert!(!native_capture::is_installed(
        &fixture.agent,
        fixture.owner.op
    ));
    std::fs::rename(saved_proof, proof_path).unwrap();
    fixture.reattach().unwrap();
    assert!(fixture.sink.receipt.lock().unwrap().is_none());
    fixture
        .sink
        .stop_before_receipt
        .store(false, Ordering::Release);
    let committed = fixture.run().await.unwrap();
    assert_eq!(committed.bundle_id, original.bundle_id);
    assert_eq!(committed.commit_id, original.commit_id);
    assert_eq!(
        noland_storage::compact_json_hash(&committed).unwrap(),
        noland_storage::compact_json_hash(&original).unwrap()
    );
    let actual = noland_storage::read_committed_manifest(
        &fixture.provider,
        &fixture.master,
        &fixture.app,
        original.bundle_id,
    )
    .await
    .unwrap();
    assert_eq!(
        actual.files[0].file_hash,
        format!(
            "blake3:{}",
            blake3::hash(b"the original synthetic bytes").to_hex()
        )
    );
    let counts = native_capture::counters(&fixture.agent, fixture.owner.op)
        .unwrap()
        .unwrap();
    assert_eq!(counts.metadata_file_opens, 0);
    assert_eq!(counts.inventory_nodes, 0);
    assert_eq!(counts.source_proofs_recorded, 0);
    assert_eq!(counts.accepted_receipts, 1);
}

#[tokio::test]
async fn never_prepared_retry_commits_same_operation_using_only_frozen_paths() {
    let fixture = Fixture::failed_before_preparation().await;
    let original = fixture.operation();
    let sibling = fixture.app_path.join("unselected.bin");
    let special = fixture.app_path.join("unselected.fifo");
    std::fs::write(&sibling, b"not selected").unwrap();
    // A whole-root reconciliation would reject this special file, not just skip capture of it.
    let fifo = CString::new(special.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(fixture
        .agent
        .db
        .list_dirty_apps()
        .unwrap()
        .iter()
        .any(|dirty| dirty.app_id == fixture.app && dirty.requires_reconciliation));

    fixture.install_scope(fixture.selection.capture_scope.clone().unwrap());
    fixture.arm().unwrap();
    fixture.queue_retry();
    fixture
        .owner
        .stop_before_checkpoint
        .store(false, Ordering::Release);
    let manifest = fixture.run().await.unwrap();

    let finished = fixture.operation();
    assert_eq!(finished.operation_id, original.operation_id);
    assert_eq!(finished.created_at, original.created_at);
    assert_eq!(finished.state, "COMPLETED");
    assert!(finished.last_error.is_none());
    assert_eq!(finished.detail_json["retry_count"], 1);
    assert_eq!(
        finished.detail_json["native_selection"],
        original.detail_json["native_selection"]
    );
    assert_eq!(operation_metrics(&finished).num_files_scanned, 1);
    for path in [&sibling, &special] {
        assert!(fixture
            .agent
            .db
            .get_path_by_canonical(path.to_str().unwrap())
            .unwrap()
            .is_none());
    }
    let actual = read_committed_manifest(
        &fixture.provider,
        &fixture.master,
        &fixture.app,
        manifest.bundle_id,
    )
    .await
    .unwrap();
    assert_eq!(actual.commit_id, manifest.commit_id);
    assert_eq!(actual.files.len(), 1);
    assert_eq!(actual.files[0].logical_root, fixture.sink.node.logical_root);
    assert_eq!(actual.files[0].relative_path, "save.bin");
    assert_eq!(
        actual.files[0].file_hash,
        format!(
            "blake3:{}",
            blake3::hash(b"the original synthetic bytes").to_hex()
        )
    );
    let evidence = fixture
        .sink
        .receipt
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .evidence()
        .unwrap();
    assert_eq!(
        evidence["sourceExpectedManifestAuth"]["operationId"],
        json!(original.operation_id)
    );
    assert_eq!(
        evidence["workId"],
        json!(fixture.selection.capture_scope.as_ref().unwrap().work_id)
    );
    let counts = native_capture::counters(&fixture.agent, fixture.owner.op)
        .unwrap()
        .unwrap();
    assert_eq!(counts.frozen_pages, 1);
    assert_eq!(counts.inventory_nodes, 0);
    assert_eq!(counts.accepted_receipts, 1);
}

#[tokio::test]
async fn never_prepared_retry_commits_after_local_disk_admission_failure() {
    let fixture = Fixture::failed_before_preparation().await;
    let mut original = fixture.operation();
    original.detail_json["retry_count"] = json!(1);
    // Produce the actual persisted diagnostic without allocating or filling a disk.
    original.last_error = Some(
        disk::ensure_space(&fixture.app_path, u64::MAX)
            .unwrap_err()
            .to_string(),
    );
    fixture.agent.db.upsert_operation(&original).unwrap();
    rejected(fixture.probe(), "original failure is not eligible");
    original.last_error = Some(
        disk::ensure_space(&fixture.agent.config.paths.snapshots, u64::MAX)
            .unwrap_err()
            .to_string(),
    );
    fixture.agent.db.upsert_operation(&original).unwrap();
    assert!(fixture.probe().unwrap());

    fixture.install_scope(fixture.selection.capture_scope.clone().unwrap());
    fixture.arm().unwrap();
    fixture.queue_retry();
    fixture
        .owner
        .stop_before_checkpoint
        .store(false, Ordering::Release);
    let manifest = fixture.run().await.unwrap();
    let finished = fixture.operation();
    assert_eq!(finished.operation_id, original.operation_id);
    assert_eq!(finished.created_at, original.created_at);
    assert_eq!(finished.state, "COMPLETED");
    assert_eq!(finished.detail_json["retry_count"], 2);
    assert_eq!(finished.detail_json["commit_id"], json!(manifest.commit_id));
    assert_eq!(manifest.files.len(), 1);
}

#[tokio::test]
async fn never_prepared_retry_rejects_a_different_scope_or_coordinator() {
    let fixture = Fixture::failed_before_preparation().await;
    let mut wrong = fixture.selection.clone();
    wrong.capture_scope.as_mut().unwrap().work_id = Uuid::new_v4().to_string();
    rejected(
        resume::pending_capture_never_prepared(&fixture.agent, fixture.owner.op, &wrong),
        "original never-prepared submission changed",
    );
    fixture.install_scope(wrong.capture_scope.unwrap());
    rejected(
        fixture.arm(),
        "native frozen capture selection/binding changed",
    );
    fixture.queue_retry();
    rejected(
        fixture.run().await,
        "retry lacks its original prepared boundary",
    );
    fixture.assert_no_preparation();
}

#[tokio::test]
async fn never_prepared_probe_rejects_retained_artifacts_and_nonpristine_owner() {
    let fixture = Fixture::failed_before_preparation().await;
    let dir = fixture.dir();
    let op = fixture.owner.op;
    for ext in ["enc", "partial", "native-start"] {
        dir.write_new(ext, b"retained preparation").unwrap();
        assert!(
            !fixture.probe().unwrap(),
            "classified {ext} as never prepared"
        );
        let path = dir.path.join(dir.name(ext));
        assert_eq!(std::fs::read(&path).unwrap(), b"retained preparation");
        std::fs::remove_file(path).unwrap();
    }
    let packs = &fixture.agent.config.paths.packs;
    for name in [
        format!("{op}.native-capture.enc"),
        format!("{op}.native-capture.native-partial-fixture"),
    ] {
        let path = packs.join(name);
        std::fs::write(&path, b"retained proof").unwrap();
        set_mode(&path, 0o600);
        rejected(
            fixture.probe(),
            "retained native capture proof or proof staging",
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"retained proof");
        std::fs::remove_file(path).unwrap();
    }
    set_mode(packs, 0o770);
    rejected(
        fixture.probe(),
        "prepared directory changed or is not owner-controlled",
    );
    set_mode(packs, 0o700);
    let data = fixture.owner.data.path();
    set_mode(data, 0o770);
    rejected(fixture.probe(), "could not prove generation zero");
    set_mode(data, 0o700);

    fixture
        .owner
        .data
        .create_file("retained-retry-artifact")
        .unwrap();
    rejected(fixture.probe(), "could not prove generation zero");
    std::fs::remove_file(data.join("retained-retry-artifact")).unwrap();
    assert!(fixture.probe().unwrap());

    // Each device marker independently blocks admission even with an empty resume directory.
    fixture
        .owner
        .store(None, b"retained opaque checkpoint")
        .unwrap();
    rejected(fixture.probe(), "could not prove generation zero");
    assert_eq!(
        fixture.owner.checkpoint.lock().unwrap().take().unwrap(),
        b"retained opaque checkpoint"
    );
    let header = Header {
        format: retry_storage::FORMAT.into(),
        operation: op,
        revision: fixture.owner.revision(),
        scope_digest: [1; 32],
        native_authority_digest: [2; 32],
        repository: [3; 32],
        provider_identity: [4; 32],
        key_binding: [5; 32],
        parent: None,
        capture_policy_digest: [6; 32],
        replay_policy: ReplayPolicy::RetainLocalPrefix,
        limits: Limits {
            disk_bytes: 128 << 20,
            memory_bytes: 64 << 20,
            cache_bytes: 8 << 20,
            cache_packs: 1,
            workers: 1,
            queued_requests: 1,
            max_references: 1,
            max_artifacts: 1,
            remote_bytes: 0,
        },
    };
    fixture
        .owner
        .stop_before_checkpoint
        .store(false, Ordering::Release);
    fixture.owner.authorize(&header).unwrap();
    assert!(fixture.owner.load().unwrap().is_none());
    rejected(fixture.probe(), "could not prove generation zero");
}

#[tokio::test]
async fn never_prepared_retry_rechecks_journal_and_completion_and_consumes_arm_once() {
    let fixture = Fixture::failed_before_preparation().await;
    let op = fixture.owner.op;
    let record = fixture.operation();
    let mut contaminated = record.clone();
    contaminated.detail_json["completion"] = json!({"durable": true});
    fixture.agent.db.upsert_operation(&contaminated).unwrap();
    rejected(fixture.probe(), "transfer or completion evidence");
    crate::operation_diagnostics::begin_retry(&mut contaminated);
    fixture.agent.db.upsert_operation(&contaminated).unwrap();
    rejected(fixture.probe(), "transfer or completion evidence");
    fixture.agent.db.upsert_operation(&record).unwrap();

    let mut progress = OperationProgress::new("committing", 0);
    progress.detail_json["finalization"] = json!({"stage": "publishing_catalog"});
    fixture
        .agent
        .db
        .set_operation_progress(op, Some(&progress))
        .unwrap();
    rejected(fixture.probe(), "transfer or completion evidence");
    fixture.agent.db.set_operation_progress(op, None).unwrap();

    let journal_entry = SyncJournalEntry::pending(
        op,
        "fixture-pack",
        ContentObjectKind::Pack,
        SyncDirection::Upload,
    );
    let db = &fixture.agent.db;
    db.upsert_sync_journal_entry(&journal_entry).unwrap();
    rejected(fixture.probe(), "transfer or completion evidence");
    fixture.install_scope(fixture.selection.capture_scope.clone().unwrap());
    rejected(fixture.arm(), "transfer or completion evidence");
    assert_eq!(
        db.delete_sync_journal_entries_for_kind_direction(
            op,
            ContentObjectKind::Pack,
            SyncDirection::Upload,
        )
        .unwrap(),
        1
    );

    fixture.arm().unwrap();
    fixture.queue_retry();
    // Simulate evidence appearing after admission. The worker must stop before any preparation.
    db.upsert_sync_journal_entry(&journal_entry).unwrap();
    rejected(fixture.run().await, "transfer or completion evidence");
    assert_eq!(db.sync_journal_summary(op).unwrap().total_items, 1);
    fixture.assert_no_preparation();

    db.delete_sync_journal_entries_for_kind_direction(
        op,
        ContentObjectKind::Pack,
        SyncDirection::Upload,
    )
    .unwrap();
    rejected(
        fixture.run().await,
        "retry lacks its original prepared boundary",
    );
    fixture.assert_no_preparation();
}

#[test]
fn ambiguous_prepared_names_never_choose_an_old_or_unattested_envelope() {
    let initial = [1; 32];
    let final_digest = [2; 32];
    let marker = Final {
        initial,
        ciphertext: final_digest,
        proof_hash: "fixture".into(),
    };
    assert!(select(initial, None, None, Some(initial), true).is_err());
    assert!(select(initial, None, Some(initial), Some(final_digest), true).is_err());
    assert!(select(initial, Some(&marker), Some(initial), None, true).is_err());
    assert!(select(initial, Some(&marker), None, Some(final_digest), true).is_err());
    assert!(select(
        initial,
        Some(&marker),
        Some(final_digest),
        Some(final_digest),
        true
    )
    .is_err());
    assert!(select(initial, Some(&marker), Some(initial), Some([3; 32]), true).is_err());
    assert!(select(initial, Some(&marker), Some(final_digest), None, true).is_ok());
    assert!(select(
        initial,
        Some(&marker),
        Some(initial),
        Some(final_digest),
        true
    )
    .is_ok());
}
