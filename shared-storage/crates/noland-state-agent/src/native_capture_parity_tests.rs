// SPDX-License-Identifier: GPL-3.0-only
// Native receipt/reuse regressions for No Land 6054cdf4 parity.
use super::*;
use crate::native_host::{native_root_token, ApprovedNativeRoot, NativeRootRole};
use noland_state_core::{AppIdentity, BackupMode, BackupPerformanceMode, OperationRecord};
use noland_storage::LocalStorage;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[test]
fn frozen_selection_allows_directory_entry_churn_but_preserves_root_authority() {
    let fixture = Fixture::new();
    let capture = || {
        let metadata = std::fs::metadata(&fixture.source).unwrap();
        RootCapture {
            id: "approved-root".into(),
            logical_root: "installation".into(),
            stamp: NativeCaptureStamp::from_metadata(&metadata).unwrap(),
            mode: metadata.mode(),
            owner: metadata.uid(),
            group: metadata.gid(),
            link_count: metadata.nlink(),
        }
    };
    let original = capture();
    std::fs::create_dir(fixture.source.join("unregistered")).unwrap();
    let live = capture();
    assert!(original.matches_before_capture(&live, true));
    assert!(!original.matches_before_capture(&live, false));
    let mut changed_permissions = live;
    changed_permissions.mode ^= 0o020;
    assert!(!original.matches_before_capture(&changed_permissions, true));
    changed_permissions.mode = original.mode;
    changed_permissions.stamp.file_id[0] ^= 1;
    assert!(!original.matches_before_capture(&changed_permissions, true));
}

struct Sink {
    node: NativeCaptureNode,
    epoch: Mutex<Option<String>>,
}
impl NativeCaptureSink for Sink {
    fn node_page(
        &self,
        _: &NativeCaptureScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<NativeCaptureNode>> {
        Ok(std::iter::once(self.node.clone())
            .skip(offset)
            .take(limit)
            .collect())
    }
    fn reuse_epoch(&self, _: &NativeCaptureScope) -> Result<Option<String>> {
        Ok(self.epoch.lock().unwrap().clone())
    }
    fn accept(&self, receipt: Arc<NativeCaptureReceipt>) -> Result<()> {
        receipt.revalidate()
    }
}
struct Fixture {
    agent: StateAgent,
    root: PathBuf,
    source: PathBuf,
    app: AppId,
    master: MasterKey,
    provider: LocalStorage,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("native-capture-parity-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = root.join("synthetic-app");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("asset.bin"), vec![42; 1 << 20]).unwrap();
        let mut config = crate::AgentConfig::isolated(root.join("agent"));
        config.native_host = true;
        config.converge_complete_backups = false;
        config.paths.ensure_dirs().unwrap();
        for path in [
            &config.paths.state_root,
            &config.paths.run_root,
            &config.paths.staging,
            &config.paths.snapshots,
            &config.paths.packs,
            &config.paths.restore,
            &config.paths.checkpoints,
            &config.paths.cache,
        ] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let agent = StateAgent::boot(config).unwrap();
        let app = AppId("quicksave.synthetic.native-parity".into());
        let metadata = std::fs::metadata(&source).unwrap();
        agent
            .native_register(
                AppIdentity::new(app.clone(), "Synthetic native parity"),
                vec![ApprovedNativeRoot {
                    id: "payload".into(),
                    path: source.clone(),
                    allowed_files: None,
                    expected_identity: Some((metadata.dev(), metadata.ino())),
                    role: NativeRootRole::Data,
                }],
            )
            .unwrap();
        let provider = LocalStorage::new(root.join("repository"));
        Self {
            root,
            source,
            agent,
            app,
            master: MasterKey::generate(),
            provider,
        }
    }
    fn install(&self, epoch: Option<&str>) -> (Uuid, Arc<Sink>) {
        let operation = Uuid::new_v4();
        let logical = native_root_token(&self.app, "payload");
        let metadata = std::fs::metadata(self.source.join("asset.bin")).unwrap();
        let sink = Arc::new(Sink {
            node: NativeCaptureNode {
                id: native_file_id(&logical, "asset.bin"),
                root_id: "payload".into(),
                logical_root: logical,
                path: "asset.bin".into(),
                kind: "file".into(),
                size: metadata.len(),
                stamp: NativeCaptureStamp::from_metadata(&metadata).unwrap(),
                link_target_hash: None,
            },
            epoch: Mutex::new(epoch.map(str::to_owned)),
        });
        let scope = NativeCaptureScope {
            version: 1,
            work_id: Uuid::new_v4().to_string(),
            metadata_identity: "3".repeat(64),
            node_count: 1,
            full_scope: None,
        };
        let keys = install(
            &self.agent,
            operation,
            &self.app,
            scope.clone(),
            sink.clone(),
        )
        .unwrap();
        let selection = crate::native_host::NativeSelection {
            version: 1,
            file_keys: Some(keys),
            roots_fingerprint: self.agent.native_binding_fingerprint(&self.app).unwrap(),
            destination: None,
            destination_identity: None,
            snapshot_identity: Some(scope.metadata_identity.clone()),
            expected_files: None,
            capture_scope: Some(scope),
            coverage: crate::native_host::NativeCoverage::SelectedNodes,
            software_instance_id: Some("synthetic-installation".into()),
        };
        validate_selection(
            &self.agent,
            operation,
            selection.capture_scope.as_ref().unwrap(),
            selection.file_keys.as_ref().unwrap(),
            &selection.roots_fingerprint,
            selection.coverage,
            selection.software_instance_id.as_deref(),
        )
        .unwrap();
        self.agent.db.upsert_operation(&OperationRecord {
            operation_id: operation, kind: "backup".into(), app_id: Some(self.app.clone()), state: "QUEUED".into(),
            created_at: chrono::Utc::now(), updated_at: chrono::Utc::now(), last_error: None,
            detail_json: serde_json::json!({"app_id": self.app, "mode":"custom", "performance_mode":"automatic",
                "regenerable_caches":"include", "native_selection":selection, "client_operation_id":operation}),
        }).unwrap();
        self.agent
            .native_set_publication_guard(operation, Arc::new(|| Ok(())))
            .unwrap();
        // Use the same authenticated, fsync-backed isolated authority as the
        // native pipeline tests; production capture now requires this owner.
        self.agent
            .native_set_retry_authority(crate::backup::fixture_retry_authority(
                &self.root.join(format!("retry-{operation}")),
                operation,
            ))
            .unwrap();
        (operation, sink)
    }
    async fn capture(&self, operation: Uuid) -> BundleManifest {
        crate::backup::run_backup(
            &self.agent,
            &self.app,
            BackupMode::Custom,
            BackupPerformanceMode::Automatic,
            &self.provider,
            &self.master,
            Some(operation),
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn native_parity_matching_stamps_and_epochs_never_authorize_prior_content() {
    let fixture = Fixture::new();
    let (first, first_sink) = fixture.install(Some("covered-epoch-one"));
    let manifest = fixture.capture(first).await;
    assert_eq!(
        fixture
            .agent
            .db
            .get_operation_metrics(first)
            .unwrap()
            .unwrap()
            .num_files_rehashed,
        1
    );
    let (next, sink) = fixture.install(Some("covered-epoch-one"));
    assert_eq!(first_sink.node.stamp, sink.node.stamp);
    assert_eq!(
        *first_sink.epoch.lock().unwrap(),
        *sink.epoch.lock().unwrap()
    );
    assert!(!prove_reuse(&fixture.agent, next, &manifest.files[0]).unwrap());
    *sink.epoch.lock().unwrap() = Some("gap-after-freeze".into());
    assert!(!prove_reuse(&fixture.agent, next, &manifest.files[0]).unwrap());
    let (no_epoch, _) = fixture.install(None);
    assert!(!prove_reuse(&fixture.agent, no_epoch, &manifest.files[0]).unwrap());
    let (changed_epoch, _) = fixture.install(Some("restarted-tracker"));
    assert!(!prove_reuse(&fixture.agent, changed_epoch, &manifest.files[0]).unwrap());
}

#[tokio::test]
async fn native_parity_dirty_file_is_rehashed_even_with_matching_receipt_and_stamp() {
    let fixture = Fixture::new();
    let (first, _) = fixture.install(Some("covered-epoch"));
    let original = fixture.capture(first).await;
    let path = fixture
        .agent
        .db
        .get_path_by_canonical(fixture.source.join("asset.bin").to_str().unwrap())
        .unwrap()
        .unwrap();
    fixture
        .agent
        .db
        .mark_dirty(&fixture.app, Some(path.path_id), false)
        .unwrap();
    let (next, _) = fixture.install(Some("covered-epoch"));
    let result = fixture.capture(next).await;
    assert_eq!(result.files[0].file_hash, original.files[0].file_hash);
    let metrics = fixture
        .agent
        .db
        .get_operation_metrics(next)
        .unwrap()
        .unwrap();
    assert_eq!(metrics.num_files_rehashed, 1);
    assert_eq!(metrics.num_files_skipped_fast_identity, 0);
    assert!(metrics.num_chunks_reused > 0);
}

#[tokio::test]
async fn native_parity_unchanged_backup_rereads_deduplicates_and_checks_missing_packs() {
    let fixture = Fixture::new();
    let (first, _) = fixture.install(Some("covered-epoch"));
    let original = fixture.capture(first).await;
    let (next, _) = fixture.install(Some("covered-epoch"));
    let reused = fixture.capture(next).await;
    assert_ne!(reused.bundle_id, original.bundle_id);
    let metrics = fixture
        .agent
        .db
        .get_operation_metrics(next)
        .unwrap()
        .unwrap();
    assert_eq!(metrics.num_files_skipped_fast_identity, 0);
    assert_eq!(metrics.bytes_hashed, 1 << 20);
    assert_eq!(metrics.num_files_rehashed, 1);
    assert_eq!(metrics.bytes_packed, 0);
    assert_eq!(reused.consistency, ConsistencyKind::BestEffort);
    assert!(has_stable_file_consistency(&reused));
    assert_eq!(
        counters(&fixture.agent, next)
            .unwrap()
            .unwrap()
            .reused_file_proofs,
        0
    );
    let index = noland_storage::read_pack_index(
        &fixture.provider,
        &fixture.master,
        &fixture.app,
        reused.bundle_id,
    )
    .await
    .unwrap();
    // Streaming reuse is proved by the committed chunk-to-pack locations,
    // not the older non-streaming chunk counter.
    let original_index = noland_storage::read_pack_index(
        &fixture.provider,
        &fixture.master,
        &fixture.app,
        original.bundle_id,
    )
    .await
    .unwrap();
    assert!(!index.is_empty());
    assert_eq!(
        serde_json::to_value(&index).unwrap(),
        serde_json::to_value(&original_index).unwrap()
    );
    std::fs::remove_file(
        fixture
            .root
            .join("repository")
            .join(noland_state_core::pack_key(&index[0].pack_id)),
    )
    .unwrap();
    let (missing, _) = fixture.install(Some("covered-epoch"));
    assert!(crate::backup::run_backup(
        &fixture.agent,
        &fixture.app,
        BackupMode::Custom,
        BackupPerformanceMode::Automatic,
        &fixture.provider,
        &fixture.master,
        Some(missing)
    )
    .await
    .is_err());
    let catalog = noland_storage::load_catalog(&fixture.provider, &fixture.master)
        .await
        .unwrap();
    assert_eq!(
        catalog
            .apps
            .iter()
            .find(|app| app.app_id == fixture.app)
            .unwrap()
            .latest_bundle_id,
        reused.bundle_id
    );
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[tokio::test]
async fn native_parity_mmap_write_with_matching_stamp_and_epoch_is_read_and_committed() {
    use std::ffi::{c_int, c_long, c_void};
    use std::os::fd::AsRawFd;
    // Linux 64-bit mmap ABI, test-only; no new production dependency or API.
    unsafe extern "C" {
        fn mmap(
            address: *mut c_void,
            length: usize,
            protection: c_int,
            flags: c_int,
            fd: c_int,
            offset: c_long,
        ) -> *mut c_void;
        fn munmap(address: *mut c_void, length: usize) -> c_int;
    }
    const PROT_READ_WRITE: c_int = 1 | 2;
    const MAP_SHARED: c_int = 1;
    struct Mapping(*mut u8, usize);
    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: owns the successful mmap below for exactly this length.
            unsafe {
                munmap(self.0.cast(), self.1);
            }
        }
    }
    let fixture = Fixture::new();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.source.join("asset.bin"))
        .unwrap();
    let length = 1 << 20;
    // SAFETY: the isolated fixture owns this regular file and its fixed length.
    let address = unsafe {
        mmap(
            std::ptr::null_mut(),
            length,
            PROT_READ_WRITE,
            MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(address as isize, -1);
    let mapping = Mapping(address.cast(), length);
    // Dirty the page before the baseline. Further stores through the writable
    // PTE need not produce a new write fault, timestamp change or notify event.
    unsafe {
        mapping.0.write_volatile(43);
    }
    let (first, first_sink) = fixture.install(Some("unchanged-notify-tag"));
    let original = fixture.capture(first).await;
    unsafe {
        mapping.0.add(1).write_volatile(44);
    }
    let (next, next_sink) = fixture.install(Some("unchanged-notify-tag"));
    assert_eq!(
        first_sink.node.stamp, next_sink.node.stamp,
        "fixture must exercise a same-stamp mmap write, not an ordinary timestamp change"
    );
    assert!(!prove_reuse(&fixture.agent, next, &original.files[0]).unwrap());
    let current = fixture.capture(next).await;
    let mut bytes = vec![42; length];
    bytes[0] = 43;
    bytes[1] = 44;
    assert_ne!(original.files[0].file_hash, current.files[0].file_hash);
    assert_eq!(current.files[0].file_hash, noland_cas::blake3_hex(&bytes));
    let committed = noland_storage::read_committed_manifest(
        &fixture.provider,
        &fixture.master,
        &fixture.app,
        current.bundle_id,
    )
    .await
    .unwrap();
    assert_eq!(committed.files[0].file_hash, current.files[0].file_hash);
    assert_eq!(committed.consistency, ConsistencyKind::BestEffort);
    let metrics = fixture
        .agent
        .db
        .get_operation_metrics(next)
        .unwrap()
        .unwrap();
    assert_eq!(metrics.bytes_hashed, length as u64);
    assert_eq!(metrics.num_files_skipped_fast_identity, 0);
}

#[tokio::test]
async fn native_parity_best_effort_still_requires_exact_captured_proof_and_manifest_auth() {
    let fixture = Fixture::new();
    let (operation, _) = fixture.install(Some("tag"));
    let manifest = fixture.capture(operation).await;
    assert_eq!(manifest.consistency, ConsistencyKind::BestEffort);
    assert!(has_stable_file_consistency(&manifest));
    verify_prepared(&fixture.agent, operation, &manifest).unwrap();
    let mut mislabeled = manifest.clone();
    mislabeled.consistency = ConsistencyKind::Snapshot;
    assert!(!has_stable_file_consistency(&mislabeled));
    assert!(verify_prepared(&fixture.agent, operation, &mislabeled).is_err());
    // Legacy wire declarations remain readable, but changing a frozen manifest
    // to that declaration does not inherit its authenticated receipt.
    mislabeled
        .environment
        .as_object_mut()
        .unwrap()
        .remove("capture_consistency");
    assert!(has_stable_file_consistency(&mislabeled));
    assert!(verify_prepared(&fixture.agent, operation, &mislabeled).is_err());
    let mut unmarked = manifest.clone();
    unmarked
        .environment
        .as_object_mut()
        .unwrap()
        .remove("capture_consistency");
    assert!(!has_stable_file_consistency(&unmarked));
    let (uncaptured, _) = fixture.install(Some("tag"));
    assert!(accept_prepared(&fixture.agent, uncaptured, &manifest, &fixture.master).is_err());
    // Reaccepting the ORIGINAL operation's authenticated capture is not fresh
    // reuse authorization. Later local content must not rewrite that receipt.
    std::fs::write(fixture.source.join("asset.bin"), b"later local data").unwrap();
    accept_prepared(&fixture.agent, operation, &manifest, &fixture.master).unwrap();
    verify_prepared(&fixture.agent, operation, &manifest).unwrap();
    assert_eq!(
        std::fs::read(fixture.source.join("asset.bin")).unwrap(),
        b"later local data"
    );
}
