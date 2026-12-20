// SPDX-License-Identifier: GPL-3.0-only
//! Synthetic native Windows fixtures. Cross-compilation is NOT execution evidence.
use super::*;

fn fixture_header(
    operation: Uuid,
    master: &MasterKey,
    provider: &dyn SharedStorageProvider,
) -> rs::Header {
    rs::Header {
        format: rs::FORMAT.into(),
        operation,
        revision: 0,
        scope_digest: [1; 32],
        native_authority_digest: [2; 32],
        repository: [3; 32],
        provider_identity: rs::provider_binding(provider).unwrap(),
        key_binding: rs::replay_key_binding(master),
        parent: None,
        capture_policy_digest: [4; 32],
        replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
        limits: rs::Limits {
            disk_bytes: DISK_LIMIT,
            memory_bytes: MEMORY_LIMIT,
            cache_bytes: noland_state_core::constants::PACK_MAX + 128 * 1024,
            cache_packs: 1,
            workers: 1,
            queued_requests: 1,
            max_references: REFERENCE_LIMIT,
            max_artifacts: 8193,
            remote_bytes: 64 * 1024 * 1024,
        },
    }
}
fn receipt_root(path: &Path) -> Result<Arc<ReceiptDirectory>> {
    ensure_private_directory(path)?;
    Ok(Arc::new(ReceiptDirectory::with_authority(
        path,
        Arc::new(|bytes| Ok(*blake3::keyed_hash(&[29; 32], bytes).as_bytes())),
    )?))
}
fn opened(
    directory: Arc<ReceiptDirectory>,
    path: &Path,
    master: &MasterKey,
    frozen: Frozen,
) -> Result<(Arc<Mutex<Owner>>, Arc<Authority>)> {
    let inventory = Arc::new(Mutex::new(Inventory::open(
        directory,
        path,
        master,
        &frozen.header,
    )?));
    let mut io = NativeIo::new(Arc::clone(&inventory))?;
    let journal = io.recover_or_create(
        frozen.header.clone(),
        rs::JournalKey::from_native_secret(&[39; 32]),
    )?;
    let parent = frozen
        .parent_entries
        .iter()
        .map(|entry| (entry.chunk_hash.clone(), entry.clone().into()))
        .collect();
    Ok((
        Arc::new(Mutex::new(Owner::new(journal, io))),
        Arc::new(Authority {
            frozen,
            parent,
            inventory,
            uploaded: Mutex::new(BTreeMap::new()),
        }),
    ))
}
fn plan(source: &Path, operation: Uuid, payload: &[u8]) -> Result<Arc<FrozenPlan>> {
    let root = SafeRoot::open(source)?;
    let app = AppId("quicksave:retry-fixture".into());
    let logical = logical_token(app.as_str(), "installation");
    let mut files = Vec::new();
    for index in 0..2 {
        let relative = format!("file-{index}.dat");
        root.write_new(&relative, |file| {
            file.write_all(payload)?;
            Ok(())
        })?;
        let (_, stamp) = root.read_file(&relative)?;
        files.push(ExpectedFile {
            id: file_id(&logical, &relative),
            root: logical.clone(),
            relative,
            stamp,
            size: payload.len() as u64,
            hash: noland_cas::blake3_hex(payload),
        });
    }
    Ok(Arc::new(FrozenPlan {
        version: 1,
        api: 22,
        operation,
        instance: Uuid::new_v4(),
        provider: "fixture".into(),
        storage: "fixture".into(),
        created_at: chrono::Utc::now(),
        work: Work::Upload {
            software: "fixture".into(),
            software_instance_id: "quicksave:fixture@native-fixture".into(),
            app: app.clone(),
            name: "Fixture".into(),
            source_identity: Some(AppIdentity::new(app, "Fixture")),
            roots: vec![RootSpec {
                id: "installation".into(),
                logical,
                path: source.to_owned(),
                identity: root.identity()?,
                allowed_files: None,
                role: NativeRootRole::Installation,
            }],
            snapshot: "retry-fixture".into(),
            files,
            metadata: Vec::new(),
            complete_approved_scope: false,
            coverage: NativeCoverage::SelectedNodes,
            capture_scope: None,
            capture_origin: None,
            full_snapshot: None,
            reuse_epoch: None,
            bundle: Uuid::new_v4(),
            commit: Uuid::new_v4(),
        },
    }))
}
async fn run(
    plan: Arc<FrozenPlan>,
    master: MasterKey,
    path: &Path,
    provider: &dyn SharedStorageProvider,
    owner: Arc<Mutex<Owner>>,
    authority: Arc<Authority>,
) -> Result<(Vec<ManifestFile>, usize, Arc<CaptureIo>, rs::ReplayMetrics)> {
    owner.lock().map_err(poison)?.index_files(&plan)?;
    let session = PackUploadSession::new(provider, None, None);
    // Production seeds publication from the authenticated inherited index
    // before replay. Parent-only chunks never emit an upload acknowledgement.
    let mut index = authority
        .frozen
        .parent_entries
        .iter()
        .cloned()
        .map(|entry| (entry.chunk_hash.clone(), entry))
        .collect::<BTreeMap<_, _>>();
    let mut bytes = 0;
    let check: Check = Arc::new(|| Ok(()));
    overlap::drain_recovered(
        recovery_plans(&authority, &master, path)?,
        &owner,
        &authority,
        path,
        provider,
        &session,
        &check,
        &mut index,
        &mut bytes,
        || Ok(()),
    )
    .await?;
    let capacity = overlap::wave_slots(&authority.frozen.header);
    let (send, receive) = mpsc::channel(capacity);
    let io = Arc::new(CaptureIo::default());
    let context = Arc::new(Producer {
        plan,
        master,
        owner,
        authority,
        path: path.to_owned(),
        stop: Arc::new(AtomicBool::new(false)),
        check: Arc::new(|| Ok(())),
        io: Arc::clone(&io),
        send: send.downgrade(),
        gate: overlap::WaveGate::new(capacity),
    });
    let (files, packs, metrics) = overlap::drive(
        context,
        send,
        receive,
        provider,
        &session,
        &mut index,
        &mut bytes,
        |_, _| Ok(()),
    )
    .await?;
    Ok((files, packs, io, metrics))
}

#[test]
fn retry_layout_is_explicit_and_legacy_decoders_do_not_migrate() -> Result<()> {
    for (wire, expected) in [
        (json!("legacy_fixed_v1"), 2usize),
        (json!("byte_bounded_v2"), 2),
        (json!({"direct_v3":{"max_files":2}}), 513),
        (json!("retry_storage_v4"), 1025),
        (json!("retry_storage_v5"), 1025),
    ] {
        let layout: CaptureLayout = serde_json::from_value(wire)?;
        assert_eq!(layout.ranges(vec![1; 1025].into_iter()).len(), expected);
    }
    assert!(serde_json::from_value::<CaptureLayout>(json!("retry_storage_v6")).is_err());
    let legacy: Header = serde_json::from_value(json!({
        "operation":Uuid::from_u128(1), "parent":null, "inherited":[]
    }))?;
    assert!(matches!(
        legacy.capture_layout,
        CaptureLayout::LegacyFixedV1
    ));
    assert_eq!(frozen_limits().disk_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(frozen_limits().memory_bytes, 512 * 1024 * 1024);
    assert_eq!(frozen_limits().workers, 1);
    assert_eq!(frozen_limits().queued_requests, 1);
    assert_eq!(layout_limits(CaptureLayout::RetryStorageV5).workers, 2);
    assert_eq!(
        policy_digest()?,
        digest(&(
            "windows-retry-storage-v4",
            noland_state_core::StorageFormatConfig::default(),
            "fastcdc-v1/blake3/NLPK-v2/zstd-level-1/compression-hint-source-6054cdf4",
            "validated_stable_files_not_application_atomic",
            "volume_file_id_stamp",
            1u32,
        ))?
    );
    assert_eq!(
        layout_limits(CaptureLayout::RetryStorageV4),
        frozen_limits()
    );
    assert_eq!(
        layout_policy(CaptureLayout::RetryStorageV4)?,
        policy_digest()?
    );
    assert_ne!(
        layout_limits(CaptureLayout::RetryStorageV5),
        frozen_limits()
    );
    assert_ne!(
        layout_policy(CaptureLayout::RetryStorageV5)?,
        policy_digest()?
    );
    for layout in [CaptureLayout::RetryStorageV4, CaptureLayout::RetryStorageV5] {
        let limits = layout_limits(layout);
        let readers = u64::from(limits.workers);
        let host = (readers + readers)
            * (noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER
                + noland_cas::held::MEMORY_OVERHEAD_PER_WORKER)
            + 128 * 1024 * 1024
            + bridge::MEMORY_BYTES;
        assert!(limits.core_memory_bound().unwrap() + host <= limits.memory_bytes);
    }
    assert_eq!(WAVE_BYTES, noland_state_core::constants::PACK_TARGET);
    assert_ne!(
        file_uuid(Uuid::from_u128(1), 0),
        file_uuid(Uuid::from_u128(1), 1)
    );
    assert_ne!(
        file_uuid(Uuid::from_u128(1), 0),
        file_uuid(Uuid::from_u128(2), 0)
    );
    Ok(())
}

#[tokio::test]
async fn production_v4_coalesces_files_transitions_then_releases_and_reuses_completed_receipts(
) -> Result<()> {
    capture_restart_fixture(CaptureLayout::RetryStorageV4).await
}
#[tokio::test]
async fn production_v5_coalesces_files_transitions_then_releases_and_reuses_completed_receipts(
) -> Result<()> {
    capture_restart_fixture(CaptureLayout::RetryStorageV5).await
}
async fn capture_restart_fixture(layout: CaptureLayout) -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let mut header = fixture_header(operation, &master, &provider);
    header.limits = layout_limits(layout);
    header.capture_policy_digest = layout_policy(layout)?;
    let frozen = Frozen {
        header,
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::new(),
    };
    let plan = plan(
        &fixture.root.join("software"),
        operation,
        b"shared synthetic file payload",
    )?;
    let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
    let (files, packs, io, _) = run(
        Arc::clone(&plan),
        master.clone(),
        &path,
        &provider,
        Arc::clone(&owner),
        Arc::clone(&authority),
    )
    .await?;
    assert_eq!(files.len(), 2);
    assert_eq!(
        packs, 1,
        "small files must share a pack, not serial per-file transfers"
    );
    assert_eq!(io.retained_bytes.load(Ordering::Relaxed), files[0].size);
    assert!(directory
        .entries()?
        .iter()
        .all(|entry| !entry.relative_path.starts_with("retry-local-")));
    for index in 0..2 {
        let token = owner
            .lock()
            .map_err(poison)?
            .journal
            .replay_ref(file_uuid(operation, index), 0)?;
        assert!(matches!(
            token.reference().backing,
            rs::Backing::UploadedPack { .. }
        ));
    }
    drop(owner);
    drop(authority);
    let (owner, authority) = opened(directory, &path, &master, frozen)?;
    let (retried, packs, io, metrics) =
        run(plan, master, &path, &provider, owner, authority).await?;
    assert_eq!(serde_json::to_vec(&files)?, serde_json::to_vec(&retried)?);
    assert_eq!(packs, 0);
    assert_eq!(io.read_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(
        io.completed_receipt_bytes.load(Ordering::Relaxed),
        files.iter().map(|f| f.size).sum::<u64>()
    );
    assert_eq!(metrics.replay_remote_bytes, 0);
    Ok(())
}

struct DelayedUpload {
    inner: noland_storage::LocalStorage,
    started: tokio::sync::Semaphore,
    release: tokio::sync::Semaphore,
    replay_reservation: Option<(Arc<Mutex<Inventory>>, u64)>,
    omit_restart: bool,
}
struct NoRestart<'a>(&'a dyn noland_storage::DownloadStreamConsumer);
#[async_trait::async_trait]
impl noland_storage::DownloadStreamConsumer for NoRestart<'_> {
    async fn restart(&self) -> noland_state_core::Result<()> {
        Ok(())
    }
    async fn write(&self, bytes: &[u8]) -> noland_state_core::Result<()> {
        self.0.write(bytes).await
    }
    async fn finish(&self) -> noland_state_core::Result<()> {
        self.0.finish().await
    }
}
#[async_trait::async_trait]
impl SharedStorageProvider for DelayedUpload {
    async fn health_check(&self) -> noland_state_core::Result<noland_storage::Health> {
        self.inner.health_check().await
    }
    async fn ensure_root(&self) -> noland_state_core::Result<()> {
        self.inner.ensure_root().await
    }
    async fn stat(
        &self,
        key: &noland_storage::RemoteKey,
    ) -> noland_state_core::Result<Option<noland_storage::RemoteMeta>> {
        self.inner.stat(key).await
    }
    async fn upload_immutable(
        &self,
        path: &Path,
        key: &noland_storage::RemoteKey,
    ) -> noland_state_core::Result<noland_storage::RemoteMeta> {
        self.started.add_permits(1);
        self.release
            .acquire()
            .await
            .map_err(|_| StateError::Integrity("fixture gate closed".into()))?
            .forget();
        self.inner.upload_immutable(path, key).await
    }
    async fn download(
        &self,
        key: &noland_storage::RemoteKey,
        dest: &Path,
    ) -> noland_state_core::Result<()> {
        self.inner.download(key, dest).await
    }
    async fn list_prefix(
        &self,
        prefix: &noland_storage::RemoteKey,
    ) -> noland_state_core::Result<Vec<noland_storage::RemoteEntry>> {
        self.inner.list_prefix(prefix).await
    }
    async fn put_small_versioned(
        &self,
        bytes: bytes::Bytes,
        key: &noland_storage::RemoteKey,
    ) -> noland_state_core::Result<noland_storage::RemoteMeta> {
        self.inner.put_small_versioned(bytes, key).await
    }
    fn storage_identity(&self) -> Option<noland_storage::ProviderRootIdentity> {
        self.inner.storage_identity()
    }
    fn supports_targeted_uploads(&self) -> bool {
        // Count attempts at the immutable local provider, including idempotent
        // comparisons after an ambiguous remote success.
        true
    }
    fn transfer_tuning(&self) -> noland_storage::TransferTuning {
        noland_storage::TransferTuning {
            max_parallel_uploads: 4,
            max_bulk_files: 4,
            ..self.inner.transfer_tuning()
        }
    }
    fn supports_streaming_downloads(&self) -> bool {
        true
    }
    async fn download_stream_observed(
        &self,
        key: &noland_storage::RemoteKey,
        scratch: &Path,
        consumer: &dyn noland_storage::DownloadStreamConsumer,
        observer: Option<&(dyn noland_storage::DownloadObserver + '_)>,
    ) -> noland_state_core::Result<()> {
        if let Some((inventory, expected)) = &self.replay_reservation {
            assert_eq!(
                inventory.lock().unwrap().remote_reserved(),
                *expected,
                "provider invoked before durable initial attempt reservation"
            );
        }
        if self.omit_restart {
            self.inner
                .download_stream_observed(key, scratch, &NoRestart(consumer), observer)
                .await
        } else {
            self.inner
                .download_stream_observed(key, scratch, consumer, observer)
                .await
        }
    }
}

#[tokio::test]
async fn replay_reserves_before_provider_without_restart_and_charges_explicit_restarts(
) -> Result<()> {
    struct Counter(AtomicU64);
    #[async_trait::async_trait]
    impl noland_storage::DownloadStreamConsumer for Counter {
        async fn restart(&self) -> noland_state_core::Result<()> {
            Ok(())
        }
        async fn write(&self, bytes: &[u8]) -> noland_state_core::Result<()> {
            self.0.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            Ok(())
        }
        async fn finish(&self) -> noland_state_core::Result<()> {
            Ok(())
        }
    }
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let storage = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let packs = noland_pack::pack_chunks(
        &fixture.root.join("packs"),
        &master,
        [(
            noland_cas::blake3_hex(b"remote attempt fixture"),
            b"remote attempt fixture".to_vec(),
        )],
        |_| false,
    )?;
    let pack = &packs[0];
    PackUploadSession::new(&storage, None, None)
        .upload(&[(pack.pack_id.clone(), pack.path.clone())])
        .await?;
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let frozen = Frozen {
        header: fixture_header(operation, &master, &storage),
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::from([(pack.pack_id.clone(), pack.bytes)]),
    };
    let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
    let mut provider = DelayedUpload {
        inner: storage,
        started: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
        replay_reservation: Some((Arc::clone(&authority.inventory), pack.bytes)),
        omit_restart: true,
    };
    let key = noland_storage::RemoteKey::new(noland_state_core::pack_key(&pack.pack_id));
    let counter = Counter(AtomicU64::new(0));
    for omit_restart in [true, false] {
        provider.omit_restart = omit_restart;
        provider.replay_reservation.as_mut().unwrap().1 = if omit_restart {
            pack.bytes
        } else {
            2 * pack.bytes
        };
        PersistentReplayProvider {
            provider: &provider,
            inventory: Arc::clone(&authority.inventory),
            authority: Arc::clone(&authority),
            limit: authority.frozen.header.limits.remote_bytes,
        }
        .stream(&key, &counter)
        .await?;
        assert_eq!(
            authority
                .inventory
                .lock()
                .map_err(poison)?
                .remote_reserved(),
            if omit_restart {
                pack.bytes
            } else {
                3 * pack.bytes
            }
        );
    }
    assert_eq!(counter.0.load(Ordering::Relaxed), 2 * pack.bytes);
    drop(provider);
    drop(owner);
    drop(authority);
    let (_owner, authority) = opened(directory, &path, &master, frozen)?;
    assert_eq!(
        authority
            .inventory
            .lock()
            .map_err(poison)?
            .remote_reserved(),
        3 * pack.bytes
    );
    Ok(())
}

#[tokio::test]
async fn v5_native_waves_overlap_blocked_upload_and_bound_capture_admission() -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = DelayedUpload {
        inner: noland_storage::LocalStorage::new(fixture.root.join("provider")),
        started: tokio::sync::Semaphore::new(0),
        release: tokio::sync::Semaphore::new(0),
        replay_reservation: None,
        omit_restart: false,
    };
    let mut header = fixture_header(operation, &master, &provider);
    header.limits = layout_limits(CaptureLayout::RetryStorageV5);
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let (owner, authority) = opened(
        Arc::clone(&directory),
        &path,
        &master,
        Frozen {
            header,
            parent_entries: Vec::new(),
            parent_sizes: BTreeMap::new(),
        },
    )?;
    let mut plan = plan(&fixture.root.join("software"), operation, b"abcd")?;
    let Work::Upload { files, .. } = &mut Arc::get_mut(&mut plan).unwrap().work else {
        unreachable!()
    };
    files.truncate(1);
    let expected = files[0].clone();
    let (send, receive) = mpsc::channel(3);
    let context = Arc::new(Producer {
        plan,
        master: master.clone(),
        owner: Arc::clone(&owner),
        authority: Arc::clone(&authority),
        path: path.clone(),
        stop: Arc::new(AtomicBool::new(false)),
        check: Arc::new(|| Ok(())),
        io: Arc::new(CaptureIo::default()),
        send: send.downgrade(),
        gate: overlap::WaveGate::new(3),
    });
    let session = PackUploadSession::new(&provider, None, None);
    let mut index = BTreeMap::new();
    let mut packed_bytes = 0;
    let result = {
        let consume = overlap::consume_fixture(
            &context,
            receive,
            &provider,
            &session,
            &mut index,
            &mut packed_bytes,
            |_| Ok(()),
        );
        let feed = async {
            let mut chunks = Vec::new();
            // Inject tiny *sealed-wave boundaries*, not a smaller pack target.
            // The production native retain/journal/codec/upload/finalizer paths run unchanged.
            for ordinal in 0..3 {
                let bytes = &b"abcd"[ordinal..ordinal + 1];
                let chunk = noland_state_core::ChunkRef {
                    hash: noland_cas::blake3_hex(bytes),
                    size: 1,
                };
                let permit = context.gate.acquire(&context.stop, &context.check)?;
                let token = context.capture_chunk(
                    file_uuid(operation, 0),
                    ordinal as u64,
                    ordinal as u64,
                    0,
                    &chunk,
                    bytes,
                )?;
                chunks.push(chunk);
                send.send(RetryEvent::Wave(overlap::PendingWave {
                    references: vec![token],
                    permit,
                }))
                .await
                .map_err(|_| anyhow::anyhow!("fixture consumer stopped"))?;
            }
            provider.started.acquire().await?.forget();
            {
                let owned = owner.lock().map_err(poison)?;
                assert_eq!(owned.journal.reference_count(), 3);
                for ordinal in 0..3 {
                    let token = owned.journal.replay_ref(file_uuid(operation, 0), ordinal)?;
                    assert!(
                        token.reference().backing.local().is_some(),
                        "in-flight upload became backing authority"
                    );
                }
            }
            // Only inspect receipt names here. A full SafeRoot walk would
            // open unrelated journal files while another wave replaces them.
            for entry in std::fs::read_dir(&path)? {
                assert!(!entry?
                    .file_name()
                    .to_string_lossy()
                    .starts_with("retry-upload-"));
            }
            let waiting = Arc::clone(&context);
            let waiting_stop = Arc::new(AtomicBool::new(false));
            let cancel_wait = Arc::clone(&waiting_stop);
            let mut fourth = OwnedWorker::start("retry-admission-fixture", move || {
                waiting.gate.acquire(&waiting_stop, &waiting.check)
            })?
            .stop_on_drop(cancel_wait);
            let blocked = tokio::time::timeout(Duration::from_millis(50), &mut fourth.receive)
                .await
                .is_err();
            // Release even on assertion failure so the fixture cannot strand workers.
            provider.release.add_permits(4);
            ensure!(
                blocked,
                "capture exceeded three native wave credits while uploads were blocked"
            );
            let permit = fourth.finish().await?;
            let chunk = noland_state_core::ChunkRef {
                hash: noland_cas::blake3_hex(b"d"),
                size: 1,
            };
            let token = context.capture_chunk(file_uuid(operation, 0), 3, 3, 0, &chunk, b"d")?;
            chunks.push(chunk);
            send.send(RetryEvent::Wave(overlap::PendingWave {
                references: vec![token],
                permit,
            }))
            .await
            .map_err(|_| anyhow::anyhow!("fixture consumer stopped"))?;
            let file = ManifestFile {
                logical_root: expected.root.clone(),
                relative_path: expected.relative.clone(),
                source_path_hint: None,
                file_type: "file".into(),
                size: 4,
                file_hash: expected.hash.clone(),
                chunks,
                mode: None,
                mtime_ns: Some(mtime_ns_from_stamp(&expected.stamp)?),
                uid: None,
                gid: None,
                symlink_target: None,
                persistence_class: NativeRootRole::Installation.classification().0,
                semantic_role: NativeRootRole::Installation.classification().1,
                association_confidence: 1.0,
                shared_app_ids: Vec::new(),
            };
            send.send(RetryEvent::File(FileReceipt {
                operation,
                index: 0,
                stamp: expected.stamp,
                file,
                waves: 0,
            }))
            .await
            .map_err(|_| anyhow::anyhow!("fixture consumer stopped"))?;
            drop(send);
            Ok::<(), anyhow::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::try_join!(consume, feed)
        })
        .await
    };
    context.stop.store(true, Ordering::Release);
    let ((files, packs), ()) = result.context("bounded retry overlap fixture timed out")??;
    assert_eq!(files.len(), 1);
    assert_eq!(packs, 4);
    assert_eq!(index.len(), 4);
    assert!(packed_bytes > 0);
    assert!(directory
        .entries()?
        .iter()
        .all(|entry| !entry.relative_path.starts_with("retry-local-")));
    for ordinal in 0..4 {
        let owned = owner.lock().map_err(poison)?;
        let token = owned.journal.replay_ref(file_uuid(operation, 0), ordinal)?;
        assert!(matches!(
            token.reference().backing,
            rs::Backing::UploadedPack { .. }
        ));
    }
    Ok(())
}

#[test]
fn retry_codec_pool_runs_two_gated_jobs_before_either_completes() -> Result<()> {
    let codecs = CodecPool::new(2)?;
    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let (send, receive) = std::sync::mpsc::channel();
    let mut outputs = Vec::new();
    for _ in 0..2 {
        let gate = Arc::clone(&gate);
        let send = send.clone();
        outputs.push(codecs.submit(move || {
            send.send(())?;
            let (lock, wake) = &*gate;
            let mut released = lock.lock().map_err(poison)?;
            while !*released {
                released = wake.wait(released).map_err(poison)?;
            }
            Ok(())
        })?);
    }
    let first = receive.recv_timeout(Duration::from_secs(5));
    let second = receive.recv_timeout(Duration::from_secs(5));
    *gate.0.lock().map_err(poison)? = true;
    gate.1.notify_all();
    first?;
    second?;
    for output in outputs {
        output.blocking_recv()??;
    }
    Ok(())
}

#[tokio::test]
async fn parent_capture_retains_no_plaintext_and_incomplete_file_replays_original_remote_prefix(
) -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let bytes = b"authenticated parent-only prefix";
    let packs = noland_pack::pack_chunks(
        &fixture.root.join("parent-packs"),
        &master,
        [(noland_cas::blake3_hex(bytes), bytes.to_vec())],
        |_| false,
    )?;
    PackUploadSession::new(&provider, None, None)
        .upload(
            &packs
                .iter()
                .map(|pack| (pack.pack_id.clone(), pack.path.clone()))
                .collect::<Vec<_>>(),
        )
        .await?;
    let mut header = fixture_header(operation, &master, &provider);
    header.parent = Some(rs::ParentBinding {
        bundle: Uuid::new_v4(),
        commit: Uuid::new_v4(),
        manifest_digest: [5; 32],
        index_digest: digest(&packs[0].entries)?,
    });
    let frozen = Frozen {
        header,
        parent_entries: packs[0].entries.clone(),
        parent_sizes: BTreeMap::from([(packs[0].pack_id.clone(), packs[0].bytes)]),
    };
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let plan = plan(&fixture.root.join("software"), operation, bytes)?;
    let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
    let reference = rs::ChunkReference {
        file: file_uuid(operation, 0),
        ordinal: 0,
        file_offset: 0,
        plaintext_len: bytes.len() as u32,
        chunk_hash: noland_cas::blake3_hex(bytes),
        backing: rs::Backing::ParentPack {
            parent: frozen.header.parent.clone().unwrap(),
            pack: rs::PackReference {
                repository: frozen.header.repository,
                entry: packs[0].entries[0].clone().into(),
                ciphertext: rs::CiphertextIdentity {
                    bytes: packs[0].bytes,
                    blake3: None,
                },
            },
        },
    };
    owner
        .lock()
        .map_err(poison)?
        .capture(reference, &authority)?;
    drop(owner);
    drop(authority);
    let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen)?;
    {
        let (cache, mut workers) =
            rs::ReplayCache::new(&owner.lock().map_err(poison)?.journal, master.clone())?;
        let (decoder, _unserved) = bridge::Decoder::start(
            cache,
            Arc::clone(&authority.inventory),
            rs::provider_binding(&provider)?,
            Arc::new(Mutex::new(rs::ReplayMetrics::default())),
        )?;
        let mut worker = workers.pop().unwrap();
        let token = owner
            .lock()
            .map_err(poison)?
            .journal
            .replay_ref(file_uuid(operation, 0), 0)?;
        let mut cache;
        {
            let read = worker.read_async(token);
            tokio::pin!(read);
            assert!(tokio::time::timeout(Duration::from_millis(20), &mut read)
                .await
                .is_err());
            // Join must cancel the outstanding transport/core reply, not wait
            // for this intentionally unserved provider request.
            cache = decoder.finish()?;
            assert!(tokio::time::timeout(Duration::from_secs(5), read)
                .await?
                .is_err());
        }
        drop(worker);
        drop(workers);
        cache.release_cache()?;
    }
    let (files, packs, io, metrics) = run(plan, master, &path, &provider, owner, authority).await?;
    assert_eq!(files.len(), 2);
    assert_eq!(packs, 0);
    assert_eq!(io.retained_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(
        io.read_bytes.load(Ordering::Relaxed),
        bytes.len() as u64,
        "first original prefix was replayed, only the second source was read"
    );
    assert!(metrics.replay_remote_bytes > 0);
    assert!(directory
        .entries()?
        .iter()
        .all(|entry| !entry.relative_path.starts_with("retry-local-")));
    Ok(())
}

#[test]
fn native_tip_rejects_extra_generation_and_wrong_native_key() -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let frozen = Frozen {
        header: fixture_header(operation, &master, &provider),
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::new(),
    };
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
    drop(owner);
    drop(authority);
    {
        let inventory = Arc::new(Mutex::new(Inventory::open(
            Arc::clone(&directory),
            &path,
            &master,
            &frozen.header,
        )?));
        let mut io = NativeIo::new(inventory)?;
        assert!(io
            .recover_or_create(
                frozen.header.clone(),
                rs::JournalKey::from_native_secret(&[40; 32])
            )
            .is_err());
    }
    directory.write_new("retry-frame-0000000000000001", |file| {
        file.write_all(b"ambiguous crash tail")?;
        Ok(())
    })?;
    assert!(Inventory::open(directory, &path, &master, &frozen.header).is_err());
    Ok(())
}

fn fault_context(
    plan: Arc<FrozenPlan>,
    master: &MasterKey,
    path: &Path,
    owner: &Arc<Mutex<Owner>>,
    authority: &Arc<Authority>,
) -> Producer {
    let (send, _receive) = mpsc::channel(1);
    Producer {
        plan,
        master: master.clone(),
        owner: Arc::clone(owner),
        authority: Arc::clone(authority),
        path: path.to_owned(),
        stop: Arc::new(AtomicBool::new(false)),
        check: Arc::new(|| Ok(())),
        io: Arc::new(CaptureIo::default()),
        send: send.downgrade(),
        gate: overlap::WaveGate::new(overlap::wave_slots(&authority.frozen.header)),
    }
}

fn one_byte(context: &Producer, ordinal: u64, byte: &[u8; 1]) -> Result<rs::ReplayRef> {
    context.capture_chunk(
        file_uuid(context.plan.operation, 0),
        ordinal,
        ordinal,
        0,
        &noland_state_core::ChunkRef {
            hash: noland_cas::blake3_hex(byte),
            size: 1,
        },
        byte,
    )
}

fn seal_byte(context: &Producer, ordinal: u64, byte: &[u8; 1]) -> Result<PackPlan> {
    let token = one_byte(context, ordinal, byte)?;
    let selected = BTreeSet::from([token.reference().chunk_hash.clone()]);
    let active = context
        .prepare_wave(
            overlap::PendingWave {
                references: vec![token],
                permit: context.gate.acquire(&context.stop, &context.check)?,
            },
            selected,
        )?
        .context("fixture did not seal ciphertext")?;
    Ok(active.plan)
}

#[test]
fn journal_syscall_faults_reopen_at_exact_intended_boundary() -> Result<()> {
    use native::Fault;
    for (fault, recovered) in [
        (Fault::FrameWrite, 1),
        (Fault::FramePublished, 2),
        (Fault::FrameBarrier, 2),
        (Fault::TipReplace, 2),
        (Fault::TipReplaced, 2),
    ] {
        let fixture = super::super::super::tests::Fixture::new();
        let operation = Uuid::new_v4();
        let master = MasterKey::from_bytes([17; 32]);
        let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
        let plan = plan(&fixture.root.join("software"), operation, b"abc")?;
        let path = fixture.root.join("receipts");
        let directory = receipt_root(&path)?;
        let frozen = Frozen {
            header: fixture_header(operation, &master, &provider),
            parent_entries: Vec::new(),
            parent_sizes: BTreeMap::new(),
        };
        {
            let (owner, authority) =
                opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
            let context = fault_context(Arc::clone(&plan), &master, &path, &owner, &authority);
            one_byte(&context, 0, b"a")?;
            authority.inventory.lock().map_err(poison)?.fault = Some(fault);
            assert!(
                one_byte(&context, 1, b"b").is_err(),
                "{fault:?} not applied"
            );
            let owner = owner.lock().map_err(poison)?;
            assert!(owner.journal.is_poisoned());
            assert_eq!(owner.journal.reference_count(), 1);
        }
        let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
        assert_eq!(
            owner.lock().map_err(poison)?.journal.reference_count(),
            recovered
        );
        assert_eq!(
            authority
                .inventory
                .lock()
                .map_err(poison)?
                .tail(file_uuid(operation, 0)),
            (recovered as u64, recovered as u64)
        );
        for (ordinal, byte) in b"abc".iter().take(recovered).enumerate() {
            assert_eq!(
                owner
                    .lock()
                    .map_err(poison)?
                    .journal
                    .replay_ref(file_uuid(operation, 0), ordinal as u64)?
                    .reference()
                    .chunk_hash,
                noland_cas::blake3_hex(&[*byte])
            );
        }
        let context = fault_context(Arc::clone(&plan), &master, &path, &owner, &authority);
        one_byte(&context, recovered as u64, &[b"abc"[recovered]])?;
        drop((context, owner, authority));
        let (owner, _) = opened(directory, &path, &master, frozen)?;
        assert_eq!(
            owner.lock().map_err(poison)?.journal.reference_count(),
            recovered + 1
        );
    }
    Ok(())
}

#[test]
fn journal_header_fault_can_recover_before_any_capture() -> Result<()> {
    for fault in [native::Fault::FrameWrite, native::Fault::FrameBarrier] {
        let fixture = super::super::super::tests::Fixture::new();
        let operation = Uuid::new_v4();
        let master = MasterKey::from_bytes([17; 32]);
        let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
        let path = fixture.root.join("receipts");
        let directory = receipt_root(&path)?;
        let frozen = Frozen {
            header: fixture_header(operation, &master, &provider),
            parent_entries: Vec::new(),
            parent_sizes: BTreeMap::new(),
        };
        {
            let mut inventory =
                Inventory::open(Arc::clone(&directory), &path, &master, &frozen.header)?;
            inventory.fault = Some(fault);
            let mut io = NativeIo::new(Arc::new(Mutex::new(inventory)))?;
            assert!(io
                .recover_or_create(
                    frozen.header.clone(),
                    rs::JournalKey::from_native_secret(&[39; 32])
                )
                .is_err());
        }
        let (owner, authority) = opened(directory, &path, &master, frozen)?;
        let owner = owner.lock().map_err(poison)?;
        assert_eq!(owner.journal.tip().generation, 0);
        assert_eq!(owner.journal.reference_count(), 0);
        authority
            .inventory
            .lock()
            .map_err(poison)?
            .require_settled_journal()?;
    }
    Ok(())
}

#[test]
fn journal_intent_rejects_a_changed_candidate_and_preserves_it() -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let plan = plan(&fixture.root.join("software"), operation, b"ab")?;
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let frozen = Frozen {
        header: fixture_header(operation, &master, &provider),
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::new(),
    };
    {
        let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
        let context = fault_context(plan, &master, &path, &owner, &authority);
        authority.inventory.lock().map_err(poison)?.fault = Some(native::Fault::TipReplace);
        assert!(one_byte(&context, 0, b"a").is_err());
    }
    let candidate = path.join("retry-frame-0000000000000001");
    let len = candidate.metadata()?.len();
    // Leave the wire header and extent intact; exercise the intent digest check.
    let mut candidate_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&candidate)?;
    let mut last = [0];
    candidate_file.seek(SeekFrom::End(-1))?;
    candidate_file.read_exact(&mut last)?;
    candidate_file.seek(SeekFrom::End(-1))?;
    candidate_file.write_all(&[last[0] ^ 1])?;
    drop(candidate_file);
    let error = opened(directory, &path, &master, frozen)
        .err()
        .context("tampered append candidate was accepted")?;
    assert_eq!(
        error.to_string(),
        "native retry append intent digest changed"
    );
    assert_eq!(candidate.metadata()?.len(), len);
    Ok(())
}

#[tokio::test]
async fn remote_ack_and_release_faults_resume_without_weakening_backing() -> Result<()> {
    use native::Fault;
    for (fault, acked, promoted) in [
        (Fault::ReceiptWrite, false, false),
        (Fault::ReceiptPublished, true, false),
        (Fault::ReleaseBarrier, true, true),
        (Fault::FramePublished, true, false),
    ] {
        let fixture = super::super::super::tests::Fixture::new();
        let operation = Uuid::new_v4();
        let master = MasterKey::from_bytes([17; 32]);
        let provider = DelayedUpload {
            inner: noland_storage::LocalStorage::new(fixture.root.join("provider")),
            started: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(2),
            replay_reservation: None,
            omit_restart: false,
        };
        let session = PackUploadSession::new(&provider, None, None);
        let source = plan(&fixture.root.join("software"), operation, b"a")?;
        let path = fixture.root.join("receipts");
        let directory = receipt_root(&path)?;
        let frozen = Frozen {
            header: fixture_header(operation, &master, &provider),
            parent_entries: Vec::new(),
            parent_sizes: BTreeMap::new(),
        };
        let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
        let context = fault_context(Arc::clone(&source), &master, &path, &owner, &authority);
        let plan = seal_byte(&context, 0, b"a")?;
        // A capture rejected by core before append must not leak a staged
        // tail into this plan's otherwise valid uploaded-backing transition.
        {
            let mut owned = owner.lock().map_err(poison)?;
            let mut invalid = owned
                .journal
                .replay_ref(file_uuid(operation, 0), 0)?
                .reference()
                .clone();
            invalid.ordinal = 4;
            invalid.file_offset = 4;
            assert!(owned.capture(invalid, &authority).is_err());
            assert!(!owned.journal.is_poisoned());
        }
        authority.inventory.lock().map_err(poison)?.fault = Some(fault);
        let check = &context.check;
        let mut index = BTreeMap::new();
        let mut packed_bytes = 0;
        assert!(
            overlap::drain_recovered(
                recovery_plans(&authority, &master, &path)?,
                &owner,
                &authority,
                &path,
                &provider,
                &session,
                check,
                &mut index,
                &mut packed_bytes,
                || Ok(())
            )
            .await
            .is_err(),
            "{fault:?} not applied"
        );
        assert_eq!(provider.started.available_permits(), 1);
        assert_eq!(
            read_document::<UploadReceipt>(&directory, &upload_name(plan.id), &master, operation)?
                .is_some(),
            acked
        );
        // An ambiguous journal instance must be reopened before reading it.
        if fault != Fault::FramePublished {
            assert_eq!(
                owner
                    .lock()
                    .map_err(poison)?
                    .journal
                    .replay_ref(file_uuid(operation, 0), 0)?
                    .reference()
                    .backing
                    .local()
                    .is_none(),
                promoted
            );
        }
        if fault == Fault::ReleaseBarrier {
            let inventory = authority.inventory.lock().map_err(poison)?;
            let (id, object) = inventory
                .objects()
                .find(|(_, object)| object.kind == Kind::Local)
                .unwrap();
            assert!(object.releasing && !object.released);
            assert!(inventory.leases.contains_key(id));
        }
        assert!(plan.packs[0].path.try_exists()?);
        drop((context, owner, authority));
        let (owner, authority) = opened(directory, &path, &master, frozen)?;
        let check: Check = Arc::new(|| Ok(()));
        overlap::drain_recovered(
            recovery_plans(&authority, &master, &path)?,
            &owner,
            &authority,
            &path,
            &provider,
            &session,
            &check,
            &mut index,
            &mut packed_bytes,
            || Ok(()),
        )
        .await?;
        assert_eq!(
            provider.started.available_permits(),
            if acked { 1 } else { 2 }
        );
        assert_eq!(index.len(), 1);
        assert_eq!(
            authority
                .inventory
                .lock()
                .map_err(poison)?
                .tail(file_uuid(operation, 0)),
            (1, 1)
        );
        assert!(!plan.packs[0].path.try_exists()?);
        assert!(authority
            .inventory
            .lock()
            .map_err(poison)?
            .objects()
            .all(|(_, object)| object.released));
        assert!(owner
            .lock()
            .map_err(poison)?
            .journal
            .replay_ref(file_uuid(operation, 0), 0)?
            .reference()
            .backing
            .local()
            .is_none());
    }
    Ok(())
}

#[tokio::test]
async fn recovered_uploads_overlap_within_frozen_credits_and_cancel_exactly() -> Result<()> {
    for (layout, concurrent) in [
        (CaptureLayout::RetryStorageV4, 1),
        (CaptureLayout::RetryStorageV5, 3),
    ] {
        let fixture = super::super::super::tests::Fixture::new();
        let operation = Uuid::new_v4();
        let master = MasterKey::from_bytes([17; 32]);
        let provider = DelayedUpload {
            inner: noland_storage::LocalStorage::new(fixture.root.join("provider")),
            started: tokio::sync::Semaphore::new(0),
            release: tokio::sync::Semaphore::new(0),
            replay_reservation: None,
            omit_restart: false,
        };
        let session = PackUploadSession::new(&provider, None, None);
        let source = plan(&fixture.root.join("software"), operation, b"abcd")?;
        let path = fixture.root.join("receipts");
        let directory = receipt_root(&path)?;
        let mut header = fixture_header(operation, &master, &provider);
        header.limits = layout_limits(layout);
        let frozen = Frozen {
            header,
            parent_entries: Vec::new(),
            parent_sizes: BTreeMap::new(),
        };
        {
            let (owner, authority) =
                opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
            let context = fault_context(source, &master, &path, &owner, &authority);
            for (ordinal, byte) in b"abcd".iter().enumerate() {
                seal_byte(&context, ordinal as u64, &[*byte])?;
            }
        }
        let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
        let check: Check = Arc::new(|| Ok(()));
        let mut index = BTreeMap::new();
        let mut bytes = 0;
        let plans = recovery_plans(&authority, &master, &path)?;
        assert_eq!(plans.len(), 4);
        let expected_ids = plans.iter().map(|plan| plan.id).collect::<Vec<_>>();
        let mut drain = Box::pin(overlap::drain_recovered(
            plans,
            &owner,
            &authority,
            &path,
            &provider,
            &session,
            &check,
            &mut index,
            &mut bytes,
            || Ok(()),
        ));
        tokio::select! {
            completion = &mut drain => bail!("recovery drain finished while uploads were gated: {completion:?}"),
            acquired = tokio::time::timeout(Duration::from_secs(30), provider.started.acquire_many(concurrent)) => {
                acquired.context("bounded recovery fixture timed out")??.forget();
            }
        }
        tokio::select! {
            completion = &mut drain => bail!("recovery drain finished while uploads were gated: {completion:?}"),
            extra = tokio::time::timeout(Duration::from_millis(100), provider.started.acquire()) => {
                assert!(extra.is_err(), "recovery exceeded frozen wave credits");
            }
        }
        drop(drain);
        assert!(index.is_empty());
        assert!(authority.uploaded.lock().map_err(poison)?.is_empty());
        drop((owner, authority));
        let (owner, authority) = opened(directory, &path, &master, frozen)?;
        let plans = recovery_plans(&authority, &master, &path)?;
        assert_eq!(
            plans.iter().map(|plan| plan.id).collect::<Vec<_>>(),
            expected_ids
        );
        // One ordered acknowledgement must admit the fourth plan even
        // while two sibling transfers stay gated in the parallel layout.
        let mut drain = Box::pin(overlap::drain_recovered(
            plans,
            &owner,
            &authority,
            &path,
            &provider,
            &session,
            &check,
            &mut index,
            &mut bytes,
            || Ok(()),
        ));
        provider.release.add_permits(1);
        tokio::select! {
            result = &mut drain => bail!("recovery exited before refill: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(30), provider.started.acquire_many(concurrent+1)) => {
                result.context("recovery failed to refill a finalized slot")??.forget();
            }
        }
        assert_eq!(authority.uploaded.lock().map_err(poison)?.len(), 1);
        provider.release.add_permits(3);
        tokio::time::timeout(Duration::from_secs(30), drain)
            .await
            .context("retry after cancelling recovery timed out")??;
        assert_eq!(index.len(), 4);
        assert_eq!(
            provider.started.available_permits(),
            4 - (concurrent as usize + 1)
        );
        assert!(authority
            .inventory
            .lock()
            .map_err(poison)?
            .objects()
            .all(|(_, object)| object.released));
    }
    Ok(())
}

#[test]
fn upload_authority_rejects_unacknowledged_or_changed_full_entry() -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let bytes = b"unacknowledged payload";
    let packs = noland_pack::pack_chunks(
        &fixture.root.join("packs"),
        &master,
        [(noland_cas::blake3_hex(bytes), bytes.to_vec())],
        |_| false,
    )?;
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let frozen = Frozen {
        header: fixture_header(operation, &master, &provider),
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::new(),
    };
    let (_owner, authority) = opened(directory, &path, &master, frozen)?;
    let reference = rs::ChunkReference {
        file: file_uuid(operation, 0),
        ordinal: 0,
        file_offset: 0,
        plaintext_len: bytes.len() as u32,
        chunk_hash: noland_cas::blake3_hex(bytes),
        backing: rs::Backing::UploadedPack {
            operation,
            pack_plan: Uuid::new_v4(),
            upload_receipt: [0; 32],
            pack: rs::PackReference {
                repository: authority.frozen.header.repository,
                entry: packs[0].entries[0].clone().into(),
                ciphertext: rs::CiphertextIdentity {
                    bytes: packs[0].bytes,
                    blake3: Some(checksum(&packs[0].checksum)?),
                },
            },
        },
    };
    assert!(
        rs::BackingAuthority::verify(&*authority, &authority.frozen.header, &reference).is_err()
    );
    let id = Uuid::new_v4();
    let plan = PackPlan {
        operation,
        id,
        packs,
        identities: vec![[0; 3]],
        references: vec![(reference.file, 0)],
    };
    let receipt = UploadReceipt {
        operation,
        plan_digest: digest(&plan)?,
        plan,
    };
    let mut verified = reference;
    if let rs::Backing::UploadedPack {
        pack_plan,
        upload_receipt,
        ..
    } = &mut verified.backing
    {
        *pack_plan = id;
        *upload_receipt = digest(&receipt)?;
    }
    // Synthetic trusted-boundary fixture; production only populates this map by
    // loading or publishing the authenticated durable native upload receipt.
    authority.register_uploaded(&receipt)?;
    rs::BackingAuthority::verify(&*authority, &authority.frozen.header, &verified)?;
    if let rs::Backing::UploadedPack { pack, .. } = &mut verified.backing {
        pack.entry.nonce[0] ^= 1;
    }
    assert!(
        rs::BackingAuthority::verify(&*authority, &authority.frozen.header, &verified).is_err()
    );
    Ok(())
}

#[test]
fn reopen_retires_only_natively_absent_unsealed_reservation() -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let frozen = Frozen {
        header: fixture_header(operation, &master, &provider),
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::new(),
    };
    let absent = Uuid::new_v4();
    let partial = Uuid::new_v4();
    let partial_name = format!("retry-local-{partial}");
    {
        let (_owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
        let mut inventory = authority.inventory.lock().map_err(poison)?;
        inventory.reserve(absent, Kind::Local, format!("retry-local-{absent}"), 65536)?;
        inventory.reserve(partial, Kind::Local, partial_name.clone(), 65536)?;
        let mut file = inventory.root.create_file(&partial_name)?;
        file.write_all(b"unsealed")?;
        file.sync_all()?;
    }
    let (_owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen)?;
    let inventory = authority.inventory.lock().map_err(poison)?;
    assert!(inventory.object(absent)?.released && !inventory.leases.contains_key(&absent));
    assert!(!inventory.object(partial)?.released && inventory.leases.contains_key(&partial));
    let mut bytes = Vec::new();
    directory
        .read_file(&partial_name)?
        .0
        .read_to_end(&mut bytes)?;
    assert_eq!(bytes.as_slice(), b"unsealed");
    Ok(())
}

#[test]
fn persistent_inventory_reserves_aggregate_disk_and_remote_attempts_before_work() -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let frozen = Frozen {
        header: fixture_header(operation, &master, &provider),
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::new(),
    };
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let (owner, authority) = opened(Arc::clone(&directory), &path, &master, frozen.clone())?;
    let before = directory.entries()?.len();
    let report = progress_snapshot(
        CaptureLayout::RetryStorageV4,
        &authority,
        rs::ReplayMetrics::default(),
    )?
    .unwrap();
    assert_eq!(
        report["limits"],
        serde_json::to_value(&authority.frozen.header.limits)?
    );
    assert_eq!(
        report["disk_charged_bytes"],
        json!(
            authority
                .inventory
                .lock()
                .map_err(poison)?
                .budget
                .usage()
                .charged
        )
    );
    {
        let mut inventory = authority.inventory.lock().map_err(poison)?;
        assert!(
            progress_snapshot(
                CaptureLayout::RetryStorageV4,
                &authority,
                rs::ReplayMetrics::default()
            )?
            .is_none(),
            "periodic telemetry must not block on the native inventory"
        );
        assert!(inventory
            .reserve(
                Uuid::new_v4(),
                Kind::Local,
                "never-created".into(),
                DISK_LIMIT
            )
            .is_err());
        inventory.reserve_remote_attempt(60, 100)?;
    }
    assert_eq!(directory.entries()?.len(), before);
    drop(owner);
    drop(authority);
    let (owner, authority) = opened(directory, &path, &master, frozen)?;
    assert_eq!(
        authority
            .inventory
            .lock()
            .map_err(poison)?
            .remote_reserved(),
        60
    );
    assert!(authority
        .inventory
        .lock()
        .map_err(poison)?
        .reserve_remote_attempt(41, 100)
        .is_err());
    assert_eq!(owner.lock().map_err(poison)?.journal.reference_count(), 0);
    Ok(())
}

#[tokio::test]
async fn v4_rejects_changed_source_before_journaling_under_the_old_plan() -> Result<()> {
    let fixture = super::super::super::tests::Fixture::new();
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let provider = noland_storage::LocalStorage::new(fixture.root.join("provider"));
    let frozen = Frozen {
        header: fixture_header(operation, &master, &provider),
        parent_entries: Vec::new(),
        parent_sizes: BTreeMap::new(),
    };
    let path = fixture.root.join("receipts");
    let directory = receipt_root(&path)?;
    let plan = plan(&fixture.root.join("software"), operation, b"original")?;
    std::fs::write(
        fixture.root.join("software/file-0.dat"),
        b"changed source with a different length",
    )?;
    let (owner, authority) = opened(directory, &path, &master, frozen)?;
    assert!(run(
        plan,
        master,
        &path,
        &provider,
        Arc::clone(&owner),
        authority
    )
    .await
    .is_err());
    assert_eq!(owner.lock().map_err(poison)?.journal.reference_count(), 0);
    Ok(())
}
