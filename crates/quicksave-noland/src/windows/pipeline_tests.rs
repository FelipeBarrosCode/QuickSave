// SPDX-License-Identifier: GPL-3.0-only
//! Actual Windows handles + real No Land CAS/pack fixture. No rclone, provider
//! account, credential vault or live application state is used.
use super::*;
use noland_state_core::ManifestApp;

#[test]
fn windows_upload_diagnostic_uses_only_fixed_fields_and_numeric_operation() {
    let mut output = Vec::new();
    UploadLog(Some(Uuid::from_u128(42))).write(
        &mut output,
        UploadPhase::ProviderSetup,
        UploadReason::SessionCreateFailed,
    );
    assert_eq!(
        std::str::from_utf8(&output).unwrap().trim_end(),
        "[QuickSave Windows upload] operation=42 phase=ProviderSetup reason=SessionCreateFailed"
    );
    output.clear();
    UploadLog(None).write(&mut output, UploadPhase::UploadPacks, UploadReason::Failed);
    assert!(output.is_empty());
    UploadLog(Some(Uuid::from_u128(42))).write_finished(
        &mut output,
        UploadPhase::VerifyReferencedPacks,
        12,
        Some(3),
    );
    assert_eq!(std::str::from_utf8(&output).unwrap().trim_end(),
        "[QuickSave Windows upload] operation=42 phase=VerifyReferencedPacks reason=Finished elapsed_ms=12 items=3");
}

#[tokio::test]
async fn referenced_pack_verification_requires_every_pack_and_the_highest_referenced_offset(
) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let pack_id = Uuid::new_v4().to_string();
    let key = noland_storage::RemoteKey::new(noland_state_core::pack_key(&pack_id));
    let entry = PackIndexEntry {
        chunk_hash: noland_cas::blake3_hex(b"chunk fixture"),
        pack_id,
        offset: 24,
        ciphertext_len: 24,
        plaintext_len: 1,
        compression: Default::default(),
        nonce: vec![0; noland_crypto::NONCE_LEN],
    };
    let mut last = entry.clone();
    last.offset = 84;
    let entries = [entry, last];
    for (name, bytes, expected) in [
        ("absent", None, false),
        ("short", Some(84), false),
        ("one-byte-short", Some(143), false),
        ("complete", Some(144), true),
    ] {
        let storage = noland_storage::LocalStorage::new(temp.path().join(name));
        if let Some(bytes) = bytes {
            storage
                .put_small_versioned(bytes::Bytes::from(vec![0; bytes]), &key)
                .await?;
        }
        let mut phase = None;
        assert_eq!(
            verify_referenced_packs(&storage, &entries, UploadLog(None), &mut phase)
                .await
                .is_ok(),
            expected
        );
        assert!(matches!(phase, Some(UploadPhase::VerifyReferencedPacks)));
    }
    let storage = noland_storage::LocalStorage::new(temp.path().join("complete"));
    let mut missing = entries[0].clone();
    missing.pack_id = Uuid::new_v4().to_string();
    let mut phase = None;
    assert!(verify_referenced_packs(
        &storage,
        &[entries[1].clone(), missing],
        UploadLog(None),
        &mut phase
    )
    .await
    .is_err());
    Ok(())
}

#[tokio::test]
async fn inherited_index_handles_empty_parents_without_accepting_incomplete_history() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let master = MasterKey::from_bytes([17; 32]);
    let app = AppId::steam(480);
    let log = UploadLog(None);
    let empty = noland_storage::LocalStorage::new(temp.path().join("empty"));
    let mut phase = Some(UploadPhase::InheritedCatalog);
    let (parent, entries) = inherited_index(&empty, &master, &app, log, &mut phase).await?;
    assert!(parent.is_none() && entries.is_empty());

    use noland_storage::RemoteKey;
    let broken = noland_storage::LocalStorage::new(temp.path().join("broken"));
    let commit = Uuid::new_v4();
    for (key, payload) in [
        (
            format!("catalog/commits/{commit}.enc"),
            bytes::Bytes::from_static(b"invalid ciphertext"),
        ),
        (
            format!("catalog/commits/{commit}.COMMITTED"),
            bytes::Bytes::from_static(b"COMMITTED"),
        ),
        (
            "catalog/LATEST".into(),
            bytes::Bytes::from(commit.to_string()),
        ),
    ] {
        broken
            .put_small_versioned(payload, &RemoteKey::new(key))
            .await?;
    }
    phase = Some(UploadPhase::InheritedCatalog);
    let result = inherited_index(&broken, &master, &app, log, &mut phase).await;
    assert!(result.is_err());
    assert!(matches!(phase, Some(UploadPhase::InheritedCatalog)));

    let has_parent = noland_storage::LocalStorage::new(temp.path().join("parent"));
    let mut manifest = BundleManifest::new(
        ManifestApp::from(&AppIdentity::new(app.clone(), "Catalog diagnostic fixture")),
        ManifestSource {
            instance_id: Uuid::new_v4(),
            image_id: "fixture".into(),
            captured_at: chrono::Utc::now(),
        },
        BackupMode::Custom,
    );
    // The storage format permits a committed manifest without a pack index.
    // This fixture must reach the parent read rather than fail catalog admission.
    noland_storage::commit_bundle_with_index(&has_parent, &master, &manifest, &[], None, None)
        .await?;
    noland_storage::update_catalog_with_bundle(&has_parent, &master, &manifest, 0).await?;
    phase = Some(UploadPhase::InheritedCatalog);
    let (parent, entries) = inherited_index(&has_parent, &master, &app, log, &mut phase).await?;
    assert_eq!(parent, Some(manifest.bundle_id));
    assert!(entries.is_empty());

    let incomplete = noland_storage::LocalStorage::new(temp.path().join("missing-index"));
    let hash = noland_cas::blake3_hex(b"a");
    manifest.files.push(ManifestFile {
        logical_root: "$HOME".into(),
        relative_path: "fixture.txt".into(),
        source_path_hint: None,
        file_type: "file".into(),
        size: 1,
        file_hash: hash.clone(),
        chunks: vec![noland_state_core::ChunkRef { hash, size: 1 }],
        mode: None,
        mtime_ns: None,
        uid: None,
        gid: None,
        symlink_target: None,
        persistence_class: PersistenceClass::Unknown,
        semantic_role: SemanticRole::Unknown,
        association_confidence: 0.0,
        shared_app_ids: Vec::new(),
    });
    noland_storage::commit_bundle_with_index(&incomplete, &master, &manifest, &[], None, None)
        .await?;
    noland_storage::update_catalog_with_bundle(&incomplete, &master, &manifest, 0).await?;
    phase = Some(UploadPhase::InheritedCatalog);
    assert!(inherited_index(&incomplete, &master, &app, log, &mut phase)
        .await
        .is_err());
    assert!(matches!(phase, Some(UploadPhase::InheritedPackIndex)));
    Ok(())
}

#[tokio::test]
async fn windows_small_files_share_a_lease_and_real_deduplicated_nlpk_pack() {
    small_file_capture_fixture(false, false).await;
}

#[tokio::test]
async fn windows_metadata_only_plan_gets_real_hashes_from_the_single_cas_capture_pass() {
    small_file_capture_fixture(true, false).await;
}

#[tokio::test]
async fn windows_capture_rejects_out_of_root_hard_links_before_emitting_receipts() {
    for metadata_only in [false, true] {
        small_file_capture_fixture(metadata_only, true).await;
    }
}

async fn small_file_capture_fixture(metadata_only: bool, outside_alias: bool) {
    let fixture = super::super::tests::Fixture::new();
    let source_path = fixture.root.join("software");
    let source = SafeRoot::open(&source_path).unwrap();
    let payload = vec![b's'; 4096];
    let app = AppId("quicksave:fixture".into());
    let logical = logical_token(app.as_str(), "installation");
    let mut files = Vec::new();
    let file_count = if outside_alias { 1 } else { 16 };
    for index in 0..file_count {
        let relative = format!("file-{index:02}.dat");
        source
            .write_new(&relative, |file| {
                file.write_all(&payload)?;
                Ok(())
            })
            .unwrap();
        if outside_alias {
            std::fs::hard_link(
                source_path.join(&relative),
                fixture.root.join("outside.dat"),
            )
            .unwrap();
        }
        // Freeze the actual stamp after creating the alias, so stamp equality
        // alone would still admit the source.
        let (_, stamp) = source.read_file(&relative).unwrap();
        files.push(ExpectedFile {
            id: file_id(&logical, &relative),
            root: logical.clone(),
            relative,
            size: payload.len() as u64,
            stamp,
            hash: if metadata_only {
                String::new()
            } else {
                noland_cas::blake3_hex(&payload)
            },
        });
    }
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([17; 32]);
    let plan = Arc::new(FrozenPlan {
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
                logical: logical.clone(),
                path: source_path,
                identity: source.identity().unwrap(),
                allowed_files: None,
                role: NativeRootRole::Installation,
            }],
            snapshot: "fixture-snapshot".into(),
            files,
            metadata: Vec::new(),
            complete_approved_scope: false,
            coverage: NativeCoverage::SelectedNodes,
            capture_scope: metadata_only.then(|| CaptureScope {
                version: 1,
                work_id: "work-fixture".into(),
                metadata_identity: "fixture-snapshot".into(),
                node_count: file_count,
                full_scope: None,
            }),
            capture_origin: None,
            full_snapshot: None,
            reuse_epoch: metadata_only.then(|| "unchanged-notify-epoch".into()),
            bundle: Uuid::new_v4(),
            commit: Uuid::new_v4(),
        },
    });
    plan.validate().unwrap();
    let root = SafeRoot::open(&fixture.root).unwrap();
    for name in ["receipts", "cas"] {
        root.create_dir(name).unwrap();
    }
    let directory_path = fixture.root.join("receipts");
    let directory = Arc::new(
        ReceiptDirectory::with_authority(
            &directory_path,
            Arc::new(|bytes| Ok(*blake3::keyed_hash(&[29; 32], bytes).as_bytes())),
        )
        .unwrap(),
    );
    let cas = LocalCas::new(fixture.root.join("cas")).unwrap();
    let (send, mut receive) = mpsc::channel(4);
    let failed = Arc::new(AtomicBool::new(false));
    let mut capture = Capture {
        plan,
        master: master.clone(),
        directory: Arc::clone(&directory),
        roots: BTreeMap::from([(logical, Arc::new(source))]),
        cas,
        inherited: Arc::new(BTreeMap::new()),
        previous: BTreeMap::new(),
        file_batches: Mutex::new(BTreeMap::new()),
        send,
        stop: Arc::new(AtomicBool::new(false)),
        failed: Arc::clone(&failed),
        check: Arc::new(|| Ok(())), // Synthetic native authority; no real vault.
        io: Arc::new(CaptureIo::default()),
    };
    if metadata_only && !outside_alias {
        // Same stamp and notify epoch, but different old content: metadata alone
        // must not reuse it, even from an old authenticated unchanged.enc hint.
        let Work::Upload { files, .. } = &capture.plan.work else {
            unreachable!()
        };
        let hash = noland_cas::blake3_hex(&vec![b't'; payload.len()]);
        let entry = PackIndexEntry {
            chunk_hash: hash.clone(),
            pack_id: Uuid::new_v4().to_string(),
            offset: 24,
            ciphertext_len: 24,
            plaintext_len: payload.len() as u32,
            compression: Default::default(),
            nonce: vec![0; noland_crypto::NONCE_LEN],
        };
        capture.inherited = Arc::new(BTreeMap::from([(hash.clone(), entry)]));
        for expected in files {
            let old = capture
                .manifest_file(
                    expected,
                    &expected.stamp,
                    noland_cas::ChunkStreamResult {
                        file_hash: hash.clone(),
                        size: expected.size,
                        chunks: vec![noland_state_core::ChunkRef {
                            hash: hash.clone(),
                            size: expected.size,
                        }],
                    },
                )
                .unwrap();
            capture
                .previous
                .insert(expected.id.clone(), (expected.stamp.clone(), old));
        }
    }
    assert!(reject_unproven_reuse_journal(&directory, &master, operation).is_ok());
    if metadata_only && !outside_alias {
        write_document(
            &directory,
            "unchanged.enc",
            &master,
            operation,
            &capture.previous,
        )
        .unwrap();
        assert!(
            reject_unproven_reuse_journal(&directory, &master, operation)
                .unwrap_err()
                .to_string()
                .contains("unproven reuse hints")
        );
        // An old operation with no reuse hints remains eligible for exact replay.
        std::fs::remove_file(directory_path.join("unchanged.enc")).unwrap();
        write_document(
            &directory,
            "unchanged.enc",
            &master,
            operation,
            &BTreeMap::<String, (FileStamp, ManifestFile)>::new(),
        )
        .unwrap();
        assert!(reject_unproven_reuse_journal(&directory, &master, operation).is_ok());
    }
    let mut capture = Arc::new(capture);
    if !outside_alias {
        let capture = Arc::get_mut(&mut capture).unwrap();
        let original = Arc::clone(&capture.inherited);
        let hash = noland_cas::blake3_hex(&payload);
        capture.inherited = Arc::new(BTreeMap::from([(
            hash.clone(),
            PackIndexEntry {
                chunk_hash: hash.clone(),
                pack_id: Uuid::new_v4().to_string(),
                offset: 24,
                ciphertext_len: 24,
                plaintext_len: payload.len() as u32 + 1,
                compression: Default::default(),
                nonce: vec![0; noland_crypto::NONCE_LEN],
            },
        )]));
        let mut wave = WaveBuilder::new(capture, 0, 0).unwrap();
        assert!(wave
            .add(capture, hash, payload.len() as u64, &payload)
            .is_err());
        assert!(wave.hashes.is_empty() && wave.sources.is_empty() && wave.lease.is_none());
        capture.inherited = original;
    }
    let io = Arc::clone(&capture.io);
    if outside_alias {
        let mut small = SmallBatch::new();
        let error = capture.file(0, &mut small).unwrap_err();
        assert!(
            error.to_string().contains("exactly one hard link"),
            "{error:#}"
        );
        assert!(
            small.wave.is_none(),
            "alias must be rejected before staging chunks"
        );
        assert!(matches!(
            receive.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        return;
    }
    let replay_plan = Arc::clone(&capture.plan);
    let producer = OwnedWorker::start("quicksave-win-small-fixture", move || {
        capture.batch(0, file_count)
    })
    .unwrap()
    .stop_on_drop(failed);
    let mut receive = receive; // Close before joining the producer on fixture failure.
    let mut waves = Vec::new();
    let mut files = 0;
    let mut captured: Vec<_> = (0..file_count).map(|_| None).collect();
    let mut ready_waves = vec![0; file_count];
    let mut checkpoints = FileCheckpoints::new(file_count);
    while let Some(event) = receive.recv().await {
        match event {
            Event::Wave(wave) => waves.push(wave),
            Event::File(file) => {
                assert_eq!(file.file.size, payload.len() as u64);
                assert_eq!(file.file.file_hash, noland_cas::blake3_hex(&payload));
                assert!(file.file.uid.is_none() && file.file.gid.is_none());
                let index = file.index;
                captured[index] = Some(file);
                checkpoint_files(
                    &directory,
                    &master,
                    operation,
                    index,
                    &captured,
                    &ready_waves,
                    &mut checkpoints,
                )
                .unwrap();
                files += 1;
            }
            Event::Failure(_) => panic!("native fixture capture failed"),
        }
    }
    producer.finish().await.unwrap();
    assert_eq!(files, file_count);
    assert_eq!(
        io.value(),
        json!({
            "read_bytes": file_count * payload.len(),
            "retained_bytes": payload.len(),
            "inherited_chunk_bytes": 0,
            "completed_receipt_bytes": 0,
            "hash_reuse_bytes": 0,
        })
    );
    assert_eq!(checkpoints.remaining, [1]);
    assert!(
        read_document::<FileBatch>(&directory, &file_batch_name(0), &master, operation)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        waves.len(),
        1,
        "small files must not cause one pack/remote transfer per file"
    );
    let wave = waves.pop().unwrap();
    assert_eq!(
        wave.sources.len(),
        1,
        "actual leased CAS deduplicates identical payloads"
    );
    let budget = WaveBudget::for_wave(1, &wave).unwrap();
    let db = StateDb::open_native(&directory_path.join("fixture.db")).unwrap();
    let now = chrono::Utc::now();
    db.upsert_operation(&OperationRecord {
        operation_id: operation,
        kind: "backup".into(),
        app_id: None,
        state: "UPLOADING".into(),
        created_at: now,
        updated_at: now,
        last_error: None,
        detail_json: json!({}),
    })
    .unwrap();
    let check: Check = Arc::new(|| Ok(()));
    let codecs = CodecPool::new(1).unwrap();
    let receipt = {
        let directory = Arc::clone(&directory);
        let directory_path = directory_path.clone();
        let master = master.clone();
        let db = db.clone();
        let hash = noland_cas::blake3_hex(&payload);
        codecs
            .submit(move || {
                prepare_wave(
                    wave,
                    BTreeSet::from([hash]),
                    &directory,
                    &directory_path,
                    &master,
                    operation,
                    &db,
                    &check,
                )
            })
            .unwrap()
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(receipt.packs.len(), 1);
    assert_eq!(receipt.packs[0].entries.len(), 1);
    assert_eq!(
        noland_pack::extract_chunk(
            &receipt.packs[0].path,
            &receipt.packs[0].entries[0],
            &master
        )
        .unwrap(),
        payload
    );
    let provider_root = fixture.root.join("test-repository");
    let provider = noland_storage::LocalStorage::new(&provider_root);
    let limits = Limits::new(2, budget.bytes, PACK_TARGET);
    let session = PackUploadSession::new(&provider, Some(&db), Some(operation));
    let mut uploads = RollingUploadWindow::new(limits.slots, limits.bytes);
    let mut handoff = PackHandoff::default();
    let expected_key = noland_state_core::pack_key(&receipt.packs[0].pack_id);
    for replay in [false, true] {
        let receipt = if replay {
            read_document::<WaveReceipt>(&directory, &wave_name(0, 0), &master, operation)
                .unwrap()
                .unwrap()
        } else {
            receipt.clone()
        };
        assert_eq!(
            noland_state_core::pack_key(&receipt.packs[0].pack_id),
            expected_key
        );
        handoff.reserve(budget);
        assert!(handoff.accept(budget, receipt).unwrap().is_none());
        assert!(streaming_upload::enqueue_ready_group(
            &mut handoff.ready,
            &mut handoff.reserved,
            &mut uploads,
            &limits,
            1,
            false,
            &session
        )
        .unwrap()
        .is_some());
        let packs = loop {
            if let UploadEvent::Completed(result) =
                streaming_upload::upload_event(&mut uploads).await
            {
                break result.unwrap();
            }
        };
        assert_eq!(packs.len(), 1);
        assert_eq!(handoff.uploaded(packs[0].0).unwrap(), Some((0, 0)));
        assert!(db.sync_journal_completed(operation, &expected_key).unwrap());
        if !replay {
            ready_waves[0] = 1;
        }
        checkpoint_files(
            &directory,
            &master,
            operation,
            0,
            &captured,
            &ready_waves,
            &mut checkpoints,
        )
        .unwrap();
        let saved: FileBatch = read_document(&directory, &file_batch_name(0), &master, operation)
            .unwrap()
            .unwrap();
        assert_eq!(saved.batch, 0);
        assert_eq!(saved.files.len(), file_count);
        assert_eq!(checkpoints.remaining, [0]);
        assert!(uploads.is_empty() && handoff.reserved.is_empty() && handoff.remaining.is_empty());
        assert_eq!(
            noland_pack::extract_chunk(
                &provider_root.join(&expected_key),
                &packs[0].1.entries[0],
                &master
            )
            .unwrap(),
            payload
        );
    }
    // Complete authenticated operation-local receipts still resume without a
    // source read. This is distinct from cross-operation stamp/epoch reuse.
    let (send, receive) = mpsc::channel(4);
    let replay_io = Arc::new(CaptureIo::default());
    let replay = Capture {
        plan: replay_plan,
        master,
        directory,
        roots: BTreeMap::new(), // No live source handle is needed for receipt replay.
        cas: LocalCas::new(fixture.root.join("cas")).unwrap(),
        inherited: Arc::new(BTreeMap::new()),
        previous: BTreeMap::new(),
        file_batches: Mutex::new(BTreeMap::new()),
        send,
        stop: Arc::new(AtomicBool::new(false)),
        failed: Arc::new(AtomicBool::new(false)),
        check: Arc::new(|| Ok(())),
        io: Arc::clone(&replay_io),
    };
    let replay = Arc::new(replay);
    let producer = OwnedWorker::start("quicksave-win-receipt-replay", move || {
        replay.batch(0, file_count)
    })
    .unwrap();
    let mut receive = receive; // Close before joining on fixture failure.
    let mut replayed = 0;
    let mut replayed_waves = 0;
    while let Some(event) = receive.recv().await {
        match event {
            Event::File(receipt) => {
                assert_eq!(receipt.file.file_hash, noland_cas::blake3_hex(&payload));
                replayed += 1;
            }
            Event::Wave(wave) => {
                assert!(wave.cached.is_some() && wave.sources.is_empty() && wave.lease.is_none());
                replayed_waves += 1;
            }
            Event::Failure(_) => panic!("receipt replay failed"),
        }
    }
    producer.finish().await.unwrap();
    assert_eq!(replayed, file_count);
    assert_eq!(replayed_waves, 1);
    assert_eq!(
        replay_io.value(),
        json!({
            "read_bytes": 0, "retained_bytes": 0, "inherited_chunk_bytes": 0,
            "completed_receipt_bytes": file_count * payload.len(), "hash_reuse_bytes": 0,
        })
    );
}

#[test]
fn capture_layout_keeps_old_headers_and_new_ranges_within_receipt_batches() {
    let operation = Uuid::new_v4();
    let mut header: Header = serde_json::from_value(json!({
        "operation": operation,
        "parent": null,
        "inherited": [],
    }))
    .unwrap();
    let mut sizes = vec![1; FILE_RECEIPT_BATCH + 2];
    sizes[1] = streaming_upload::CAPTURE_SEGMENT_BYTES + 1;
    assert_eq!(
        header.capture_layout.ranges(sizes.iter().copied()),
        [
            (0, FILE_RECEIPT_BATCH),
            (FILE_RECEIPT_BATCH, FILE_RECEIPT_BATCH + 2)
        ]
    );

    header.capture_layout = CaptureLayout::ByteBoundedV2;
    let mut encoded = serde_json::to_value(&header).unwrap();
    let decoded: Header = serde_json::from_value(encoded.clone()).unwrap();
    let ranges = decoded.capture_layout.ranges(sizes.iter().copied());
    assert_eq!(
        ranges,
        [
            (0, 1),
            (1, 2),
            (2, FILE_RECEIPT_BATCH),
            (FILE_RECEIPT_BATCH, FILE_RECEIPT_BATCH + 2)
        ]
    );
    encoded["capture_layout"] = json!("unknown_layout");
    assert!(serde_json::from_value::<Header>(encoded).is_err());
}

#[test]
fn direct_ranges_admit_small_apps_without_changing_frozen_retry_boundaries() {
    let sizes = vec![4096; 16];
    assert_eq!(
        CaptureLayout::ByteBoundedV2.ranges(sizes.iter().copied()),
        [(0, 16)]
    );
    let layout = CaptureLayout::direct(sizes.len(), 4);
    let frozen = serde_json::to_value(layout).unwrap();
    let restored: CaptureLayout = serde_json::from_value(frozen).unwrap();
    assert_eq!(
        restored.ranges(sizes.iter().copied()),
        [(0, 4), (4, 8), (8, 12), (12, 16)]
    );
    // A retry may run these same ranges with one reader, not recompute the layout.
    assert_ne!(
        restored.ranges(sizes.iter().copied()),
        CaptureLayout::direct(16, 1).ranges(sizes.into_iter())
    );
    for count in [0, 1, 17, FILE_RECEIPT_BATCH + 19, MAX_FILES] {
        let ranges = CaptureLayout::direct(count, 8).ranges(std::iter::repeat_n(1, count));
        let mut next = 0;
        for (start, end) in ranges {
            assert_eq!(start, next);
            assert!(end > start && end - start <= FILE_RECEIPT_BATCH);
            assert_eq!(start / FILE_RECEIPT_BATCH, (end - 1) / FILE_RECEIPT_BATCH);
            next = end;
        }
        assert_eq!(next, count);
    }
}

#[test]
fn direct_capture_matches_source_fastcdc_and_small_file_hashes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("source");
    let mut direct = DirectReader::default();
    for size in [
        0,
        1,
        noland_cas::SMALL_FILE_THRESHOLD as usize,
        noland_cas::SMALL_FILE_THRESHOLD as usize + 1,
        FASTCDC_MAX as usize * 2 + 17,
    ] {
        let mut state = 7u64;
        let payload: Vec<u8> = (0..size)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        std::fs::write(&path, &payload)?;
        let mut file = File::open(&path)?;
        let reference = ChunkFileReader::default().chunk_open_file(&mut file, |_, _| Ok(()))?;
        let io = CaptureIo::default();
        let mut retained = Vec::new();
        let result = direct.capture(payload.as_slice(), size as u64, &io, |chunk, bytes| {
            assert_eq!(chunk.hash, noland_cas::blake3_hex(bytes));
            retained.extend_from_slice(bytes);
            Ok(())
        })?;
        assert_eq!(result.file_hash, reference.file_hash);
        assert_eq!(result.size, reference.size);
        assert_eq!(
            serde_json::to_value(result.chunks)?,
            serde_json::to_value(reference.chunks)?
        );
        assert_eq!(retained, payload);
        assert_eq!(io.read_bytes.load(Ordering::Relaxed), size as u64);
    }
    Ok(())
}

#[test]
fn direct_capture_caps_growing_stream_and_never_retains_excess_bytes() {
    struct Growing {
        read: u64,
    }
    impl Read for Growing {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            buffer.fill(7);
            self.read += buffer.len() as u64;
            Ok(buffer.len()) // No EOF: model a writer continually appending.
        }
    }
    for size in [
        0,
        1,
        noland_cas::SMALL_FILE_THRESHOLD,
        noland_cas::SMALL_FILE_THRESHOLD + 1,
        FASTCDC_MAX * 2,
    ] {
        let mut source = Growing { read: 0 };
        let io = CaptureIo::default();
        let mut retained = 0;
        let error = DirectReader::default()
            .capture(&mut source, size, &io, |chunk, _| {
                retained += chunk.size;
                assert!(
                    retained <= size,
                    "growing source escaped frozen CAS admission"
                );
                Ok(())
            })
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            source_error(StateError::Conflict(String::new())).to_string()
        );
        assert_eq!(source.read, size + 1);
        assert_eq!(io.read_bytes.load(Ordering::Relaxed), size + 1);
        if size <= noland_cas::SMALL_FILE_THRESHOLD {
            assert_eq!(retained, 0);
        }
    }
    let io = CaptureIo::default();
    assert!(DirectReader::default()
        .capture(std::io::empty(), u64::MAX, &io, |_, _| Ok(()))
        .is_err());
    assert_eq!(io.read_bytes.load(Ordering::Relaxed), 0);
}

#[test]
fn direct_capture_rejects_truncation_and_callback_failure() {
    for size in [16, noland_cas::SMALL_FILE_THRESHOLD + 1] {
        let io = CaptureIo::default();
        assert!(DirectReader::default()
            .capture(&b"short"[..], size, &io, |_, _| Ok(()))
            .is_err());
        assert_eq!(io.read_bytes.load(Ordering::Relaxed), 5);
    }
    let io = CaptureIo::default();
    let result = DirectReader::default().capture(&b"data"[..], 4, &io, |_, _| {
        Err(StateError::Conflict("fixture cancellation".into()))
    });
    assert_eq!(
        result.unwrap_err().to_string(),
        source_error(StateError::Conflict(String::new())).to_string()
    );
    assert_eq!(io.read_bytes.load(Ordering::Relaxed), 4);
}

#[test]
fn referenced_record_bounds_reject_malformed_authenticated_locations() {
    let entry = PackIndexEntry {
        chunk_hash: noland_cas::blake3_hex(b"a"),
        pack_id: Uuid::new_v4().to_string(),
        offset: 24,
        ciphertext_len: 17,
        plaintext_len: 1,
        compression: Default::default(),
        nonce: vec![0; noland_crypto::NONCE_LEN],
    };
    assert_eq!(referenced_record_end(&entry).unwrap(), 77);
    for bad in 0..8 {
        let mut invalid = entry.clone();
        match bad {
            0 => invalid.offset = 23,
            1 => invalid.offset = u64::MAX,
            2 => invalid.offset = noland_state_core::constants::PACK_MAX,
            3 => invalid.nonce.clear(),
            4 => invalid.ciphertext_len = 15,
            5 => invalid.ciphertext_len = FASTCDC_MAX as u32 + 1025,
            6 => invalid.plaintext_len = FASTCDC_MAX as u32 + 1,
            _ => invalid.pack_id = "../outside".into(),
        }
        assert!(referenced_record_end(&invalid).is_err(), "case {bad}");
    }
}

#[test]
fn capture_and_download_io_details_preserve_existing_native_progress() -> Result<()> {
    let fixture = super::super::tests::Fixture::new();
    let db = StateDb::open_native(&fixture.root.join("io.db"))?;
    let operation = Uuid::new_v4();
    let now = chrono::Utc::now();
    db.upsert_operation(&OperationRecord {
        operation_id: operation,
        kind: "restore".into(),
        app_id: None,
        state: "RESTORING".into(),
        created_at: now,
        updated_at: now,
        last_error: None,
        detail_json: json!({}),
    })?;
    let mut progress = OperationProgress::new("restoring", 12);
    progress.detail_json =
        json!({"native_provider_id": "fixture", "native_software_id": "fixture-app"});
    db.set_operation_progress(operation, Some(&progress))?;
    let io = CaptureIo::default();
    io.read_bytes.store(23, Ordering::Relaxed);
    io.completed_receipt_bytes.store(1024, Ordering::Relaxed);
    record_progress_detail(&db, operation, "local_capture", io.value())?;
    let mut restore_io = noland_restore::PipelineIoMetrics::default();
    restore_io.readback_bytes = 7;
    record_progress_detail(&db, operation, "pipeline", json!({"io": restore_io}))?;
    let saved = db.get_operation_progress(operation)?.unwrap();
    assert_eq!(saved.phase, progress.phase);
    assert_eq!(saved.completed_units, 12);
    assert_eq!(saved.detail_json["native_provider_id"], "fixture");
    assert_eq!(saved.detail_json["native_software_id"], "fixture-app");
    assert_eq!(saved.detail_json["local_capture"]["read_bytes"], 23);
    assert_eq!(
        saved.detail_json["local_capture"]["completed_receipt_bytes"],
        1024
    );
    assert_eq!(saved.detail_json["pipeline"]["io"]["readback_bytes"], 7);
    assert!(record_progress_detail(&db, Uuid::new_v4(), "pipeline", json!({})).is_err());
    Ok(())
}

#[tokio::test]
async fn codec_pool_reuses_threads_and_joins_before_returning() {
    let pool = CodecPool::new(1).unwrap();
    let run = || pool.submit(|| Ok(std::thread::current().id())).unwrap();
    let first = run().await.unwrap().unwrap();
    assert_eq!(first, run().await.unwrap().unwrap());
    let (entered, started) = std::sync::mpsc::sync_channel(1);
    let pending = pool
        .submit(move || {
            entered.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(10));
            Ok(7)
        })
        .unwrap();
    started.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(pool);
    assert_eq!(pending.await.unwrap().unwrap(), 7);
}

#[test]
fn windows_wave_waits_for_distinct_receipts_for_all_its_packs() {
    let budget = WaveBudget {
        first: 2,
        count: 2,
        bytes: 20,
    };
    let mut handoff = PackHandoff::default();
    handoff.reserve(budget);
    let packs = ["first", "second"].map(|id| BuiltPack {
        pack_id: id.to_owned(),
        path: PathBuf::new(),
        bytes: 10,
        entries: Vec::new(),
        checksum: String::new(),
    });
    let wave = WaveReceipt {
        operation: Uuid::new_v4(),
        file: 4,
        wave: 1,
        hashes: vec![],
        packs: packs.into_iter().collect(),
    };
    assert!(handoff.accept(budget, wave).unwrap().is_none());
    assert!(handoff.uploaded(3).unwrap().is_none());
    assert!(handoff.uploaded(3).is_err());
    assert_eq!(handoff.uploaded(2).unwrap(), Some((4, 1)));
}

#[test]
fn native_retry_receipts_require_device_authority_not_just_the_repository_key() {
    let fixture = super::super::tests::Fixture::new();
    let root = SafeRoot::open(&fixture.root).unwrap();
    root.create_dir("receipts").unwrap();
    let path = fixture.root.join("receipts");
    let directory = ReceiptDirectory::with_authority(
        &path,
        Arc::new(|bytes| Ok(*blake3::keyed_hash(&[29; 32], bytes).as_bytes())),
    )
    .unwrap();
    let foreign = ReceiptDirectory::with_authority(
        &path,
        Arc::new(|bytes| Ok(*blake3::keyed_hash(&[30; 32], bytes).as_bytes())),
    )
    .unwrap();
    let master = MasterKey::from_bytes([17; 32]);
    let operation = Uuid::new_v4();
    let document = json!({"actualHash":noland_cas::blake3_hex(b"real fixture")});
    write_document(&directory, "valid.enc", &master, operation, &document).unwrap();
    assert_eq!(
        read_document::<Value>(&directory, "valid.enc", &master, operation).unwrap(),
        Some(document.clone())
    );
    assert!(read_document::<Value>(&foreign, "valid.enc", &master, operation).is_err());
    write_document(&foreign, "forged.enc", &master, operation, &document).unwrap();
    assert!(read_document::<Value>(&directory, "forged.enc", &master, operation).is_err());
    let (file, _) = directory.read_file("valid.enc").unwrap();
    let mut bytes = Vec::new();
    file.take(4096).read_to_end(&mut bytes).unwrap();
    directory
        .write_new("copied.enc", |file| {
            file.write_all(&bytes)?;
            Ok(())
        })
        .unwrap();
    assert!(
        read_document::<Value>(&directory, "copied.enc", &master, operation).is_err(),
        "device authentication must bind the exact operation/receipt name"
    );
    assert!(read_document::<Value>(&directory, "valid.enc", &master, Uuid::new_v4()).is_err());
}
