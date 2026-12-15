// SPDX-License-Identifier: GPL-3.0-only
// Regression fixtures for the native port of No Land 6054cdf4.
use super::*;
use crate::backup::native_parity::{validate_chunk_location, verify_reused_packs};

#[test]
fn native_direct_frozen_input_caps_never_ending_reader_and_rejects_overflow() {
    struct NeverEnds {
        bytes: u64,
    }
    impl Read for NeverEnds {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            output.fill(0);
            self.bytes += output.len() as u64;
            Ok(output.len())
        }
    }
    let frozen = constants::FASTCDC_MIN + 73;
    let mut source = NeverEnds { bytes: 0 };
    let input = crate::backup::native_parity::frozen_input(&mut source, frozen).unwrap();
    let summary = ChunkFileReader::default()
        .chunk_reader(input, |_, _| Ok(()))
        .unwrap();
    assert_eq!(
        source.bytes,
        frozen + 1,
        "never read beyond the frozen growth probe"
    );
    assert_eq!(summary.size, frozen + 1);
    assert!(crate::backup::native_parity::frozen_input(&mut source, u64::MAX).is_err());
    assert_eq!(source.bytes, frozen + 1, "overflow must not perform I/O");
}

#[test]
fn native_direct_repeated_growth_is_rejected_before_cas_or_inherited_reuse() {
    let (root, agent, _master, _operation, mut prepared, _provider) = fixture(1, 16 << 20);
    let (mut job, _) = prepared.capture.take().unwrap().jobs.remove(0);
    job.native_direct = true;
    let excess_hash = noland_cas::blake3_hex(&[0]);
    for inherit_excess in [false, true] {
        // The initial fixture has two full chunks; the appended sparse bytes
        // are zero. The frozen-size-plus-one tail must never be retained/reused.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&job.source)
            .unwrap()
            .set_len(16 << 20)
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let path = job.source.clone();
        let growing: CancellationCheck = Arc::new(move || {
            // Fail-safe for a broken implementation: no unbounded test writer.
            if count.fetch_add(1, Ordering::Relaxed) >= 32 {
                return true;
            }
            let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(file.metadata().unwrap().len() + constants::FASTCDC_MAX)
                .unwrap();
            false
        });
        let lease = LocalCas::new(root.join("growth-cas"))
            .unwrap()
            .lease()
            .unwrap();
        let inherited = if inherit_excess {
            HashSet::from([excess_hash.clone()])
        } else {
            HashSet::new()
        };
        let error = hash_one_file(
            job.clone(),
            &lease,
            &mut ChunkFileReader::default(),
            &inherited,
            &RemoteChunkIndex::empty(),
            Utc::now(),
            &growing,
        )
        .unwrap_err();
        assert!(
            matches!(error, StateError::Conflict(ref text) if text == "native source grew during capture"),
            "{error}"
        );
        assert!(calls.load(Ordering::Relaxed) > 0 && calls.load(Ordering::Relaxed) < 32);
        let excess = lease
            .capture_streaming_prehashed(&excess_hash, &[0])
            .unwrap();
        assert!(
            !excess.reused,
            "the over-limit chunk reached CAS before rejection"
        );
    }
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_direct_bounded_reader_preserves_empty_and_small_file_representation() {
    let (root, agent, _master, _operation, mut prepared, _provider) = fixture(1, 0);
    let (mut job, _) = prepared.capture.take().unwrap().jobs.remove(0);
    job.native_direct = true;
    for size in [0, 1, noland_cas::SMALL_FILE_THRESHOLD as usize] {
        std::fs::write(&job.source, vec![42; size]).unwrap();
        let expected = ChunkFileReader::default()
            .chunk_file(&job.source, |_, _| Ok(()))
            .unwrap();
        let lease = LocalCas::new(root.join("small-cas"))
            .unwrap()
            .lease()
            .unwrap();
        let result = hash_one_file(
            job.clone(),
            &lease,
            &mut ChunkFileReader::default(),
            &HashSet::new(),
            &RemoteChunkIndex::empty(),
            Utc::now(),
            &(Arc::new(|| false) as CancellationCheck),
        )
        .unwrap();
        assert_eq!(result.manifest_file.chunks, expected.chunks);
        assert_eq!(result.manifest_file.file_hash, expected.file_hash);
        assert_eq!(result.manifest_file.size, size as u64);
    }
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_direct_large_capture_matches_fastcdc_without_a_snapshot_copy() {
    let (root, agent, _master, _operation, mut prepared, _provider) =
        incompressible_fixture(1, 9 << 20);
    let (mut job, _) = prepared.capture.take().unwrap().jobs.remove(0);
    job.native_direct = true;
    job.snapshot_root = root.join("snapshot-must-not-be-used");
    std::fs::write(&job.snapshot_root, b"not a directory").unwrap();
    let expected = ChunkFileReader::default()
        .chunk_file(&job.source, |_, _| Ok(()))
        .unwrap();
    let lease = LocalCas::new(root.join("direct-cas"))
        .unwrap()
        .lease()
        .unwrap();
    let result = hash_one_file(
        job.clone(),
        &lease,
        &mut ChunkFileReader::default(),
        &HashSet::new(),
        &RemoteChunkIndex::empty(),
        Utc::now(),
        &(Arc::new(|| false) as CancellationCheck),
    )
    .unwrap();
    assert_eq!(result.manifest_file.file_hash, expected.file_hash);
    assert_eq!(result.manifest_file.chunks, expected.chunks);
    assert_eq!(result.file_state.trust, FileStateTrust::Trusted);
    assert_eq!(
        result.native_stamp,
        crate::native_capture::NativeCaptureStamp::from_metadata(
            &std::fs::metadata(&job.source).unwrap()
        )
        .ok()
    );
    assert_eq!(result.metrics.bytes_hashed, 9 << 20);
    lease.sync_all().unwrap();
    for (hash, source) in &result.new_chunks {
        source.verify(hash).unwrap();
    }
    // Unknown-provider/non-journal capture skips authenticated remote chunks
    // before CAS retention, like the live Docker capture path.
    let inherited = expected
        .chunks
        .iter()
        .map(|chunk| chunk.hash.clone())
        .collect();
    let reused = hash_one_file(
        job,
        &lease,
        &mut ChunkFileReader::default(),
        &inherited,
        &RemoteChunkIndex::empty(),
        Utc::now(),
        &(Arc::new(|| false) as CancellationCheck),
    )
    .unwrap();
    assert!(reused.new_chunks.is_empty());
    assert_eq!(reused.metrics.chunks_reused, expected.chunks.len() as u64);
    drop(lease);
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_direct_capture_rejects_growth_during_the_chunk_callback() {
    let (root, agent, _master, _operation, mut prepared, _provider) = fixture(1, 9 << 20);
    let (mut job, _) = prepared.capture.take().unwrap().jobs.remove(0);
    job.native_direct = true;
    let source = job.source.clone();
    let changed = Arc::new(AtomicBool::new(false));
    let flag = changed.clone();
    let cancellation: CancellationCheck = Arc::new(move || {
        if !flag.swap(true, Ordering::SeqCst) {
            std::fs::OpenOptions::new()
                .append(true)
                .open(&source)
                .unwrap()
                .write_all(b"concurrent append")
                .unwrap();
        }
        false
    });
    let lease = LocalCas::new(root.join("direct-cas"))
        .unwrap()
        .lease()
        .unwrap();
    assert!(hash_one_file(
        job,
        &lease,
        &mut ChunkFileReader::default(),
        &HashSet::new(),
        &RemoteChunkIndex::empty(),
        Utc::now(),
        &cancellation
    )
    .is_err());
    assert!(changed.load(Ordering::SeqCst));
    drop(lease);
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn native_parallel_stream_bundles_deduplicates_and_checks_reused_pack_bounds() {
    let (root, agent, master, operation, mut prepared, provider) = fixture(4, 1 << 20);
    let mut state = prepared.capture.take().unwrap();
    // Duplicate non-tiny payloads, not merely identical filenames.
    std::fs::copy(&state.jobs[0].0.source, &state.jobs[2].0.source).unwrap();
    let jobs = state
        .jobs
        .into_iter()
        .map(|(mut job, _)| {
            job.native_direct = true;
            job
        })
        .collect();
    state = State::new_streaming(jobs, None, state.budget).unwrap();
    assert_eq!(state.ranges, [(0, 4)]);
    // No Land's production partition keeps this small input in one range.
    // Explicitly partition the fixture to exercise two concurrent capture gates;
    // do not reinstate QuickSave's removed tiny-batch scheduling policy.
    state.ranges = vec![(0, 2), (2, 4)];
    prepared.capture = Some(state);
    let expected = expected_sources(&prepared);
    let state = prepared.capture.take().unwrap();
    let gate = Arc::new(Gate::default());
    let (mut hooks, mut events) = hooks(HashMap::new(), HashMap::new());
    Arc::get_mut(&mut hooks).unwrap().captures =
        HashMap::from([(0, gate.clone()), (1, gate.clone())]);
    let counters = counters(hooks);
    let execute = run_with_counters(
        &agent,
        &provider,
        &master,
        operation,
        &mut prepared,
        admission(),
        state,
        counters.clone(),
    );
    let control = async {
        let mut started = HashSet::new();
        while started.len() < 2 {
            if let Some(Event::Capture(index)) = events.recv().await {
                started.insert(index);
            }
        }
        assert_eq!(counters.active_readers.load(Ordering::Relaxed), 2);
        gate.release();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(execute, control)
    })
    .await
    .unwrap();
    result.unwrap();
    assert_eq!(counters.read_bytes.load(Ordering::Relaxed), 4 << 20);
    assert_eq!(counters.replay_read_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(counters.completed_receipt_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(prepared.pack_index.len(), 3);
    assert_restored_sources(&prepared, &master, &root.join("remote"), &expected);
    verify_reused_packs(&provider, &prepared.pack_index, &[])
        .await
        .unwrap();
    let entry = &prepared.pack_index[0];
    let mut wrong = entry.clone();
    wrong.plaintext_len += 1;
    let chunk = ChunkRef {
        hash: entry.chunk_hash.clone(),
        size: u64::from(entry.plaintext_len),
    };
    assert!(validate_chunk_location(&chunk, &wrong).is_err());
    wrong = entry.clone();
    wrong.offset = u64::MAX;
    assert!(validate_chunk_location(&chunk, &wrong).is_err());
    let path = root.join("remote").join(pack_key(&entry.pack_id));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(24)
        .unwrap();
    assert!(verify_reused_packs(&provider, &prepared.pack_index, &[])
        .await
        .is_err());
    std::fs::remove_file(&path).unwrap();
    assert!(verify_reused_packs(&provider, &prepared.pack_index, &[])
        .await
        .is_err());
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn native_completed_capture_retry_counts_no_fresh_reads() {
    let (root, agent, master, operation, mut prepared, provider) = fixture(4, 1 << 20);
    let mut state = prepared.capture.take().unwrap();
    for (job, _) in &mut state.jobs {
        job.native_direct = true;
    }
    state.ranges = vec![(0, 2), (2, 4)];
    let state = Arc::new(state);
    let sources = state
        .jobs
        .iter()
        .map(|(job, _)| job.source.clone())
        .collect::<Vec<_>>();
    let directory = prepared_backup_path(&agent, operation).with_extension("stream");
    let start = |stats| {
        capture_workers(
            &agent,
            operation,
            &master,
            state.clone(),
            &directory,
            stats,
            Arc::new(AtomicBool::new(false)),
            WorkerCeilings {
                readers: 2,
                codecs: 1,
                capture_queue: 4,
            },
        )
    };
    let first_stats = Arc::new(Counters::default());
    let mut first = start(first_stats.clone());
    assert!(first.sources.is_some());
    assert_eq!(first.threads.len(), 2);
    while let Some(receipt) = first.receiver.recv().await {
        receipt.unwrap();
    }
    drop(first);
    assert_eq!(first_stats.read_bytes.load(Ordering::Relaxed), 4 << 20);
    // One producer open and one required post-read path check per selected file.
    assert_eq!(first_stats.source_opens.load(Ordering::Relaxed), 8);
    for source in sources {
        std::fs::write(source, b"newer source remains local").unwrap();
    }
    let stats = Arc::new(Counters::default());
    let mut retry = start(stats.clone());
    while let Some(receipt) = retry.receiver.recv().await {
        receipt.unwrap();
    }
    drop(retry);
    assert_eq!(stats.read_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(stats.replay_read_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(
        stats.completed_receipt_bytes.load(Ordering::Relaxed),
        4 << 20
    );
    assert_eq!(stats.source_opens.load(Ordering::Relaxed), 0);
    assert_eq!(provider.remote_calls.load(Ordering::Relaxed), 0);
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}
