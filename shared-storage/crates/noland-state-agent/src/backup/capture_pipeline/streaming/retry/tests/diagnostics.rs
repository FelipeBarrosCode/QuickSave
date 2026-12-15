// SPDX-License-Identifier: GPL-3.0-only
use super::*;

#[tokio::test]
async fn retry_unix_periodic_diagnostics_preserve_limits_reservations_and_privacy() -> Result<()> {
    let (root, agent, master, operation, mut prepared) =
        super::super::super::super::tests::fixture(1);
    let original = prepared.capture.take().unwrap();
    let jobs = original
        .jobs
        .into_iter()
        .map(|(mut job, _)| {
            job.native_direct = true;
            job
        })
        .collect();
    let mut state = State::new_streaming(jobs, None, original.budget)?;
    state.freeze_retry_storage()?;
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("diagnostics-native"), operation);
    let header = header(operation, &master, &provider);
    let mut runtime = Runtime::open(authority.clone(), header.clone(), BTreeMap::new())?;
    let secret_payload = b"never include source content in progress";
    runtime.capture(0, 0, chunk(secret_payload), secret_payload)?;
    {
        let mut o = runtime.owner.lock().unwrap();
        o.checkpoint.remote_reserved = 12345;
        o.save()?;
    }
    runtime.update_diagnostics(|s| {
        s.waiting_on = Some("capture");
    })?;
    let reporter = super::super::diagnostics::Reporter::new(&runtime, &state)?;
    reporter.snapshot()?;
    {
        let _writing = runtime.owner.lock().unwrap();
        let busy = reporter.snapshot()?;
        assert_eq!(busy["checkpoint_busy"], true);
        assert_eq!(busy["metadata_snapshot_stale"], true);
        assert_eq!(busy["waiting_on"], "checkpoint");
    }
    reporter
        .during(&agent, operation, async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            runtime
                .live
                .counters
                .read_bytes
                .fetch_add(17, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(350)).await;
            let progress = agent.db.get_operation_progress(operation)?.unwrap();
            let detail = &progress.detail_json["retry_storage"];
            assert_eq!(detail["fresh_source_bytes"], 17);
            assert_eq!(detail["capture_complete"], false);
            assert_eq!(detail["resource_waiting"], false);
            assert_eq!(detail["disk_limit_bytes"], header.limits.disk_bytes);
            assert_eq!(detail["cache_limit_bytes"], header.limits.cache_bytes);
            assert_eq!(detail["cache_pack_limit"], header.limits.cache_packs);
            assert_eq!(detail["remote_limit_bytes"], header.limits.remote_bytes);
            assert_eq!(detail["remote_reserved"], 12345);
            assert!(detail["checkpoint_saves"].as_u64().unwrap() >= 4);
            assert!(detail["checkpoint_serialized_bytes"].as_u64().unwrap() > 0);
            assert!(detail["checkpoint_store_us"].is_u64());
            assert!(detail["checkpoint_serialize_us"].is_u64());
            assert!(detail["reserved_unwritten_bytes"].as_u64().unwrap() > 0);
            assert_eq!(
                detail["retained_disk_bytes"].as_u64().unwrap(),
                detail["retained_disk_allocated_bytes"].as_u64().unwrap()
                    + detail["reserved_unwritten_bytes"].as_u64().unwrap()
            );
            let text = serde_json::to_string(detail)?;
            for private in [
                root.to_string_lossy().into_owned(),
                operation.to_string(),
                chunk(secret_payload).hash,
                String::from_utf8_lossy(secret_payload).into_owned(),
                "pending-pack-".into(),
            ] {
                assert!(!text.contains(&private));
            }
            Ok(())
        })
        .await?;
    drop(reporter);
    drop(runtime);
    let runtime = Runtime::open(authority.clone(), header, BTreeMap::new())?;
    let reporter = super::super::diagnostics::Reporter::new(&runtime, &state)?;
    let resumed = reporter.snapshot()?;
    assert_eq!(resumed["remote_reserved"], 12345);
    assert_eq!(resumed["download_reservations"], 0); // current execution, not persisted
    runtime.owner.lock().unwrap().poisoned = true;
    assert!(reporter.snapshot()?["remote_reserved"].is_null());
    drop(reporter);
    drop(runtime);
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn retry_unix_capture_commit_yields_and_joins_before_releasing_owner() -> Result<()> {
    let root = std::env::temp_dir()
        .canonicalize()?
        .join(format!("quicksave-capture-work-{}", Uuid::new_v4()));
    let operation = Uuid::new_v4();
    let master = MasterKey::from_bytes([9; 32]);
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("native"), operation);
    let frozen = header(operation, &master, &provider);
    let mut runtime = Runtime::open(authority.clone(), frozen.clone(), BTreeMap::new())?;
    authority.store_delay_ms.store(30, Ordering::Relaxed);
    let payload = b"synthetic capture transaction".to_vec();
    let hash = chunk(&payload).hash;
    let work = runtime
        .prepare_capture(0, 0, chunk(&payload), payload, false)?
        .unwrap();
    let worker = super::super::capture_work::Worker::new()?;
    let mut pending = worker.submit(work)?;
    let mut ticks = 0;
    let captured = loop {
        tokio::select! {
            result = pending.finish() => break result?,
            _ = tokio::time::sleep(Duration::from_millis(10)) => ticks += 1,
        }
    };
    assert!(ticks > 0, "durable capture must not block the async driver");
    runtime.accept_capture(hash, false, captured);
    drop(pending);

    let next = b"joined even when the capture future is cancelled".to_vec();
    let pending = worker.submit(
        runtime
            .prepare_capture(0, 1, chunk(&next), next, false)?
            .unwrap(),
    )?;
    // No await: dropping the operation's worker still joins the transaction.
    drop(pending);
    drop(worker);
    assert_eq!(runtime.owner.lock().unwrap().checkpoint.tails[&0].0, 2);
    drop(runtime);
    authority.store_delay_ms.store(0, Ordering::Relaxed);
    let reopened = Runtime::open(authority, frozen, BTreeMap::new())?;
    assert_eq!(reopened.owner.lock().unwrap().checkpoint.tails[&0].0, 2);
    drop(reopened);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn retry_unix_multi_reader_dispatch_retries_completed_files_without_sources() -> Result<()> {
    let (root, agent, master, operation, mut prepared) =
        super::super::super::super::tests::fixture(3);
    let jobs = prepared
        .capture
        .take()
        .unwrap()
        .jobs
        .into_iter()
        .map(|(mut job, _)| {
            job.native_direct = true;
            job
        })
        .collect();
    let budget = preparation::Budget {
        hashing: 2,
        packing: 1,
    };
    let mut state = State::new_streaming(jobs, None, budget)?;
    state.freeze_retry_storage()?;
    let paths = state
        .jobs
        .iter()
        .map(|(job, _)| job.source.clone())
        .collect::<Vec<_>>();
    prepared.capture = Some(state);
    let frozen = serde_json::to_vec(&prepared)?;
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("multi-native"), operation);
    agent
        .native_bindings
        .lock()
        .retry
        .insert(operation, authority.clone());
    super::super::super::super::run(&agent, &provider, &master, operation, &mut prepared, budget)
        .await?;
    assert_eq!(prepared.manifest.files.len(), 3);
    for file in &prepared.manifest.files {
        let mut restored = Vec::new();
        for chunk in &file.chunks {
            let entry = prepared
                .pack_index
                .iter()
                .find(|e| e.chunk_hash == chunk.hash)
                .unwrap();
            restored.extend(noland_pack::extract_chunk(
                &root.join("remote").join(pack_key(&entry.pack_id)),
                entry,
                &master,
            )?);
        }
        assert_eq!(
            file.file_hash,
            format!("blake3:{}", blake3::hash(&restored).to_hex())
        );
    }
    for path in paths {
        std::fs::remove_file(path)?;
    }
    let mut resumed: PreparedBackup = serde_json::from_slice(&frozen)?;
    super::super::super::super::run(
        &agent,
        &provider,
        &master,
        operation,
        &mut resumed,
        preparation::Budget {
            hashing: 1,
            packing: 1,
        },
    )
    .await?;
    assert_eq!(
        serde_json::to_vec(&resumed.manifest.files)?,
        serde_json::to_vec(&prepared.manifest.files)?
    );
    let checkpoint: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
    assert_eq!(checkpoint.header.limits.workers, 2);
    assert_eq!(
        agent
            .db
            .get_operation_progress(operation)?
            .unwrap()
            .detail_json["retry_storage"]["reader_limit"],
        1
    );
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn retry_unix_reader_admission_shrinks_without_rewriting_frozen_policy() {
    let policy = RetryPolicy::for_readers(2);
    assert_eq!(policy.limits.workers, 2);
    let serialized = serde_json::to_vec(&policy).unwrap();
    assert_eq!(
        worker_admission(
            &policy,
            preparation::Budget {
                hashing: 8,
                packing: 8
            },
            8,
            4,
            Some(u64::MAX)
        )
        .unwrap(),
        (2, 4)
    );
    assert_eq!(
        worker_admission(
            &policy,
            preparation::Budget {
                hashing: 1,
                packing: 1
            },
            8,
            4,
            Some(u64::MAX)
        )
        .unwrap(),
        (1, 1)
    );
    assert!(worker_admission(
        &policy,
        preparation::Budget {
            hashing: 2,
            packing: 1
        },
        2,
        4,
        Some(1)
    )
    .is_err());
    assert!(worker_admission(
        &policy,
        preparation::Budget {
            hashing: 2,
            packing: 1
        },
        2,
        4,
        None
    )
    .is_err());
    let jobs = 8;
    let two_readers = policy.limits.core_memory_bound().unwrap()
        + 4 * files::CHECKPOINT_MAX
        + bridge::MEMORY_BYTES
        + (2 << 20)
        + super::super::capture_work::STACK_BYTES as u64
        + policy.limits.max_references * 640
        + jobs as u64 * 256
        + 2 * (preparation::MEMORY_PER_WORKER + constants::FASTCDC_MAX + (2 << 20));
    let budget = preparation::Budget {
        hashing: 2,
        packing: 3,
    };
    for (bytes, expected) in [
        (2 * codec::MEMORY_PER_CODEC - 1, 1),
        (2 * codec::MEMORY_PER_CODEC, 2),
    ] {
        assert_eq!(
            worker_admission(&policy, budget, jobs, 3, Some(two_readers + bytes)).unwrap(),
            (2, expected)
        );
    }
    assert_eq!(serde_json::to_vec(&policy).unwrap(), serialized);
    assert_eq!(RetryPolicy::new().limits.workers, 1);
    RetryPolicy::for_readers(usize::MAX).validate().unwrap();
}

#[tokio::test]
async fn retry_unix_shared_held_queue_runs_two_readers_with_original_ordinals() -> Result<()> {
    let (root, agent, master, operation, mut prepared) =
        super::super::super::super::tests::fixture(2);
    let jobs = prepared
        .capture
        .take()
        .unwrap()
        .jobs
        .into_iter()
        .map(|(mut job, _)| {
            job.native_direct = true;
            job
        })
        .collect();
    let mut state = State::new_streaming(
        jobs,
        None,
        preparation::Budget {
            hashing: 2,
            packing: 1,
        },
    )?;
    state.freeze_retry_storage()?;
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("parallel-native"), operation);
    let mut header = header(operation, &master, &provider);
    header.limits = state.retry_storage.as_ref().unwrap().limits.clone();
    assert_eq!(header.limits.workers, 2);
    let runtime = Runtime::open(authority.clone(), header, BTreeMap::new())?;
    let (mut cache, workers) =
        rs::ReplayCache::new(&runtime.journal.lock().unwrap(), master.clone())?;
    let (pool, mut receiver) = producer(
        Arc::new(state),
        &runtime,
        workers,
        runtime.live.counters.clone(),
    )?;
    let mut messages = Vec::new();
    let mut indices = BTreeSet::new();
    for _ in 0..2 {
        let message = tokio::time::timeout(Duration::from_secs(10), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        if let Message::Chunk { index, ordinal, .. } = &message {
            assert_eq!(*ordinal, 0);
            indices.insert(*index);
        } else {
            panic!("expected first chunk from each reader");
        }
        // Withhold both acknowledgements: neither reader can finish/reclaim a
        // second file, so observing two messages proves simultaneous readers.
        messages.push(message);
    }
    assert_eq!(indices, BTreeSet::from([0, 1]));
    assert_eq!(
        runtime.live.counters.active_readers.load(Ordering::Relaxed),
        2
    );
    assert_eq!(
        runtime.live.counters.source_opens.load(Ordering::Relaxed),
        2
    );
    drop(receiver);
    drop(messages);
    cache.close();
    drop(pool);
    assert_eq!(
        runtime.live.counters.active_readers.load(Ordering::Relaxed),
        0
    );
    drop(cache);
    drop(runtime);
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root)?;
    Ok(())
}
