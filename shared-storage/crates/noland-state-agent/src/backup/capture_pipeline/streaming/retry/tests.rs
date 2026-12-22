// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::native_retry::NativeRetryAuthority;
use noland_cas::native::{PrivateRoot, StagedFile};
use noland_storage::LocalStorage;
mod admission;
mod crashes;
mod diagnostics;
mod overlap;

/// Synthetic device authority, with its freshness anchor held independently of
/// journal bytes. Immutable authenticated generations exercise actual Unix file
/// and directory barriers, not an in-memory JournalIo success stub.
pub(super) struct TestAuthority {
    operation: Uuid,
    data: PrivateRoot,
    receipts: PrivateRoot,
    header: Mutex<Option<rs::Header>>,
    anchor: Mutex<Option<(u64, rs::Digest)>>,
    fail: AtomicBool,
    store_delay_ms: AtomicU64,
    restart_only: AtomicBool,
}
impl TestAuthority {
    pub(super) fn new(path: &Path, operation: Uuid) -> Arc<Self> {
        Arc::new(Self {
            operation,
            data: PrivateRoot::create(&path.join("data")).unwrap(),
            receipts: PrivateRoot::create(&path.join("authority")).unwrap(),
            header: Mutex::new(None),
            anchor: Mutex::new(None),
            fail: AtomicBool::new(false),
            store_delay_ms: AtomicU64::new(0),
            restart_only: AtomicBool::new(false),
        })
    }
}
impl NativeRetryAuthority for TestAuthority {
    fn restart_only(&self) -> bool {
        self.restart_only.load(Ordering::Acquire)
    }
    fn operation(&self) -> Uuid {
        self.operation
    }
    fn revision(&self) -> u64 {
        7
    }
    fn directory(&self) -> Result<PrivateRoot> {
        self.data.check()?;
        Ok(self.data.clone())
    }
    fn journal_key(&self) -> Result<rs::JournalKey> {
        Ok(rs::JournalKey::from_native_secret(&[83; 32]))
    }
    fn authorize(&self, header: &rs::Header) -> Result<()> {
        self.data.check()?;
        self.receipts.check()?;
        if header.operation != self.operation || header.revision != 7 {
            return Err(bad("test native operation rejected"));
        }
        let mut pinned = self.header.lock().unwrap();
        if let Some(expected) = &*pinned {
            if expected != header {
                return Err(bad("test frozen authority changed"));
            }
        } else {
            *pinned = Some(header.clone());
        }
        Ok(())
    }
    fn load(&self) -> Result<Option<Vec<u8>>> {
        let anchor = self.anchor.lock().unwrap();
        let Some((generation, expected)) = *anchor else {
            return Ok(None);
        };
        let mut file = self.receipts.read(&format!("{generation}.receipt"))?;
        let before = file.metadata()?;
        if before.len() > 2 * files::CHECKPOINT_MAX {
            return Err(bad("oversized native receipt"));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let plain: Vec<u8> =
            noland_storage::open_metadata(&[83; 32], self.operation.as_bytes(), bytes)?;
        if digest(&plain) != expected
            || !noland_snapshot::same_file_identity(&before, &file.metadata()?)
        {
            return Err(bad("native receipt rollback/mutation"));
        }
        Ok(Some(plain))
    }
    fn store(&self, previous: Option<rs::Digest>, bytes: &[u8]) -> Result<()> {
        let delay = self.store_delay_ms.load(Ordering::Relaxed);
        if delay != 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        if self.fail.load(Ordering::Acquire) {
            return Err(bad("injected native receipt barrier failure"));
        }
        let mut anchor = self.anchor.lock().unwrap();
        if anchor.as_ref().map(|(_, d)| *d) != previous {
            return Err(bad("native compare-and-swap failed"));
        }
        let generation = anchor.as_ref().map_or(0, |(g, _)| g + 1);
        let envelope =
            noland_storage::seal_metadata(&[83; 32], self.operation.as_bytes(), &bytes.to_vec())?
                .envelope;
        let (mut staged, mut writer) =
            StagedFile::create(&self.receipts, &format!("{generation}.receipt"))?;
        writer.write_all(&envelope)?;
        writer.sync_all()?;
        staged.check_writer(&writer)?;
        drop(writer);
        staged.publish(envelope.len() as u64)?;
        self.receipts.flush()?;
        *anchor = Some((generation, digest(bytes)));
        Ok(())
    }
    fn checkpoint_allocation_bound(&self, _: u64) -> Result<u64> {
        Ok(64 << 20)
    }
    fn checkpoint_allocated_bytes(&self) -> Result<u64> {
        use std::os::unix::fs::MetadataExt;
        self.receipts.names()?.iter().try_fold(0u64, |sum, name| {
            Ok(sum + self.receipts.read(name)?.metadata()?.blocks() * 512)
        })
    }
}
fn header(operation: Uuid, master: &MasterKey, provider: &dyn SharedStorageProvider) -> rs::Header {
    rs::Header {
        format: rs::FORMAT.into(),
        operation,
        revision: 7,
        scope_digest: [1; 32],
        native_authority_digest: [2; 32],
        repository: [3; 32],
        provider_identity: rs::provider_binding(provider).unwrap(),
        key_binding: rs::replay_key_binding(master),
        parent: None,
        capture_policy_digest: [4; 32],
        replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
        limits: RetryPolicy::new().limits,
    }
}
fn chunk(bytes: &[u8]) -> ChunkRef {
    ChunkRef {
        hash: format!("blake3:{}", blake3::hash(bytes).to_hex()),
        size: bytes.len() as u64,
    }
}
async fn replay(
    runtime: &Runtime,
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    ordinal: u64,
) -> Result<Vec<u8>> {
    let journal = runtime.journal.lock().unwrap();
    let token = journal.replay_ref(file_id(journal.header().operation, 0), ordinal)?;
    let (cache, mut workers) = rs::ReplayCache::new(&journal, master.clone())?;
    drop(journal);
    let mut worker = workers.pop().unwrap();
    let (decoder, mut transfers) =
        bridge::Decoder::start(cache, runtime, rs::provider_binding(provider)?)?;
    let result = tokio::select! {
        result = worker.read_async(token) => result.map(|bytes| bytes.as_ref().to_vec()),
        result = transfers.serve(provider) => result.and(Err(bad("replay service stopped"))),
        _ = tokio::time::sleep(Duration::from_secs(30)) => Err(bad("replay bridge stalled")),
    };
    let decoded = decoder.finish(result.is_ok());
    let bytes = result?;
    decoded?;
    Ok(bytes)
}

#[tokio::test]
async fn sealed_retry_pack_keeps_offsets_in_order_across_interleaved_files() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("retry-order-{}", Uuid::new_v4()));
    let operation = Uuid::new_v4();
    let master = MasterKey::generate();
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("native"), operation);
    let mut runtime = Runtime::open(
        authority,
        header(operation, &master, &provider),
        BTreeMap::new(),
    )
    .unwrap();
    let mut hashes = [Vec::new(), Vec::new()];
    for ordinal in 0..6 {
        for (index, row) in hashes.iter_mut().enumerate() {
            let bytes = [index as u8, ordinal as u8];
            let reference = chunk(&bytes);
            row.push(reference.hash.clone());
            runtime.capture(index, ordinal, reference, &bytes).unwrap();
        }
    }
    runtime.seal_pack(&master).await.unwrap();
    let actual = runtime
        .owner
        .lock()
        .unwrap()
        .checkpoint
        .sealed
        .values()
        .next()
        .unwrap()
        .entries
        .iter()
        .map(|entry| entry.chunk_hash.clone())
        .collect::<Vec<_>>();
    if actual[0] != hashes[0][0] {
        hashes.reverse();
    }
    assert_eq!(actual, hashes.concat());
    drop(runtime);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn retry_unix_local_upload_durable_transition_restart_and_verified_remote_replay() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("retry-unix-{}", Uuid::new_v4()));
    let operation = Uuid::new_v4();
    let master = MasterKey::generate();
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("native"), operation);
    let header = header(operation, &master, &provider);
    let mut runtime = Runtime::open(authority.clone(), header.clone(), BTreeMap::new()).unwrap();
    let bytes = b"synthetic original captured bytes";
    runtime.capture(0, 0, chunk(bytes), bytes).unwrap();
    runtime.capture(1, 0, chunk(bytes), bytes).unwrap();
    assert_eq!(runtime.aliases.len(), 1);
    assert_eq!(runtime.aliases.values().next().unwrap().len(), 2);
    assert_eq!(
        replay(&runtime, &provider, &master, 0).await.unwrap(),
        bytes
    );
    runtime.flush_pack(&provider, &master).await.unwrap();
    assert!(runtime.aliases.is_empty());
    assert_eq!(runtime.sealed_bytes, 0);
    assert!(runtime.local_tokens().unwrap().is_empty());
    assert!(runtime
        .owner
        .lock()
        .unwrap()
        .checkpoint
        .inventory
        .values()
        .filter(|a| a.kind == 1 || a.kind == 2)
        .all(|a| a.retired));
    let pack = runtime.owner.lock().unwrap().checkpoint.uploads[0]
        .pack
        .clone();
    drop(runtime);
    let runtime = Runtime::open(authority.clone(), header, BTreeMap::new()).unwrap();
    assert_eq!(
        replay(&runtime, &provider, &master, 0).await.unwrap(),
        bytes
    );
    let remote = root.join("remote").join(pack_key(&pack.pack_id));
    let mut damaged = std::fs::read(&remote).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    std::fs::write(remote, damaged).unwrap();
    assert!(replay(&runtime, &provider, &master, 0).await.is_err());
    drop(runtime);
    drop(authority);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn retry_unix_authenticated_parent_retains_zero_plaintext_and_rejects_wrong_entry() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("retry-unix-parent-{}", Uuid::new_v4()));
    let operation = Uuid::new_v4();
    let master = MasterKey::generate();
    let provider = LocalStorage::new(root.join("remote"));
    let bytes = b"already in authenticated parent";
    let packs = noland_pack::pack_chunks(
        &root.join("seed"),
        &master,
        [(chunk(bytes).hash.clone(), bytes.to_vec())],
        |_| false,
    )
    .unwrap();
    let pack = &packs[0];
    provider
        .upload_immutable(
            &pack.path,
            &noland_storage::RemoteKey::new(pack_key(&pack.pack_id)),
        )
        .await
        .unwrap();
    let mut header = header(operation, &master, &provider);
    header.parent = Some(rs::ParentBinding {
        bundle: Uuid::new_v4(),
        commit: Uuid::new_v4(),
        manifest_digest: [5; 32],
        index_digest: [6; 32],
    });
    let reference = rs::PackReference {
        repository: header.repository,
        entry: pack.entries[0].clone().into(),
        ciphertext: rs::CiphertextIdentity {
            bytes: pack.bytes,
            blake3: None,
        },
    };
    let authority = TestAuthority::new(&root.join("native"), operation);
    let mut runtime = Runtime::open(
        authority.clone(),
        header,
        BTreeMap::from([(chunk(bytes).hash, reference)]),
    )
    .unwrap();
    runtime.capture(0, 0, chunk(bytes), bytes).unwrap();
    assert!(!runtime
        .owner
        .lock()
        .unwrap()
        .checkpoint
        .inventory
        .values()
        .any(|a| a.kind == 1));
    assert_eq!(
        replay(&runtime, &provider, &master, 0).await.unwrap(),
        bytes
    );
    let mut forged = runtime
        .journal
        .lock()
        .unwrap()
        .replay_ref(file_id(operation, 0), 0)
        .unwrap()
        .reference()
        .clone();
    if let rs::Backing::ParentPack { pack, .. } = &mut forged.backing {
        pack.entry.nonce[0] ^= 1;
    }
    assert!(rs::BackingAuthority::verify(
        runtime.authority.as_ref(),
        runtime.journal.lock().unwrap().header(),
        &forged
    )
    .is_err());
    drop(runtime);
    drop(authority);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn retry_unix_real_capture_dispatch_completed_receipts_do_not_reopen_sources() {
    let (root, agent, master, operation, mut prepared) = super::super::super::tests::fixture(3);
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
            hashing: 1,
            packing: 1,
        },
    )
    .unwrap();
    state.freeze_retry_storage().unwrap();
    prepared.capture = Some(state);
    let frozen = serde_json::to_vec(&prepared).unwrap();
    let paths = prepared
        .capture
        .as_ref()
        .unwrap()
        .jobs
        .iter()
        .map(|(j, _)| j.source.clone())
        .collect::<Vec<_>>();
    let authority = TestAuthority::new(&root.join("native-retry"), operation);
    agent
        .native_bindings
        .lock()
        .retry
        .insert(operation, authority.clone());
    let provider = LocalStorage::new(root.join("remote"));
    super::super::super::run(
        &agent,
        &provider,
        &master,
        operation,
        &mut prepared,
        preparation::Budget {
            hashing: 1,
            packing: 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(prepared.manifest.files.len(), 3);
    for file in &prepared.manifest.files {
        let mut restored = Vec::new();
        for chunk in &file.chunks {
            let entry = prepared
                .pack_index
                .iter()
                .find(|e| e.chunk_hash == chunk.hash)
                .unwrap();
            restored.extend(
                noland_pack::extract_chunk(
                    &root.join("remote").join(pack_key(&entry.pack_id)),
                    entry,
                    &master,
                )
                .unwrap(),
            );
        }
        assert_eq!(
            file.file_hash,
            format!("blake3:{}", blake3::hash(&restored).to_hex())
        );
    }
    for path in paths {
        std::fs::remove_file(path).unwrap();
    }
    let mut retry: PreparedBackup = serde_json::from_slice(&frozen).unwrap();
    super::super::super::run(
        &agent,
        &provider,
        &master,
        operation,
        &mut retry,
        preparation::Budget {
            hashing: 1,
            packing: 1,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_vec(&retry.manifest.files).unwrap(),
        serde_json::to_vec(&prepared.manifest.files).unwrap()
    );
    assert_eq!(
        agent
            .db
            .get_operation_progress(operation)
            .unwrap()
            .unwrap()
            .detail_json["retry_storage"]["fresh_source_bytes"],
        0
    );
    let record = agent.db.get_operation(operation).unwrap().unwrap();
    let committed = finish_prepared_backup(
        &agent,
        &provider,
        &master,
        record,
        retry,
        Instant::now(),
        0,
        Preparation::Resumed,
        BackupPerformanceMode::Automatic,
        None,
    )
    .await
    .unwrap();
    let downloaded = read_committed_manifest(
        &provider,
        &master,
        &committed.app.app_id,
        committed.bundle_id,
    )
    .await
    .unwrap();
    let index = read_pack_index(
        &provider,
        &master,
        &committed.app.app_id,
        committed.bundle_id,
    )
    .await
    .unwrap();
    for file in &downloaded.files {
        let mut restored = Vec::new();
        for chunk in &file.chunks {
            let entry = index
                .iter()
                .find(|entry| entry.chunk_hash == chunk.hash)
                .unwrap();
            restored.extend(
                noland_pack::extract_chunk(
                    &root.join("remote").join(pack_key(&entry.pack_id)),
                    entry,
                    &master,
                )
                .unwrap(),
            );
        }
        assert_eq!(
            file.file_hash,
            format!("blake3:{}", blake3::hash(&restored).to_hex())
        );
    }
    assert_eq!(
        serde_json::to_vec(&downloaded.files).unwrap(),
        serde_json::to_vec(&prepared.manifest.files).unwrap()
    );
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn retry_unix_failed_append_intent_checkpoint_does_not_write_journal_bytes() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("retry-unix-fault-{}", Uuid::new_v4()));
    let operation = Uuid::new_v4();
    let master = MasterKey::generate();
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("native"), operation);
    let header = header(operation, &master, &provider);
    let mut runtime = Runtime::open(authority.clone(), header.clone(), BTreeMap::new()).unwrap();
    let bytes = b"retain original";
    runtime.capture(0, 0, chunk(bytes), bytes).unwrap();
    let before = authority.load().unwrap().unwrap();
    let journal_len = runtime.io.lock().unwrap().held.len().unwrap();
    authority.fail.store(true, Ordering::Release);
    // A repeated local object needs no new payload CAS. The next failing
    // store is the intent, so append must not touch the journal.
    assert!(runtime.capture(0, 1, chunk(bytes), bytes).is_err());
    assert_eq!(runtime.io.lock().unwrap().held.len().unwrap(), journal_len);
    assert!(runtime.journal.lock().unwrap().is_poisoned());
    assert_eq!(authority.load().unwrap().unwrap(), before);
    assert!(runtime.budget.usage().charged > 0);
    drop(runtime);
    authority.fail.store(false, Ordering::Release);
    let mut resumed = Runtime::open(authority.clone(), header, BTreeMap::new()).unwrap();
    assert_eq!(resumed.journal.lock().unwrap().reference_count(), 1);
    resumed.capture(0, 1, chunk(bytes), bytes).unwrap();
    assert_eq!(resumed.journal.lock().unwrap().reference_count(), 2);
    drop(resumed);
    drop(authority);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn retry_unix_held_handles_reject_hardlinks_symlinks_and_root_replacement() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("retry-unix-handles-{}", Uuid::new_v4()));
    let private = PrivateRoot::create(&root.join("data")).unwrap();
    let mut held = Held::create(private.clone(), "payload").unwrap();
    held.write_all(b"original").unwrap();
    held.sync().unwrap();
    std::fs::hard_link(private.path().join("payload"), private.path().join("alias")).unwrap();
    assert!(held.verify().is_err());
    std::fs::remove_file(private.path().join("alias")).unwrap();
    std::fs::rename(
        private.path().join("payload"),
        private.path().join("original"),
    )
    .unwrap();
    std::os::unix::fs::symlink("original", private.path().join("payload")).unwrap();
    assert!(held.verify().is_err());
    assert!(held.release().is_err());
    assert!(private.path().join("original").exists());
    std::fs::rename(private.path(), root.join("moved")).unwrap();
    let replacement = PrivateRoot::create(&root.join("data")).unwrap();
    assert!(private.check().is_err());
    assert!(held.verify().is_err());
    drop(replacement);
    drop(held);
    drop(private);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn retry_unix_remote_prefix_reconstructs_fastcdc_and_reads_only_live_suffix() {
    let (root, agent, master, operation, mut prepared) = super::super::super::tests::fixture(1);
    let mut job = prepared.capture.take().unwrap().jobs.remove(0).0;
    job.native_direct = true;
    let bytes = vec![19u8; 9 << 20];
    std::fs::write(&job.source, &bytes).unwrap();
    let mut input = open_regular_nofollow(&job.source).unwrap();
    let mut first = None;
    let expected = ChunkFileReader::default()
        .chunk_open_file(&mut input, |chunk, bytes| {
            if first.is_none() {
                first = Some((chunk.clone(), bytes.to_vec()));
            }
            Ok(())
        })
        .unwrap();
    let (prefix, payload) = first.unwrap();
    assert!(prefix.size < expected.size);
    let mut state = State::new_streaming(
        vec![job],
        None,
        preparation::Budget {
            hashing: 1,
            packing: 1,
        },
    )
    .unwrap();
    state.freeze_retry_storage().unwrap();
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("native-prefix"), operation);
    let mut runtime = Runtime::open(
        authority.clone(),
        header(operation, &master, &provider),
        BTreeMap::new(),
    )
    .unwrap();
    runtime.capture(0, 0, prefix.clone(), &payload).unwrap();
    runtime.flush_pack(&provider, &master).await.unwrap();
    drop(payload);
    let (cache, mut workers) = {
        let journal = runtime.journal.lock().unwrap();
        rs::ReplayCache::new(&journal, master.clone()).unwrap()
    };
    let counters = Arc::new(Counters::default());
    state.elastic = true;
    let state = Arc::new(state);
    let (worker, receiver) = producer(
        state.clone(),
        &runtime,
        vec![workers.pop().unwrap()],
        counters.clone(),
    )
    .unwrap();
    let (decoder, mut transfers) =
        bridge::Decoder::start(cache, &runtime, rs::provider_binding(&provider).unwrap()).unwrap();
    {
        let service = transfers.serve(&provider);
        tokio::pin!(service);
        let capture = consume(
            &mut runtime,
            receiver,
            &provider,
            &master,
            &agent,
            operation,
            &state,
            &mut prepared,
        );
        tokio::pin!(capture);
        tokio::select! { result = &mut capture => result.unwrap(), _ = &mut service => panic!("replay stopped"),
        _ = tokio::time::sleep(Duration::from_secs(30)) => panic!("prefix replay stalled") }
    }
    let replay = decoder.finish(true).unwrap();
    drop(worker);
    assert_eq!(
        counters.read_bytes.load(Ordering::Relaxed),
        expected.size - prefix.size
    );
    assert_eq!(prepared.manifest.files[0].file_hash, expected.file_hash);
    assert_eq!(
        serde_json::to_vec(&prepared.manifest.files[0].chunks).unwrap(),
        serde_json::to_vec(&expected.chunks).unwrap()
    );
    assert!(replay.replay_remote_bytes > 0);
    drop(runtime);
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn retry_unix_aggregate_disk_admission_rejects_payload_before_creation() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("retry-unix-disk-{}", Uuid::new_v4()));
    let operation = Uuid::new_v4();
    let master = MasterKey::generate();
    let provider = LocalStorage::new(root.join("remote"));
    let authority = TestAuthority::new(&root.join("native"), operation);
    let mut header = header(operation, &master, &provider);
    // Includes the protected 1 MiB cache lane as well as native metadata.
    header.limits.disk_bytes =
        (82 << 20) + files::journal_allocation(0).unwrap() - files::allocation(0).unwrap();
    header.limits.cache_bytes = 1 << 20;
    let mut runtime = Runtime::open(authority.clone(), header, BTreeMap::new()).unwrap();
    let before = authority.data.names().unwrap();
    let payload = vec![9; 2 << 20];
    assert!(runtime.capture(0, 0, chunk(&payload), &payload).is_err());
    assert_eq!(authority.data.names().unwrap(), before);
    assert_eq!(runtime.journal.lock().unwrap().reference_count(), 0);
    drop(runtime);
    drop(authority);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn retry_unix_version_dispatch_does_not_upgrade_legacy_or_accept_unknown_formats() {
    let (root, agent, _master, _operation, prepared) = super::super::super::tests::fixture(1);
    let mut value = serde_json::to_value(prepared.capture.unwrap()).unwrap();
    assert!(value.get("retry_storage").is_none());
    let old: State = serde_json::from_value(value.clone()).unwrap();
    assert!(old.retry_storage.is_none());
    value["retry_storage"] =
        serde_json::json!({"format":"unknown", "limits":RetryPolicy::new().limits});
    assert!(serde_json::from_value::<State>(value)
        .unwrap()
        .validate()
        .is_err());
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}
