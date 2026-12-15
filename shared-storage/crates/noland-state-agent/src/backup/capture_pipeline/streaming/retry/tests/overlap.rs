// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use noland_storage::{
    DownloadObserver, DownloadStreamConsumer, Health, ImmutableUpload, ImmutableUploadCompletion,
    ImmutableUploadObserver, ProviderRootIdentity, RemoteEntry, RemoteKey, RemoteMeta,
    TransferTuning,
};

struct Gate {
    inner: LocalStorage,
    calls: AtomicUsize,
    active: Arc<AtomicUsize>,
    peak: AtomicUsize,
    started: tokio::sync::Notify,
    release: tokio::sync::Semaphore,
    underreport: bool,
    reject_upload: bool,
    fail_after_finish: bool,
    omit_restart: bool,
    downloads: AtomicUsize,
    bulk_bytes: u64,
    groups: Option<Arc<GroupGate>>,
}
impl Gate {
    fn new(root: PathBuf) -> Self {
        Self {
            inner: LocalStorage::new(root),
            calls: AtomicUsize::new(0),
            active: Arc::new(AtomicUsize::new(0)),
            peak: AtomicUsize::new(0),
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Semaphore::new(0),
            underreport: false,
            reject_upload: false,
            fail_after_finish: false,
            omit_restart: false,
            downloads: AtomicUsize::new(0),
            bulk_bytes: 20 << 20,
            groups: None,
        }
    }
}
// Deliberately exercise a provider permitted to omit its initial restart callback.
struct NoRestart<'a>(&'a dyn DownloadStreamConsumer);
#[async_trait::async_trait]
impl DownloadStreamConsumer for NoRestart<'_> {
    async fn restart(&self) -> Result<()> {
        Ok(())
    }
    async fn write(&self, bytes: &[u8]) -> Result<()> {
        self.0.write(bytes).await
    }
    async fn finish(&self) -> Result<()> {
        self.0.finish().await
    }
}
struct Active(Arc<AtomicUsize>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl SharedStorageProvider for Gate {
    async fn health_check(&self) -> Result<Health> {
        self.inner.health_check().await
    }
    async fn ensure_root(&self) -> Result<()> {
        self.inner.ensure_root().await
    }
    async fn stat(&self, key: &RemoteKey) -> Result<Option<RemoteMeta>> {
        let mut meta = self.inner.stat(key).await?;
        if self.underreport {
            if let Some(meta) = &mut meta {
                meta.size = meta.size.saturating_sub(1);
            }
        }
        Ok(meta)
    }
    async fn download(&self, key: &RemoteKey, path: &Path) -> Result<()> {
        self.inner.download(key, path).await
    }
    async fn list_prefix(&self, key: &RemoteKey) -> Result<Vec<RemoteEntry>> {
        self.inner.list_prefix(key).await
    }
    async fn put_small_versioned(
        &self,
        bytes: bytes::Bytes,
        key: &RemoteKey,
    ) -> Result<RemoteMeta> {
        self.inner.put_small_versioned(bytes, key).await
    }
    fn storage_identity(&self) -> Option<ProviderRootIdentity> {
        self.inner.storage_identity()
    }
    fn supports_targeted_uploads(&self) -> bool {
        true
    }
    fn supports_streaming_downloads(&self) -> bool {
        true
    }
    async fn download_stream_observed(
        &self,
        key: &RemoteKey,
        path: &Path,
        sink: &dyn DownloadStreamConsumer,
        observer: Option<&dyn DownloadObserver>,
    ) -> Result<()> {
        self.downloads.fetch_add(1, Ordering::SeqCst);
        if self.omit_restart {
            self.inner
                .download_stream_observed(key, path, &NoRestart(sink), observer)
                .await?;
        } else {
            self.inner
                .download_stream_observed(key, path, sink, observer)
                .await?;
        }
        if self.fail_after_finish {
            return Err(bad("synthetic failure after consumer finish"));
        }
        Ok(())
    }
    fn supports_parallel_upload_groups(&self) -> bool {
        self.groups.is_some()
    }
    async fn upload_immutable_bulk_observed(
        &self,
        uploads: &[ImmutableUpload],
        observer: Option<&(dyn ImmutableUploadObserver + '_)>,
    ) -> Result<Vec<RemoteMeta>> {
        self.groups
            .as_ref()
            .ok_or_else(|| bad("unexpected grouped fixture call"))?
            .send(
                &self.inner,
                uploads,
                observer.ok_or_else(|| bad("fixture missing observer"))?,
            )
            .await
    }
    fn transfer_tuning(&self) -> TransferTuning {
        let slots = if self.groups.is_some() { 4 } else { 2 };
        TransferTuning {
            max_parallel_uploads: slots,
            max_bulk_files: slots,
            max_bulk_bytes: self.bulk_bytes,
            max_attempts: 1,
            ..Default::default()
        }
    }
    async fn upload_immutable(&self, path: &Path, key: &RemoteKey) -> Result<RemoteMeta> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        let _active = Active(self.active.clone());
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.reject_upload {
            return Err(bad("synthetic immutable upload rejection"));
        }
        if call == 0 {
            self.started.notify_one();
            self.release
                .acquire()
                .await
                .map_err(|_| bad("fixture upload gate closed"))?
                .forget();
        }
        self.inner.upload_immutable(path, key).await
    }
}
#[tokio::test]
async fn retry_unix_forged_sqlite_completion_cannot_authorize_missing_pack() -> Result<()> {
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
    let mut provider = Gate::new(root.join("remote"));
    provider.reject_upload = true;
    let authority = TestAuthority::new(&root.join("native-forged-db"), operation);
    let mut runtime = Runtime::open(
        authority.clone(),
        header(operation, &master, &provider),
        BTreeMap::new(),
    )?;
    let payload = b"retain this exact owned payload until real immutable completion";
    runtime.capture(0, 0, chunk(payload), payload)?;
    runtime.seal_pack(&master).await?;
    let (id, pack) = runtime
        .owner
        .lock()
        .unwrap()
        .checkpoint
        .sealed
        .iter()
        .next()
        .map(|(id, pack)| (*id, pack.clone()))
        .unwrap();
    let key = RemoteKey::new(pack_key(&pack.pack_id));
    assert!(provider.stat(&key).await?.is_none());
    agent.db.start_sync_journal_item(
        operation,
        key.as_str(),
        noland_state_core::ContentObjectKind::Pack,
        noland_state_core::SyncDirection::Upload,
        Some(&pack.path.to_string_lossy()),
        Some(key.as_str()),
        Some(pack.bytes),
    )?;
    agent
        .db
        .complete_sync_journal_item(operation, key.as_str(), pack.bytes)?;
    assert!(agent.db.sync_journal_completed(operation, key.as_str())?);
    // Witness the shared helper's shortcut so this fixture cannot accidentally
    // seed an irrelevant DB key or miss a change in shared skip semantics.
    noland_storage::PackUploadSession::new(&provider, Some(&agent.db), Some(operation))
        .upload(&[(pack.pack_id.clone(), pack.path.clone())])
        .await?;
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);

    let (send, receive) = tokio::sync::mpsc::channel(1);
    send.send(Message::Finished(Ok(()))).await.unwrap();
    drop(send);
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        consume(
            &mut runtime,
            receive,
            &provider,
            &master,
            &agent,
            operation,
            &state,
            &mut prepared,
        ),
    )
    .await
    .expect("forged-bit transfer stalled");
    assert!(result.is_err());
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert!(provider.stat(&key).await?.is_none());
    let checkpoint: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
    assert!(checkpoint.uploads.is_empty());
    assert!(checkpoint.sealed.contains_key(&id));
    assert_eq!(runtime.local_tokens()?.len(), 1);
    for artifact in checkpoint
        .inventory
        .values()
        .filter(|a| a.kind == 1 || a.kind == 2)
    {
        assert!(!artifact.retired);
        assert!(authority.data.path().join(&artifact.name).exists());
    }
    // The same native sealed plan can subsequently upload despite the forged
    // projection. Only that real completion permits the transition and release.
    provider.reject_upload = false;
    let (send, receive) = tokio::sync::mpsc::channel(1);
    send.send(Message::Finished(Ok(()))).await.unwrap();
    drop(send);
    tokio::time::timeout(
        Duration::from_secs(10),
        consume(
            &mut runtime,
            receive,
            &provider,
            &master,
            &agent,
            operation,
            &state,
            &mut prepared,
        ),
    )
    .await
    .expect("real transfer stalled")?;
    assert_eq!(provider.calls.load(Ordering::SeqCst), 2);
    assert_eq!(provider.stat(&key).await?.unwrap().size, pack.bytes);
    let checkpoint: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
    assert_eq!(checkpoint.uploads.len(), 1);
    assert_eq!(checkpoint.uploads[0].plan, id);
    assert!(runtime.local_tokens()?.is_empty());
    assert!(checkpoint
        .inventory
        .values()
        .filter(|a| a.kind == 1 || a.kind == 2)
        .all(|a| a.retired));
    assert!(agent.db.sync_journal_completed(operation, key.as_str())?);
    drop(runtime);
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

fn fixture() -> (
    PathBuf,
    StateAgent,
    MasterKey,
    Uuid,
    PreparedBackup,
    Arc<TestAuthority>,
    Gate,
) {
    let (root, agent, master, operation, mut prepared) =
        super::super::super::super::tests::fixture(3);
    let jobs = prepared
        .capture
        .take()
        .unwrap()
        .jobs
        .into_iter()
        .enumerate()
        .map(|(index, (mut job, _))| {
            job.native_direct = true;
            std::fs::write(&job.source, vec![index as u8 + 19; 9 << 20]).unwrap();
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
    let authority = TestAuthority::new(&root.join("native-overlap"), operation);
    agent
        .native_bindings
        .lock()
        .retry
        .insert(operation, authority.clone());
    let provider = Gate::new(root.join("remote"));
    (
        root, agent, master, operation, prepared, authority, provider,
    )
}

#[tokio::test]
async fn retry_unix_capture_advances_and_refills_while_first_upload_is_held() -> Result<()> {
    let (root, agent, master, operation, mut prepared, authority, provider) = fixture();
    let result = {
        let run = super::super::super::super::run(
            &agent,
            &provider,
            &master,
            operation,
            &mut prepared,
            preparation::Budget {
                hashing: 1,
                packing: 1,
            },
        );
        tokio::pin!(run);
        let observed = async {
            provider.started.notified().await;
            loop {
                let saved: Checkpoint = serde_json::from_slice(
                    &authority
                        .load()?
                        .ok_or_else(|| bad("fixture checkpoint missing"))?,
                )?;
                // More than the first file, and another immutable upload has
                // completed while the first is still held. Not a timing claim.
                if saved.tails.get(&2).is_some_and(|(_, bytes)| *bytes > 0)
                    && !saved.uploads.is_empty()
                {
                    if saved.sealed.is_empty() {
                        return Err(bad("held upload lost its durable sealed plan"));
                    }
                    let progress = agent.db.get_operation_progress(operation)?.unwrap();
                    let detail = &progress.detail_json["retry_storage"];
                    // Require a periodic, pre-completion sample while the actual
                    // provider gate is still held; a final-only emitter cannot pass.
                    if detail["inflight_uploads"].as_u64().unwrap_or(0) == 0
                        || detail["fresh_source_bytes"].as_u64().unwrap_or(0) == 0
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                    assert_eq!(detail["capture_complete"], false);
                    assert_eq!(
                        detail["disk_limit_bytes"],
                        RetryPolicy::new().limits.disk_bytes
                    );
                    // An active capture can make progress while another upload
                    // is held; that sample correctly has no waiting reason.
                    assert!(detail
                        .get("waiting_on")
                        .is_some_and(|reason| reason.is_null() || reason.is_string()));
                    provider.release.add_permits(1);
                    return Ok::<(), StateError>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::pin!(observed);
        tokio::select! {
            result = &mut run => Err(bad(&format!("capture ended before overlap proof: {}", result.is_ok()))),
            proof = &mut observed => { proof?; tokio::time::timeout(Duration::from_secs(30), &mut run).await.map_err(|_| bad("capture did not drain"))? },
            _ = tokio::time::sleep(Duration::from_secs(30)) => Err(bad("no capture/upload overlap observed")),
        }
    };
    assert_eq!(provider.active.load(Ordering::SeqCst), 0);
    result.unwrap();
    assert_eq!(provider.peak.load(Ordering::SeqCst), 2);
    assert!(provider.calls.load(Ordering::SeqCst) > 2);
    let progress = agent.db.get_operation_progress(operation).unwrap().unwrap();
    let detail = &progress.detail_json["retry_storage"];
    assert!(detail["chunks_during_upload"].as_u64().unwrap() > 0);
    assert_eq!(detail["peak_uploads"], 2);
    assert_eq!(detail["pack_target_requested"], constants::PACK_TARGET);
    assert!(detail["pack_target_admitted"].as_u64().unwrap() < constants::PACK_TARGET);
    assert!(detail["retained_disk_peak"].as_u64().unwrap() <= RetryPolicy::new().limits.disk_bytes);
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
    Ok(())
}

#[tokio::test]
async fn retry_unix_dropping_operation_joins_workers_and_retains_held_upload_inputs() {
    let (root, agent, master, operation, mut prepared, authority, provider) = fixture();
    {
        let run = super::super::super::super::run(
            &agent,
            &provider,
            &master,
            operation,
            &mut prepared,
            preparation::Budget {
                hashing: 1,
                packing: 1,
            },
        );
        tokio::pin!(run);
        tokio::select! {
            _ = provider.started.notified() => {},
            result = &mut run => panic!("capture ended before held transfer: {}", result.is_ok()),
            _ = tokio::time::sleep(Duration::from_secs(30)) => panic!("upload was not scheduled"),
        }
        // Dropping, not an explicit success path, must close decoder/source
        // bridges before their joins and cancel all borrowed provider futures.
    }
    assert_eq!(provider.active.load(Ordering::SeqCst), 0);
    let checkpoint: Checkpoint =
        serde_json::from_slice(&authority.load().unwrap().unwrap()).unwrap();
    assert!(!checkpoint.sealed.is_empty());
    assert!(checkpoint
        .inventory
        .values()
        .any(|a| a.kind == 1 && !a.retired));
    for artifact in checkpoint
        .inventory
        .values()
        .filter(|a| !a.retired && a.identity.is_some())
    {
        assert!(authority.data.path().join(&artifact.name).exists());
    }
    assert!(checkpoint.uploads.is_empty());
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn retry_unix_bridge_rejects_underreported_extent_and_failure_after_finish() {
    for (underreport, omit_restart) in [(true, false), (false, false), (false, true)] {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("retry-bridge-{}", Uuid::new_v4()));
        let operation = Uuid::new_v4();
        let master = MasterKey::generate();
        let mut provider = Gate::new(root.join("remote"));
        provider.release.add_permits(1);
        let authority = TestAuthority::new(&root.join("native"), operation);
        let mut runtime = Runtime::open(
            authority.clone(),
            header(operation, &master, &provider),
            BTreeMap::new(),
        )
        .unwrap();
        let bytes = b"never expose bytes from a failed provider completion";
        runtime.capture(0, 0, chunk(bytes), bytes).unwrap();
        runtime.flush_pack(&provider, &master).await.unwrap();
        let expected = runtime.owner.lock().unwrap().checkpoint.uploads[0]
            .pack
            .bytes;
        provider.underreport = underreport;
        provider.omit_restart = omit_restart;
        provider.fail_after_finish = !underreport;
        assert!(replay(&runtime, &provider, &master, 0).await.is_err());
        assert_eq!(
            provider.downloads.load(Ordering::SeqCst),
            usize::from(!underreport)
        );
        assert_eq!(
            runtime.owner.lock().unwrap().checkpoint.remote_reserved,
            if underreport {
                0
            } else if omit_restart {
                expected
            } else {
                2 * expected
            }
        );
        drop(runtime);
        drop(authority);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn retry_unix_source_pack_target_is_frozen_without_reinterpreting_initial_v4() {
    let current = RetryPolicy::new();
    assert_eq!(current.pack_target, constants::PACK_TARGET);
    let mut old = serde_json::to_value(&current).unwrap();
    old.as_object_mut().unwrap().remove("pack_target");
    let old: RetryPolicy = serde_json::from_value(old).unwrap();
    assert_eq!(old.pack_target, 32 << 20);
    old.validate().unwrap();
}

#[derive(Default)]
struct CodecGate {
    entered: Mutex<Vec<Uuid>>,
    released: Mutex<HashSet<Uuid>>,
    changed: tokio::sync::Notify,
    exited: AtomicUsize,
}
impl CodecGate {
    fn hook(&self, id: Uuid, stop: &AtomicBool) -> Result<()> {
        self.entered.lock().unwrap().push(id);
        self.changed.notify_one();
        loop {
            if stop.load(Ordering::Acquire) {
                self.exited.fetch_add(1, Ordering::SeqCst);
                return Err(cancellation_error());
            }
            if self.released.lock().unwrap().contains(&id) {
                self.exited.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            std::thread::park_timeout(Duration::from_millis(5));
        }
    }
    async fn wait_for(&self, count: usize) -> Vec<Uuid> {
        loop {
            let ids = self.entered.lock().unwrap().clone();
            if ids.len() >= count {
                return ids;
            }
            self.changed.notified().await;
        }
    }
    fn release(&self, id: Uuid) {
        self.released.lock().unwrap().insert(id);
    }
}

async fn submit_chunk(
    send: &tokio::sync::mpsc::Sender<Message>,
    ordinal: u64,
    payload: [u8; 80],
) -> Result<std::sync::mpsc::Receiver<Result<()>>> {
    submit_chunk_at(send, 0, ordinal, payload).await
}

async fn submit_chunk_at(
    send: &tokio::sync::mpsc::Sender<Message>,
    index: usize,
    ordinal: u64,
    payload: [u8; 80],
) -> Result<std::sync::mpsc::Receiver<Result<()>>> {
    let (reply, answer) = std::sync::mpsc::sync_channel(1);
    send.send(Message::Chunk {
        index,
        ordinal,
        chunk: chunk(&payload),
        payload: payload.to_vec(),
        reply,
    })
    .await
    .map_err(|_| bad("test capture receiver closed"))?;
    Ok(answer)
}

async fn ack(answer: std::sync::mpsc::Receiver<Result<()>>) -> Result<()> {
    loop {
        match answer.try_recv() {
            Ok(result) => return result,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err(bad("capture ack dropped"))
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }
}

async fn parallel_codec_fixture(cancel: bool) -> Result<()> {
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
    let mut state = State::new_streaming(
        jobs,
        None,
        preparation::Budget {
            hashing: 1,
            packing: 3,
        },
    )?;
    state.freeze_retry_storage()?;
    let mut provider = Gate::new(root.join("parallel-remote"));
    let pack_bound = PACK_HEADER_BYTES + CHUNK_RECORD_BYTES + 80;
    // Two full plaintext bounds fit, three do not. All three codec slots
    // could run and the pack-count window has four credits.
    provider.bulk_bytes = 3 * pack_bound - 1;
    let authority = TestAuthority::new(&root.join("native-parallel"), operation);
    let mut runtime = Runtime::open(
        authority.clone(),
        header(operation, &master, &provider),
        BTreeMap::new(),
    )?;
    runtime.update_diagnostics(|s| s.codec_limit = 3)?;
    let journal = runtime.journal.clone();
    let live = runtime.live.clone();
    let budget = runtime.budget.clone();
    let gates = Arc::new(CodecGate::default());
    let hook = gates.clone();
    runtime.codec_hook = Some(Arc::new(move |id, stop| hook.hook(id, stop)));
    let (send, receive) = tokio::sync::mpsc::channel(1);
    {
        let work = consume(
            &mut runtime,
            receive,
            &provider,
            &master,
            &agent,
            operation,
            &state,
            &mut prepared,
        );
        tokio::pin!(work);
        let observe = async {
            ack(submit_chunk(&send, 0, [1; 80]).await?).await?;
            let first = gates.wait_for(1).await[0];
            ack(submit_chunk(&send, 1, [2; 80]).await?).await?;
            let second = gates.wait_for(2).await[1];
            assert_ne!(first, second);
            // Capture also advances while both codecs are held. The duplicate
            // of B arrives after that plan froze; it must transition with B.
            ack(submit_chunk(&send, 2, [3; 80]).await?).await?;
            ack(submit_chunk(&send, 3, [2; 80]).await?).await?;
            let fourth = submit_chunk(&send, 4, [4; 80]).await?;
            loop {
                let blocked = {
                    let s = live.schedule.lock().unwrap();
                    s.resource_waiting
                        && s.waiting_on == Some("pack_capacity")
                        && s.queued_messages == 1
                };
                if blocked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(live.counters.active_codecs.load(Ordering::SeqCst), 2);
            assert_eq!(gates.entered.lock().unwrap().len(), 2);
            assert!(matches!(
                fourth.try_recv(),
                Err(std::sync::mpsc::TryRecvError::Empty)
            ));
            let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
            assert_eq!(saved.tails[&0], (4, 320));
            assert!(saved.sealed.is_empty());
            let expected = files::allocation(pack_bound)?;
            for id in [first, second] {
                assert_eq!(saved.inventory[&id].bound, expected);
                assert!(saved.inventory[&id].identity.is_none());
            }
            assert!(budget.usage().reserved_unwritten >= 2 * expected);
            if cancel {
                return Ok(());
            }

            gates.release(second);
            provider.started.notified().await;
            let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
            assert!(saved.sealed.contains_key(&second));
            assert!(saved.uploads.is_empty());
            assert!(saved
                .inventory
                .values()
                .filter(|a| a.kind == 1)
                .all(|a| !a.retired));
            provider.release.add_permits(1);
            loop {
                let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
                if saved.uploads.iter().any(|u| u.plan == second) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let journal = journal.lock().unwrap();
            let read = |ordinal| journal.replay_ref(file_id(operation, 0), ordinal);
            assert!(read(0)?.reference().backing.local().is_some());
            for ordinal in [1, 3] {
                assert!(matches!(&read(ordinal)?.reference().backing,
                    rs::Backing::UploadedPack { pack_plan, .. } if *pack_plan == second));
            }
            drop(journal);
            assert_eq!(gates.exited.load(Ordering::SeqCst), 1);
            gates.release(first);
            // Allow current and subsequent jobs to run; cancel tests instead
            // drop the operation while both original jobs remain held.
            let ids = gates.wait_for(3).await;
            gates.release(ids[2]);
            ack(fourth).await?;
            let ids = gates.wait_for(4).await;
            gates.release(ids[3]);
            send.send(Message::Finished(Ok(())))
                .await
                .map_err(|_| bad("test finish rejected"))?;
            Ok::<_, StateError>(())
        };
        tokio::select! {
            result = &mut work => return Err(bad(&format!("consumer ended before codec proof: {result:?}"))),
            result = tokio::time::timeout(Duration::from_secs(20), observe) => {
                result.map_err(|_| bad("parallel codec proof timed out"))??;
                if !cancel {
                    tokio::time::timeout(Duration::from_secs(20), &mut work)
                        .await.map_err(|_| bad("parallel codec drain timed out"))??;
                }
            }
        }
    }
    assert_eq!(live.counters.active_codecs.load(Ordering::SeqCst), 0);
    assert_eq!(provider.active.load(Ordering::SeqCst), 0);
    let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
    if cancel {
        assert_eq!(gates.exited.load(Ordering::SeqCst), 2);
        assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
        assert!(saved.uploads.is_empty());
        assert_eq!(runtime.local_tokens()?.len(), 4);
        assert!(saved
            .inventory
            .values()
            .filter(|a| a.kind == 1)
            .all(|a| !a.retired && authority.data.path().join(&a.name).exists()));
        // These gates stopped both codecs before creating a name. Reopen may
        // retire exactly those absent reservations, not the journaled inputs.
        let unused = saved
            .inventory
            .iter()
            .filter_map(|(&id, artifact)| {
                (artifact.kind == 2 && artifact.identity.is_none()).then_some(id)
            })
            .collect::<Vec<_>>();
        assert_eq!(unused.len(), 2);
        let prior_chunks = runtime
            .local_tokens()?
            .into_iter()
            .map(|token| token.reference().chunk_hash.clone())
            .collect::<Vec<_>>();
        let header = saved.header;
        drop(runtime);
        let reopened = Runtime::open(authority.clone(), header, BTreeMap::new())?;
        let chunks = reopened
            .local_tokens()?
            .into_iter()
            .map(|token| token.reference().chunk_hash.clone())
            .collect::<Vec<_>>();
        assert_eq!(chunks, prior_chunks);
        let now: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
        assert!(unused.iter().all(|id| now.inventory[id].retired));
        assert!(now.sealed.is_empty());
        drop(reopened);
    } else {
        assert_eq!(saved.uploads.len(), 4);
        assert_eq!(gates.exited.load(Ordering::SeqCst), 4);
        assert!(runtime.local_tokens()?.is_empty());
        assert!(saved
            .inventory
            .values()
            .filter(|a| a.kind == 1 || a.kind == 2)
            .all(|a| a.retired));
        drop(runtime);
    }
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn retry_unix_parallel_codecs_backpressure_and_out_of_order_exact_release() -> Result<()> {
    parallel_codec_fixture(false).await
}

#[tokio::test]
async fn retry_unix_cancelling_two_held_codecs_joins_and_retains_inputs() -> Result<()> {
    parallel_codec_fixture(true).await
}

struct GroupGate {
    stage: PathBuf,
    calls: Mutex<Vec<Vec<RemoteKey>>>,
    changed: tokio::sync::Notify,
    after_member: tokio::sync::Semaphore,
    other_group: tokio::sync::Semaphore,
    hold_first: bool,
    hold_second: bool,
    fail_first: bool,
}
struct LinkedMember(ImmutableUpload);
impl Drop for LinkedMember {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0.local);
    }
}
impl GroupGate {
    fn new(
        stage: PathBuf,
        hold_first: bool,
        hold_second: bool,
        fail_first: bool,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(&stage)?;
        Ok(Arc::new(Self {
            stage,
            hold_first,
            hold_second,
            fail_first,
            calls: Mutex::new(Vec::new()),
            changed: tokio::sync::Notify::new(),
            after_member: tokio::sync::Semaphore::new(0),
            other_group: tokio::sync::Semaphore::new(0),
        }))
    }
    async fn wait(&self, n: usize) -> Vec<Vec<RemoteKey>> {
        loop {
            let calls = self.calls.lock().unwrap().clone();
            if calls.len() >= n {
                return calls;
            }
            self.changed.notified().await;
        }
    }
    async fn send(
        &self,
        provider: &LocalStorage,
        uploads: &[ImmutableUpload],
        observer: &dyn ImmutableUploadObserver,
    ) -> Result<Vec<RemoteMeta>> {
        let call = {
            let mut calls = self.calls.lock().unwrap();
            let call = calls.len();
            calls.push(uploads.iter().map(|item| item.key.clone()).collect());
            self.changed.notify_one();
            call
        };
        // Match the native backend's hard-link staging contract, including a
        // different pathname in callbacks and reading the input after a receipt.
        let staged = uploads
            .iter()
            .map(|item| {
                let path = self.stage.join(Uuid::new_v4().to_string());
                std::fs::hard_link(&item.local, &path)?;
                Ok(LinkedMember(ImmutableUpload::new(path, item.key.clone())))
            })
            .collect::<Result<Vec<_>>>()?;
        if call == 1 && self.hold_second {
            self.other_group.acquire().await.unwrap().forget();
        }
        let mut output = Vec::new();
        for (index, link) in staged.iter().enumerate() {
            let meta = provider
                .upload_immutable(&link.0.local, &link.0.key)
                .await?;
            observer.completed(
                std::slice::from_ref(&link.0),
                ImmutableUploadCompletion::Uploaded,
            )?;
            output.push(meta);
            if call == 0 && index == 0 && self.hold_first {
                self.after_member.acquire().await.unwrap().forget();
                assert!(
                    uploads[index].local.is_file(),
                    "provider snapshot retired before group exit"
                );
                if self.fail_first {
                    return Err(bad(
                        "synthetic group failed after its first immutable member",
                    ));
                }
            }
        }
        for (input, result) in uploads.iter().zip(&output) {
            assert_eq!(input.local.metadata()?.len(), result.size);
        }
        Ok(output)
    }
}

async fn seed_group(
    runtime: &mut Runtime,
    master: &MasterKey,
    count: u64,
) -> Result<BTreeMap<Uuid, BuiltPack>> {
    for ordinal in 0..count {
        let payload = [ordinal as u8 + 10; 80];
        runtime.capture(0, ordinal, chunk(&payload), &payload)?;
        runtime.seal_pack(master).await?;
    }
    Ok(runtime.owner.lock().unwrap().checkpoint.sealed.clone())
}

#[tokio::test]
async fn retry_unix_unaccepted_codec_output_is_released_before_reopening_inventory() -> Result<()> {
    let root = std::fs::canonicalize(std::env::temp_dir())?
        .join(format!("retry-unaccepted-codec-{}", Uuid::new_v4()));
    let master = MasterKey::generate();
    let operation = Uuid::new_v4();
    let authority = TestAuthority::new(&root.join("native"), operation);
    let provider = LocalStorage::new(root.join("remote"));
    let binding = header(operation, &master, &provider);
    let mut runtime = Runtime::open(authority.clone(), binding.clone(), BTreeMap::new())?;
    let payload = [17; 80];
    runtime.capture(0, 0, chunk(&payload), &payload)?;
    let plan = runtime.freeze_seal(runtime.pending_pack_bytes())?;
    let mut codecs = codec::Codecs::new(1);
    codecs.submit(&runtime, plan, &master)?;
    let sealed = codecs.next().await?;
    let path = sealed.pack.path.clone();
    assert!(path.is_file());
    assert!(runtime.owner.lock().unwrap().checkpoint.sealed.is_empty());
    drop(sealed); // The capture task ended before durable acceptance.
    drop(codecs);
    assert!(
        !path.exists(),
        "joined codec left an unregistered completed pack"
    );
    drop(runtime);
    let reopened = Runtime::open(authority.clone(), binding, BTreeMap::new())?;
    assert_eq!(reopened.journal.lock().unwrap().reference_count(), 1);
    assert!(reopened.owner.lock().unwrap().checkpoint.sealed.is_empty());
    drop(reopened);
    drop(authority);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn retry_unix_recovery_refills_group_window_before_held_peers_exit() -> Result<()> {
    let root = std::fs::canonicalize(std::env::temp_dir())?
        .join(format!("retry-group-roll-{}", Uuid::new_v4()));
    let master = MasterKey::generate();
    let operation = Uuid::new_v4();
    let authority = TestAuthority::new(&root.join("native"), operation);
    let groups = GroupGate::new(root.join("provider-stage"), true, true, false)?;
    let mut provider = Gate::new(root.join("remote"));
    provider.groups = Some(groups.clone());
    // Four sealed members fit by count when the provider starts; reserve
    // enough bytes for a codec to run concurrently with that full window.
    let header = header(operation, &master, &provider);
    let mut runtime = Runtime::open(authority.clone(), header.clone(), BTreeMap::new())?;
    let sealed = seed_group(&mut runtime, &master, 5).await?;
    let payload = [99; 80];
    runtime.capture(0, 5, chunk(&payload), &payload)?;
    drop(runtime);
    let one = sealed.values().next().unwrap().bytes;
    assert!(sealed.values().all(|p| p.bytes == one));
    // Enough for a codec reservation to coexist with the held transfers, but
    // not enough count credits for a third group before a member acknowledges.
    provider.bulk_bytes = 8 * one;
    let mut runtime = Runtime::open(authority.clone(), header, BTreeMap::new())?;
    let codec_started = Arc::new(tokio::sync::Notify::new());
    let started = codec_started.clone();
    runtime.codec_hook = Some(Arc::new(move |_, _| {
        started.notify_one();
        Ok(())
    }));
    let first_two = sealed
        .iter()
        .take(2)
        .map(|(&id, p)| (id, RemoteKey::new(pack_key(&p.pack_id))))
        .collect::<Vec<_>>();
    {
        let drain = runtime.flush_pack(&provider, &master);
        tokio::pin!(drain);
        let check = async {
            let started = groups.wait(3).await;
            assert_eq!(
                started[0],
                vec![first_two[0].1.clone(), first_two[1].1.clone()]
            );
            assert_eq!(started[1].len(), 2);
            assert_eq!(started[2].len(), 1);
            codec_started.notified().await;
            let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
            assert!(saved.uploads.iter().any(|u| u.plan == first_two[0].0));
            assert!(saved.inventory[&first_two[0].0].retired);
            assert!(saved.sealed.contains_key(&first_two[1].0));
            assert!(!saved.inventory[&first_two[1].0].retired);
            groups.after_member.add_permits(1);
            groups.other_group.add_permits(1);
            Ok::<_, StateError>(())
        };
        tokio::select! {
            result = &mut drain => return Err(bad(&format!("recovery drained before overlap proof: {result:?}"))),
            result = tokio::time::timeout(Duration::from_secs(20), check) => {
                result.map_err(|_| bad("rolling recovery overlap not observed"))??;
            }
        }
        tokio::time::timeout(Duration::from_secs(20), &mut drain)
            .await
            .map_err(|_| bad("rolling recovery did not drain"))??;
    }
    assert_eq!(runtime.peak_uploads, 4);
    assert!(runtime.local_tokens()?.is_empty());
    let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
    assert_eq!(saved.uploads.len(), 6);
    assert!(saved
        .inventory
        .values()
        .filter(|a| a.kind == files::TRANSFER_COPY)
        .all(|a| a.retired));
    drop(runtime);
    drop(authority);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn retry_unix_failed_group_keeps_unconfirmed_plan_and_retries_exact_ciphertext() -> Result<()>
{
    let root = std::fs::canonicalize(std::env::temp_dir())?
        .join(format!("retry-group-fail-{}", Uuid::new_v4()));
    let master = MasterKey::generate();
    let operation = Uuid::new_v4();
    let authority = TestAuthority::new(&root.join("native"), operation);
    let groups = GroupGate::new(root.join("provider-stage"), true, false, true)?;
    let mut provider = Gate::new(root.join("remote"));
    provider.groups = Some(groups.clone());
    let header = header(operation, &master, &provider);
    let mut runtime = Runtime::open(authority.clone(), header.clone(), BTreeMap::new())?;
    let sealed = seed_group(&mut runtime, &master, 2).await?;
    let confirmed = *sealed.keys().next().unwrap();
    let (&remaining, retained) = sealed.iter().nth(1).unwrap();
    let bytes = std::fs::read(&retained.path)?;
    groups.after_member.add_permits(1);
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        runtime.flush_pack(&provider, &master),
    )
    .await
    .map_err(|_| bad("failing group stalled"))?;
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("synthetic group failed"));
    let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
    assert_eq!(saved.uploads.len(), 1);
    assert_eq!(saved.uploads[0].plan, confirmed);
    assert!(saved.inventory[&confirmed].retired);
    assert!(saved.sealed.contains_key(&remaining));
    assert_eq!(std::fs::read(&retained.path)?, bytes);
    assert_eq!(runtime.local_tokens()?.len(), 1);
    assert_eq!(
        saved
            .inventory
            .values()
            .filter(|a| a.kind == files::TRANSFER_COPY && !a.retired)
            .count(),
        2
    );
    drop(runtime);
    let retry = GroupGate::new(root.join("provider-stage"), false, false, false)?;
    provider.groups = Some(retry.clone());
    let mut runtime = Runtime::open(authority.clone(), header, BTreeMap::new())?;
    runtime.flush_pack(&provider, &master).await?;
    assert_eq!(
        retry.calls.lock().unwrap().as_slice(),
        &[vec![RemoteKey::new(pack_key(&retained.pack_id))]]
    );
    let saved: Checkpoint = serde_json::from_slice(&authority.load()?.unwrap())?;
    assert_eq!(saved.uploads.len(), 2);
    assert_eq!(saved.uploads[1].plan, remaining);
    assert_eq!(saved.uploads[1].pack.checksum, retained.checksum);
    assert!(runtime.local_tokens()?.is_empty());
    drop(runtime);
    drop(authority);
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn retry_unix_fresh_small_save_builder_is_separate_without_new_file_ids() -> Result<()> {
    let (root, agent, master, operation, mut prepared) =
        super::super::super::super::tests::fixture(2);
    let original = prepared.capture.take().unwrap();
    let jobs = original
        .jobs
        .into_iter()
        .enumerate()
        .map(|(index, (mut job, _))| {
            job.native_direct = true;
            job.association.semantic_role = if index == 0 {
                SemanticRole::AppContent
            } else {
                SemanticRole::UserState
            };
            job
        })
        .collect();
    let mut state = State::new_streaming(jobs, None, original.budget)?;
    state.freeze_retry_storage()?;
    let regular = state
        .jobs
        .iter()
        .position(|(job, _)| job.association.semantic_role == SemanticRole::AppContent)
        .unwrap();
    let small = 1 - regular;
    assert!(noland_cas::is_small_file(state.jobs[small].1.size));
    let authority = TestAuthority::new(&root.join("native-small-lane"), operation);
    let provider = Gate::new(root.join("remote-small-lane"));
    provider.release.add_permits(1);
    let mut runtime = Runtime::open(
        authority.clone(),
        header(operation, &master, &provider),
        BTreeMap::new(),
    )?;
    let (send, receive) = tokio::sync::mpsc::channel(1);
    let regular_payload = [43; 80];
    let small_payload = [83; 80];
    let producer = async {
        ack(submit_chunk_at(&send, regular, 0, regular_payload).await?).await?;
        ack(submit_chunk_at(&send, small, 0, small_payload).await?).await?;
        ack(submit_chunk_at(&send, small, 1, regular_payload).await?).await?;
        send.send(Message::Finished(Ok(())))
            .await
            .map_err(|_| bad("synthetic lane finish failed"))?;
        Ok::<_, StateError>(())
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::try_join!(
            consume(
                &mut runtime,
                receive,
                &provider,
                &master,
                &agent,
                operation,
                &state,
                &mut prepared
            ),
            producer
        )?;
        Ok::<_, StateError>(())
    })
    .await
    .map_err(|_| bad("small-save lane fixture stalled"))??;
    let journal = runtime.journal.lock().unwrap();
    let plan_id = |index, ordinal| -> Result<Uuid> {
        match &journal
            .replay_ref(file_id(operation, index), ordinal)?
            .reference()
            .backing
        {
            rs::Backing::UploadedPack { pack_plan, .. } => Ok(*pack_plan),
            _ => Err(bad("lane test did not upload exact source ordinal")),
        }
    };
    assert_ne!(plan_id(regular, 0)?, plan_id(small, 0)?);
    assert_eq!(plan_id(regular, 0)?, plan_id(small, 1)?);
    drop(journal);
    drop(runtime);
    drop(authority);
    drop(agent);
    std::fs::remove_dir_all(root)?;
    Ok(())
}
