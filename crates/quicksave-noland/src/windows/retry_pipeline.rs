// SPDX-License-Identifier: GPL-3.0-only
//! Bounded native capture -> codec -> immutable upload -> durable acknowledgement.
use super::*;
use std::sync::Condvar;

pub(super) struct WaveGate {
    available: Mutex<usize>,
    wake: Condvar,
}
pub(super) struct WavePermit(Arc<WaveGate>);
impl WaveGate {
    pub fn new(slots: usize) -> Arc<Self> {
        Arc::new(Self {
            available: Mutex::new(slots),
            wake: Condvar::new(),
        })
    }
    pub fn acquire(self: &Arc<Self>, stop: &AtomicBool, check: &Check) -> Result<WavePermit> {
        let mut available = self.available.lock().map_err(poison)?;
        loop {
            ensure!(
                !stop.load(Ordering::Acquire),
                "retry wave admission stopped"
            );
            check().map_err(source_error)?;
            if *available != 0 {
                *available -= 1;
                return Ok(WavePermit(Arc::clone(self)));
            }
            available = self
                .wake
                .wait_timeout(available, Duration::from_millis(50))
                .map_err(poison)?
                .0;
        }
    }
}
impl Drop for WavePermit {
    fn drop(&mut self) {
        if let Ok(mut available) = self.0.available.lock() {
            *available += 1;
            self.0.wake.notify_all();
        }
    }
}
pub(super) struct PendingWave {
    pub references: Vec<rs::ReplayRef>,
    pub permit: WavePermit,
}
pub(super) struct ActivePlan {
    pub plan: PackPlan,
    pub pins: Vec<File>,
    pub permit: WavePermit,
    pub remaining: usize,
}
enum Stage {
    Sealed(Option<ActivePlan>),
    Acknowledged(PackPlan),
}
struct StopOnExit(Arc<AtomicBool>);
impl Drop for StopOnExit {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(super) fn is_parallel(header: &rs::Header) -> bool {
    header.limits.workers > 1
}
pub(super) fn wave_slots(header: &rs::Header) -> usize {
    if is_parallel(header) {
        3
    } else {
        1
    }
}
pub(super) fn codec_slots(header: &rs::Header) -> usize {
    if is_parallel(header) {
        2
    } else {
        1
    }
}
pub(super) fn host_memory(header: &rs::Header) -> u64 {
    let workers = u64::from(header.limits.workers) + codec_slots(header) as u64;
    // Includes the bounded producer's queues/stacks, ciphertext verification,
    // provider buffers and host reference/manifest/scheduler metadata.
    workers
        * (noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER
            + noland_cas::held::MEMORY_OVERHEAD_PER_WORKER)
        + 128 * 1024 * 1024
        + bridge::MEMORY_BYTES
}

pub(super) fn start(
    context: Arc<Producer>,
    workers: Vec<rs::ReplayWorker>,
    send: mpsc::Sender<RetryEvent>,
) -> Result<OwnedWorker<()>> {
    let stop = Arc::clone(&context.stop);
    OwnedWorker::start("quicksave-win-retry-capture", move || {
        // Only the leader owns the strong sender, through all reader/source joins.
        let _send = send;
        let Work::Upload { files, .. } = &context.plan.work else {
            bail!("retry capture kind changed")
        };
        let ranges = streaming_upload::capture_ranges(
            files.iter().map(|file| file.size),
            FILE_RECEIPT_BATCH,
        );
        let claims = CaptureQueue::new(
            ranges
                .iter()
                .map(|&(start, end)| files[start..end].iter().map(|file| file.size)),
            noland_cas::SMALL_FILE_THRESHOLD,
        );
        let count = workers.len();
        let admission = noland_cas::held::Admission::new(
            count,
            noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER,
            count as u64
                * (noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER
                    + noland_cas::held::MEMORY_OVERHEAD_PER_WORKER),
            noland_cas::held::DESCRIPTOR_LIMIT,
        )
        .map_err(source_error)?;
        let source_context = Arc::clone(&context);
        let sources = noland_cas::held::HeldProducer::start(admission, move |index| {
            source_context
                .open_work(index)
                .map_err(native_capture_error)
        })
        .map_err(source_error)?;
        let source_queue = sources.queue();
        std::thread::scope(|scope| {
            let mut threads = Vec::new();
            for (worker, replay) in workers.into_iter().enumerate() {
                let context = Arc::clone(&context);
                let source_queue = source_queue.clone();
                let ranges = &ranges;
                let claims = &claims;
                threads.push(scope.spawn(move || {
                    let indices = std::iter::from_fn(|| claims.claim(worker == 0 && count > 1))
                        .flat_map(|range| ranges[range].0..ranges[range].1);
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        context.run(replay, indices, &|index| {
                            source_queue
                                .take(index, &|| context.stop.load(Ordering::Acquire))
                                .map_err(source_error)
                        })
                    }))
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("retry capture reader panicked")));
                    if result.is_err() {
                        context.stop.store(true, Ordering::Release);
                        source_queue.cancel();
                        if let Some(send) = context.send.upgrade() {
                            let _ = send.try_send(RetryEvent::Failure);
                        }
                    }
                    result
                }));
            }
            let mut failure = None;
            for thread in threads {
                match thread.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        failure.get_or_insert(error);
                    }
                    Err(_) => {
                        context.stop.store(true, Ordering::Release);
                        source_queue.cancel();
                        failure.get_or_insert_with(|| {
                            anyhow::anyhow!("retry capture reader panicked")
                        });
                    }
                }
            }
            match failure {
                Some(error) => Err(error),
                None => Ok(()),
            }
        })
    })
    .map(|worker| worker.stop_on_drop(stop))
}

// Cancellation must close replay replies and queued wave pins before joining
// readers, including when the caller drops the entire async operation.
struct Drive {
    decoder: Option<bridge::Decoder>,
    receive: mpsc::Receiver<RetryEvent>,
    producer: Option<OwnedWorker<()>>,
    stop: Arc<AtomicBool>,
}
impl Drop for Drive {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.receive.close();
        while self.receive.try_recv().is_ok() {}
        // Cancels in-flight/queued core replies before any blocking reader join.
        drop(self.decoder.take());
        drop(self.producer.take());
    }
}
pub(super) async fn drive(
    context: Arc<Producer>,
    send: mpsc::Sender<RetryEvent>,
    receive: mpsc::Receiver<RetryEvent>,
    provider: &dyn SharedStorageProvider,
    session: &PackUploadSession<'_>,
    index: &mut BTreeMap<String, PackIndexEntry>,
    packed_bytes: &mut u64,
    mut progress: impl FnMut(usize, rs::ReplayMetrics) -> Result<()>,
) -> Result<(Vec<ManifestFile>, usize, rs::ReplayMetrics)> {
    let (cache, workers) = rs::ReplayCache::new(
        &context.owner.lock().map_err(poison)?.journal,
        context.master.clone(),
    )
    .map_err(source_error)?;
    let replay_metrics = Arc::new(Mutex::new(cache.metrics()));
    let (decoder, mut transfers) = bridge::Decoder::start(
        cache,
        Arc::clone(&context.authority.inventory),
        rs::provider_binding(provider).map_err(source_error)?,
        Arc::clone(&replay_metrics),
    )?;
    let mut state = Drive {
        decoder: Some(decoder),
        receive,
        producer: None,
        stop: Arc::clone(&context.stop),
    };
    state.producer = Some(start(Arc::clone(&context), workers, send)?);
    let replay_provider = PersistentReplayProvider {
        provider,
        inventory: Arc::clone(&context.authority.inventory),
        authority: Arc::clone(&context.authority),
        limit: context.authority.frozen.header.limits.remote_bytes,
    };
    let result = {
        let serve = transfers.serve(&replay_provider);
        tokio::pin!(serve);
        let consume = consume(
            &context,
            &mut state.receive,
            provider,
            session,
            index,
            packed_bytes,
            |count| progress(count, *replay_metrics.lock().map_err(poison)?),
        );
        tokio::pin!(consume);
        // Never recreate/cancel a requested replay on unrelated upload progress.
        tokio::select! {
            result = &mut consume => result,
            result = &mut serve => match result { Ok(()) => consume.await, Err(error) => Err(error) },
        }
    };
    state.stop.store(true, Ordering::Release);
    state.receive.close();
    while state.receive.try_recv().is_ok() {}
    let decoded = state
        .decoder
        .take()
        .context("retry decoder missing")?
        .finish();
    let joined = state
        .producer
        .take()
        .context("retry producer missing")?
        .finish()
        .await;
    let mut cache = decoded?;
    let metrics = cache.metrics();
    let cleanup = cache.release_cache().map_err(source_error);
    let (files, packs) = result?;
    joined?;
    cleanup?;
    Ok((files, packs, metrics))
}

// The same coordinator is used by production and synthetic fixtures. Codec
// futures never own provider sessions; provider I/O stays on its authorized task.
fn upload_limits(provider: &dyn SharedStorageProvider, header: &rs::Header) -> Limits {
    let tuning = provider.transfer_tuning().normalized();
    let slots = streaming_upload::upload_slots(&tuning);
    let byte_limit = tuning
        .max_bulk_bytes
        .max(MAX_WAVE_PACK_BYTES)
        .min(MAX_WAVE_PACK_BYTES * wave_slots(header) as u64);
    Limits::new(slots, byte_limit, PACK_TARGET)
}

// A restart has no fresh reader or codec claims. Admit at most the original
// wave credits; only exact sealed ciphertext is scheduled. Finish plans in
// inventory order even if their individual uploads complete out of order.
pub(super) async fn drain_recovered(
    plans: Vec<PackPlan>,
    owner: &Arc<Mutex<Owner>>,
    authority: &Arc<Authority>,
    path: &Path,
    provider: &dyn SharedStorageProvider,
    session: &PackUploadSession<'_>,
    check: &Check,
    index: &mut BTreeMap<String, PackIndexEntry>,
    packed_bytes: &mut u64,
    mut progress: impl FnMut() -> Result<()>,
) -> Result<()> {
    if plans.is_empty() {
        return Ok(());
    }
    struct Pending {
        plan: PackPlan,
        pins: Option<(noland_cas::native::PrivateRoot, Vec<File>)>,
        remaining: usize,
        durable: Option<rs::Digest>,
    }
    let header = &authority.frozen.header;
    let capacity = wave_slots(header);
    let limits = upload_limits(provider, header);
    let group_limit = limits.group_limit(provider);
    let mut plans = plans.into_iter().peekable();
    let finalizer = CodecPool::new(1)?;
    let mut last_progress = std::time::Instant::now();
    while plans.peek().is_some() {
        let mut pending = BTreeMap::new();
        let mut ready = VecDeque::new();
        let mut reserved = HashMap::new();
        for (slot, plan) in plans.by_ref().take(capacity).enumerate() {
            check()?;
            let durable = authority
                .uploaded
                .lock()
                .map_err(poison)?
                .get(&plan.id)
                .map(|receipt| receipt.receipt_digest);
            let (pins, remaining) = if durable.is_none() {
                let pins = pin_recovered(&plan, authority, path, check)?;
                for (member, pack) in plan.packs.iter().enumerate() {
                    let ordinal = slot * WAVE_PACK_SLOTS + member;
                    ready.push_back(Ready::new(ordinal, pack.clone()));
                    reserved.insert(ordinal, pack.bytes);
                }
                (Some(pins), plan.packs.len())
            } else {
                (None, 0)
            };
            pending.insert(
                slot,
                Pending {
                    plan,
                    pins,
                    remaining,
                    durable,
                },
            );
        }
        let mut finishing: Option<tokio::sync::oneshot::Receiver<Result<PackPlan>>> = None;
        // Upload futures drop before their ciphertext pins. The external codec
        // pool joins any durable finalizer before returning from the drain.
        let mut uploads = RollingUploadWindow::new(limits.slots, limits.bytes);
        while !pending.is_empty() || finishing.is_some() {
            check()?;
            while streaming_upload::enqueue_ready_group(
                &mut ready,
                &mut reserved,
                &mut uploads,
                &limits,
                group_limit,
                false,
                session,
            )
            .map_err(source_error)?
            .is_some()
            {}
            if finishing.is_none()
                && pending
                    .first_key_value()
                    .is_some_and(|(_, item)| item.remaining == 0)
            {
                let (_, item) = pending.pop_first().unwrap();
                let (owner, authority, path, check) = (
                    Arc::clone(owner),
                    Arc::clone(authority),
                    path.to_owned(),
                    Arc::clone(check),
                );
                finishing = Some(finalizer.submit(move || {
                    check()?;
                    if let Some(durable) = item.durable {
                        accept_uploaded(&item.plan, durable, &owner, &authority, &path)?;
                    } else {
                        let (root, pins) =
                            item.pins.context("sealed retry upload lost native pins")?;
                        root.check().map_err(source_error)?;
                        complete_uploaded(&item.plan, pins, &owner, &authority, &path)?;
                    }
                    Ok(item.plan)
                })?);
            }
            ensure!(
                finishing.is_some() || !uploads.is_empty(),
                "sealed retry drain lost upload work"
            );
            tokio::select! {
                result = async { finishing.as_mut().unwrap().await }, if finishing.is_some() => {
                    let plan = result.context("sealed retry finalizer stopped")??;
                    finishing = None;
                    collect_index(&plan, index, packed_bytes)?;
                }
                event = streaming_upload::upload_event(&mut uploads), if !uploads.is_empty() => {
                    if let UploadEvent::Completed(result) = event {
                        for (ordinal, _) in result.map_err(source_error)? {
                            let item = pending.get_mut(&(ordinal / WAVE_PACK_SLOTS))
                                .context("sealed retry upload lost original owner")?;
                            item.remaining = item.remaining.checked_sub(1).context("duplicate sealed retry upload completion")?;
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            if last_progress.elapsed() >= CAPTURE_PROGRESS_INTERVAL {
                progress()?;
                last_progress = std::time::Instant::now();
            }
        }
        ensure!(
            ready.is_empty() && reserved.is_empty() && uploads.is_empty(),
            "sealed retry drain left admitted packs"
        );
    }
    progress()
}

pub(super) async fn consume(
    context: &Arc<Producer>,
    receive: &mut mpsc::Receiver<RetryEvent>,
    provider: &dyn SharedStorageProvider,
    session: &PackUploadSession<'_>,
    index: &mut BTreeMap<String, PackIndexEntry>,
    packed_bytes: &mut u64,
    mut progress: impl FnMut(usize) -> Result<()>,
) -> Result<(Vec<ManifestFile>, usize)> {
    let Work::Upload {
        files: expected, ..
    } = &context.plan.work
    else {
        bail!("retry capture kind changed")
    };
    let limits = upload_limits(provider, &context.authority.frozen.header);
    let group_limit = limits.group_limit(provider);
    let codecs_count = codec_slots(&context.authority.frozen.header);
    let mut active = BTreeMap::<Uuid, ActivePlan>::new();
    let mut finishing = VecDeque::<ActivePlan>::new();
    let mut pending_files = BTreeMap::<usize, FileReceipt>::new();
    let mut completed = BTreeMap::<usize, ManifestFile>::new();
    let mut seen_files = BTreeSet::new();
    let admitted = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let mut ready = VecDeque::<Ready>::new();
    let mut reservations = HashMap::new();
    let mut pack_owners = HashMap::<usize, Uuid>::new();
    let mut next_pack = 0usize;
    let mut pack_count = 0usize;
    // Drop order matters on cancellation: reap upload futures, discard codec
    // receivers and join codecs BEFORE dropping their remaining ciphertext pins.
    let codecs = CodecPool::new(codecs_count)?;
    let mut preparing =
        RollingUploadWindow::new(codecs_count, MAX_WAVE_PACK_BYTES * codecs_count as u64);
    let mut uploads = RollingUploadWindow::new(limits.slots, limits.bytes);
    let _stop = StopOnExit(Arc::clone(&context.stop));
    let mut eof = false;
    let mut last_progress = std::time::Instant::now();
    progress(0)?;
    loop {
        context.check()?;
        if last_progress.elapsed() >= CAPTURE_PROGRESS_INTERVAL {
            progress(completed.len())?;
            last_progress = std::time::Instant::now();
        }
        while preparing.can_push(0) && !finishing.is_empty() {
            let item = finishing.pop_front().unwrap();
            let context = Arc::clone(context);
            let receiver = codecs.submit(move || {
                let ActivePlan {
                    plan, pins, permit, ..
                } = item;
                complete_uploaded(
                    &plan,
                    pins,
                    &context.owner,
                    &context.authority,
                    &context.path,
                )?;
                drop(permit);
                Ok(Stage::Acknowledged(plan))
            })?;
            preparing
                .push(0, async move {
                    receiver
                        .await
                        .map_err(|_| {
                            StateError::Integrity("retry acknowledgement worker stopped".into())
                        })?
                        .map_err(native_capture_error)
                })
                .map_err(source_error)?;
        }
        let prepare_more = !eof || !preparing.is_empty();
        while streaming_upload::enqueue_ready_group(
            &mut ready,
            &mut reservations,
            &mut uploads,
            &limits,
            group_limit,
            prepare_more,
            session,
        )
        .map_err(source_error)?
        .is_some()
        {}
        let ready_files = pending_files
            .iter()
            .filter_map(|(&index, receipt)| match context.completed_ready(receipt) {
                Ok(true) => Some(Ok(index)),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<Vec<_>>>()?;
        for index in ready_files {
            let receipt = pending_files.remove(&index).unwrap();
            let mut inventory = context.authority.inventory.lock().map_err(poison)?;
            if let Some(saved) = read_document::<FileReceipt>(
                &inventory.directory,
                &file_name(index),
                &context.master,
                context.plan.operation,
            )? {
                ensure!(
                    digest(&saved)? == digest(&receipt)?,
                    "completed retry file changed its native receipt"
                );
            } else {
                inventory.write_receipt(&file_name(index), &receipt)?;
            }
            drop(inventory);
            completed.insert(index, receipt.file);
        }
        if eof
            && preparing.is_empty()
            && uploads.is_empty()
            && ready.is_empty()
            && finishing.is_empty()
        {
            ensure!(
                active.is_empty()
                    && reservations.is_empty()
                    && pack_owners.is_empty()
                    && pending_files.is_empty()
                    && completed.len() == expected.len(),
                "retry pipeline drained without durable backing for every frozen file"
            );
            release_retired_locals(&context.owner, &context.authority)?;
            progress(completed.len())?;
            return Ok((completed.into_values().collect(), pack_count));
        }
        tokio::select! {
            event = receive.recv(), if !eof && finishing.is_empty() && preparing.can_push(MAX_WAVE_PACK_BYTES) => {
                match event {
                    None => eof = true,
                    Some(RetryEvent::Failure) => bail!("native retry capture worker failed"),
                    Some(RetryEvent::File(receipt)) => {
                        ensure!(receipt.index < expected.len() && seen_files.insert(receipt.index),
                            "duplicate/foreign retry captured file");
                        verify_file_receipt(&receipt, &expected[receipt.index], receipt.index, &context.plan)?;
                        pending_files.insert(receipt.index, receipt);
                    }
                    Some(RetryEvent::Wave(wave)) => {
                        let context = Arc::clone(context);
                        let admitted = Arc::clone(&admitted);
                        let receiver = codecs.submit(move || {
                            // Journal fsync/promotion can hold this mutex for a full
                            // wave. Never wait for it on the provider polling task.
                            let mut selected = BTreeSet::new();
                            {
                                let owner = context.owner.lock().map_err(poison)?;
                                let mut admitted = admitted.lock().map_err(poison)?;
                                for token in &wave.references {
                                    let r = token.reference();
                                    let current = owner.journal.replay_ref(r.file, r.ordinal).map_err(source_error)?;
                                    if current.reference().backing.local().is_some() && admitted.insert(r.chunk_hash.clone()) {
                                        selected.insert(r.chunk_hash.clone());
                                    }
                                }
                            }
                            context.prepare_wave(wave, selected).map(Stage::Sealed)
                        })?;
                        preparing.push(MAX_WAVE_PACK_BYTES, async move {
                            receiver.await.map_err(|_| StateError::Integrity("retry codec worker stopped".into()))?
                                .map_err(native_capture_error)
                        }).map_err(source_error)?;
                    }
                }
            }
            stage = preparing.next(), if !preparing.is_empty() => {
                match stage.context("retry codec window lost work")?.map_err(source_error)? {
                    // Finalizers (and the fully drained barrier) reap any old
                    // local pins just dropped by a duplicate-only wave.
                    Stage::Sealed(None) => {},
                    Stage::Sealed(Some(item)) => {
                        let id = item.plan.id;
                        pack_count += item.plan.packs.len();
                        for pack in &item.plan.packs {
                            let ordinal = next_pack;
                            next_pack = next_pack.checked_add(1).context("retry scheduling ordinal overflow")?;
                            pack_owners.insert(ordinal, id);
                            reservations.insert(ordinal, pack.bytes);
                            ready.push_back(Ready::new(ordinal, pack.clone()));
                        }
                        ensure!(active.insert(id, item).is_none(), "duplicate retry pack plan admission");
                    }
                    Stage::Acknowledged(plan) => collect_index(&plan, index, packed_bytes)?,
                }
            }
            event = streaming_upload::upload_event(&mut uploads), if !uploads.is_empty() => {
                if let UploadEvent::Completed(result) = event {
                    for (ordinal, _) in result.map_err(source_error)? {
                        let id = pack_owners.remove(&ordinal).context("retry upload has no exact pack-plan owner")?;
                        let item = active.get_mut(&id).context("retry upload lost native ciphertext pins")?;
                        item.remaining = item.remaining.checked_sub(1).context("duplicate retry pack completion")?;
                        if item.remaining == 0 { finishing.push_back(active.remove(&id).unwrap()); }
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => context.check()?,
        }
    }
}
