//! V3 capture protocol: immutable segment receipts feed an operation-wide pack
//! queue before file EOF. Only completed file receipts can enter the manifest.
// Native captured-stamp additions are GPL-3.0-only; derived integration from
// No Land e81238a7536aae201540956ce76981364fd36595. Original notices preserved.
use super::*;
use noland_cas::{ChunkSourceReader, ChunkStreamResult};
use noland_storage::streaming_upload::{
    enqueue_ready_group, reservation_snapshot, upload_event, upload_slots, CaptureQueue, Limits,
    Ready, UploadEvent, CAPTURE_SEGMENT_BYTES as SEGMENT_BYTES, CHUNK_RECORD_BYTES,
    MAX_CHUNK_PACK_BYTES, PACK_HEADER_BYTES,
};
use std::collections::{HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, AtomicUsize};
#[cfg(test)]
use std::sync::Mutex;

const FIRST_PACK_BYTES: u64 = 64 * 1024 * 1024;
// Preserve the default until comparable benchmarks select a better target.
const PACK_BYTES: u64 = constants::PACK_TARGET;

mod durability;
#[cfg(unix)]
mod retry;

#[cfg(all(test, unix))]
pub(super) fn fixture_authority(
    path: &Path,
    operation: Uuid,
) -> Arc<dyn crate::native_retry::NativeRetryAuthority> {
    retry::fixture_authority(path, operation)
}
mod scheduler;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetryPolicy {
    format: String,
    // Missing only in the first v4 implementation: preserve its frozen policy.
    #[serde(default = "legacy_retry_pack_target")]
    pack_target: u64,
    limits: noland_storage::retry_storage::Limits,
}
fn legacy_retry_pack_target() -> u64 {
    32 << 20
}
impl RetryPolicy {
    pub(super) fn new() -> Self {
        Self {
            format: "quicksave-unix-capture-v4".into(),
            pack_target: constants::PACK_TARGET,
            limits: noland_storage::retry_storage::Limits {
                disk_bytes: 4 << 30,
                memory_bytes: 256 << 20,
                cache_bytes: 2 * (constants::PACK_MAX + (64 << 10)),
                cache_packs: 2,
                workers: 1,
                queued_requests: 1,
                max_references: 32768,
                max_artifacts: 65536,
                remote_bytes: 16 << 30,
            },
        }
    }
    pub(super) fn for_readers(readers: usize) -> Self {
        let mut policy = Self::new();
        policy.limits.workers = readers.clamp(1, noland_cas::held::MAX_READERS) as u32;
        // Freeze only the core workers that fit the explicit core envelope.
        while policy.limits.workers > 1
            && policy
                .limits
                .core_memory_bound()
                .is_none_or(|n| n > policy.limits.memory_bytes)
        {
            policy.limits.workers -= 1;
        }
        policy.limits.queued_requests = policy.limits.workers;
        policy
    }
    pub(super) fn validate(&self) -> Result<()> {
        if self.format != "quicksave-unix-capture-v4"
            || self.limits.workers == 0
            || self.limits.workers as usize > noland_cas::held::MAX_READERS
            || self.limits.queued_requests == 0
            || self.limits.queued_requests > self.limits.workers
            || self.pack_target == 0
            || self.pack_target > constants::PACK_MAX
            || self
                .limits
                .core_memory_bound()
                .is_none_or(|n| n > self.limits.memory_bytes)
        {
            return Err(StateError::Integrity(
                "unsupported Unix retry-storage policy".into(),
            ));
        }
        Ok(())
    }
}
use durability::PlanWriter;
use scheduler::{QueuedPlan, WaitTime};

#[cfg(test)]
mod automatic_ceilings;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
struct WorkerCeilings {
    readers: usize,
    codecs: usize,
    capture_queue: usize,
}
impl WorkerCeilings {
    fn for_work(
        budget: preparation::Budget,
        ranges: usize,
        codec_jobs: usize,
        codec_capacity: usize,
    ) -> Self {
        let readers = budget.hashing.min(ranges);
        Self {
            readers,
            codecs: budget.packing.min(codec_jobs).min(codec_capacity),
            // Tokio requires nonzero capacity even when there is no source work.
            // Receipts contain disk-backed sources, never segment payload buffers.
            capture_queue: readers.saturating_mul(2).max(1),
        }
    }
}

fn codec_job_bound(sizes: impl Iterator<Item = u64>, frozen_plans: usize) -> usize {
    // A pack cannot outnumber its chunks. Include each file's short final chunk,
    // and retain frozen plans without resizing or replanning their ciphertext.
    sizes.fold(frozen_plans, |jobs, size| {
        jobs.saturating_add(
            usize::try_from(size.div_ceil(constants::FASTCDC_MIN)).unwrap_or(usize::MAX),
        )
    })
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct CapturedChunk {
    file: usize,
    hash: String,
    source: ChunkSource,
    lease: PathBuf,
    small_save: bool,
}

// The first two lanes retain regular and compact-save packing. Four bounded
// metadata-only lanes keep concurrent large-file receipts together. Overflow
// uses the regular lane; readers never wait for a different file to finish.
const BUILDERS: usize = 6;

fn builder_for(
    owners: &[Option<usize>; BUILDERS],
    file: usize,
    size: u64,
    small_save: bool,
) -> usize {
    if small_save {
        return 1;
    }
    if size < 64 << 20 {
        return 0;
    }
    let large = &owners[2..];
    large
        .iter()
        .position(|owner| *owner == Some(file))
        .or_else(|| large.iter().position(Option::is_none))
        .map_or(0, |index| index + 2)
}

#[test]
fn concurrent_large_receipts_keep_offset_order_without_unbounded_builders() {
    let mut owners = [None; BUILDERS];
    let mut lanes: [Vec<(usize, usize)>; BUILDERS] = Default::default();
    for segment in 0..8 {
        for file in [2, 0, 1, 3, 4] {
            let lane = builder_for(&owners, file, 512 << 20, false);
            owners[lane] = Some(file);
            lanes[lane].push((file, segment));
        }
    }
    for (file, lane) in [2, 0, 1, 3, 4].into_iter().zip([2, 3, 4, 5, 0]) {
        assert_eq!(
            lanes[lane],
            (0..8).map(|part| (file, part)).collect::<Vec<_>>()
        );
    }
    owners[2] = None;
    assert_eq!(builder_for(&owners, 3, 512 << 20, false), 5);
    assert_eq!(builder_for(&owners, 5, 512 << 20, false), 2);
    assert_eq!(builder_for(&owners, 6, 256, true), 1);
    assert_eq!(builder_for(&owners, 7, 256, false), 0);
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Receipt {
    // Only the final in-process handoff carries the authenticated lease.
    // Empty ranges also have a lease; never infer it from chunk presence.
    #[serde(skip)]
    completed_lease: Option<PathBuf>,
    chunks: Vec<CapturedChunk>,
    files: Vec<(usize, HashResult)>,
    done: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Plan {
    index: usize,
    chunks: Vec<CapturedChunk>,
}
impl Plan {
    fn bytes(&self) -> Result<u64> {
        self.chunks.iter().try_fold(PACK_HEADER_BYTES, |n, c| {
            Ok(n.saturating_add(c.source.len()?)
                .saturating_add(CHUNK_RECORD_BYTES))
        })
    }
}

use super::read_metadata as read;

#[derive(Default)]
struct Counters {
    admission: noland_state_core::transfer_clock::UploadAdmission,
    read_bytes: AtomicU64,
    replay_read_bytes: AtomicU64,
    completed_receipt_bytes: AtomicU64,
    durable_bytes: AtomicU64,
    active_readers: AtomicUsize,
    active_codecs: AtomicUsize,
    peak_codecs: AtomicUsize,
    compression_us: AtomicU64,
    saved_bytes: AtomicU64,
    verified_bytes: AtomicU64,
    capture_wait_us: AtomicU64,
    capture_durability_us: AtomicU64,
    #[cfg(test)]
    capture_checkpoints: AtomicUsize,
    #[cfg(test)]
    capture_receipts: AtomicUsize,
    #[cfg(test)]
    source_opens: AtomicUsize,
    #[cfg(test)]
    lease_validations: AtomicUsize,
    #[cfg(test)]
    hooks: Option<Arc<tests::Hooks>>,
}

/// Replays a verified local prefix, then reads only the still-uncaptured suffix
/// from the anchored source. This reconstructs the exact FastCDC/BLAKE3 state
/// without persisting implementation-specific hash internals or rereading the
/// live prefix. Every partial source identity is checked before and after EOF.
struct PrefixReader<'a> {
    file: &'a mut std::fs::File,
    prefix: std::slice::Iter<'a, CapturedChunk>,
    reader: ChunkSourceReader,
    bytes: Vec<u8>,
    offset: usize,
    counters: &'a Counters,
    cancelled: &'a dyn Fn() -> bool,
}
impl Read for PrefixReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if (self.cancelled)() {
            return Err(std::io::Error::other("capture cancelled"));
        }
        if self.offset == self.bytes.len() {
            if let Some(chunk) = self.prefix.next() {
                self.reader
                    .read_verified(&chunk.source, &chunk.hash, &mut self.bytes)
                    .map_err(std::io::Error::other)?;
                self.offset = 0;
            }
        }
        let replay = self.offset < self.bytes.len();
        let n = if replay {
            let n = output.len().min(self.bytes.len() - self.offset);
            output[..n].copy_from_slice(&self.bytes[self.offset..self.offset + n]);
            self.offset += n;
            n
        } else {
            self.file.read(output)?
        };
        if replay {
            self.counters
                .replay_read_bytes
                .fetch_add(n as u64, Ordering::Relaxed);
        } else {
            self.counters
                .read_bytes
                .fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
}

use noland_state_core::transfer_clock::WorkQueue;
type SealedResult = Result<(usize, BuiltPack, u64)>;
type Seal = Arc<dyn Fn(Plan) -> SealedResult + Send + Sync>;
struct CaptureWorkers {
    queue: Arc<WorkQueue<Plan>>,
    sealed: tokio::sync::mpsc::Receiver<SealedResult>,
    receiver: tokio::sync::mpsc::Receiver<Result<Receipt>>,
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
    sources: Option<noland_cas::held::HeldProducer<(std::fs::File, CaptureMetadata)>>,
}
impl Drop for CaptureWorkers {
    fn drop(&mut self) {
        self.queue.close();
        self.sealed.close();
        self.stop.store(true, Ordering::Release);
        self.receiver.close();
        if let Some(sources) = &self.sources {
            sources.queue().cancel();
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn capture_workers(
    agent: &StateAgent,
    operation: Uuid,
    master: &MasterKey,
    state: Arc<State>,
    directory: &Path,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    ceilings: WorkerCeilings,
) -> CaptureWorkers {
    prepare_workers(
        agent,
        operation,
        master,
        state,
        directory,
        counters,
        stop,
        ceilings,
        ceilings.readers,
        0,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_workers(
    agent: &StateAgent,
    operation: Uuid,
    master: &MasterKey,
    state: Arc<State>,
    directory: &Path,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    ceilings: WorkerCeilings,
    width: usize,
    capacity: usize,
    codec: Option<Seal>,
) -> CaptureWorkers {
    let (sender, receiver) = tokio::sync::mpsc::channel(ceilings.capture_queue);
    let queue = CaptureQueue::new(
        state
            .ranges
            .iter()
            .map(|&(start, end)| state.jobs[start..end].iter().map(|(_, file)| file.size)),
        noland_cas::SMALL_FILE_THRESHOLD,
    );
    let (results, sealed) = tokio::sync::mpsc::channel(capacity.max(1));
    let shared = WorkQueue::new(state.ranges.len(), ceilings.readers, capacity);
    let mut pool = CaptureWorkers {
        queue: shared.clone(),
        sealed,
        receiver,
        stop: stop.clone(),
        threads: Vec::new(),
        sources: None,
    };
    if ceilings.readers != 0 {
        let cas = match LocalCas::for_parallel_capture(agent.config.paths.cache.join("cas/chunks"))
        {
            Ok(cas) => cas,
            Err(error) => {
                let _ = sender.try_send(Err(error));
                return pool;
            }
        };
        let source_state = state.clone();
        let source_counters = counters.clone();
        let source_stop = stop.clone();
        let source_operations = agent.operations.clone();
        let sources = (|| {
            let memory = (ceilings.readers as u64)
                .checked_mul(preparation::MEMORY_PER_WORKER)
                .ok_or_else(|| StateError::Integrity("capture memory admission overflow".into()))?;
            let admission = noland_cas::held::Admission::new(
                ceilings.readers,
                noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER,
                memory,
                noland_cas::held::DESCRIPTOR_LIMIT,
            )?;
            noland_cas::held::HeldProducer::start(admission, move |index| {
                if source_stop.load(Ordering::Acquire)
                    || source_operations.cancel_requested(operation)
                {
                    return Err(cancellation_error());
                }
                open_capture_source(&source_state, &source_counters, index)
            })
        })();
        let sources = match sources {
            Ok(sources) => sources,
            Err(error) => {
                let _ = sender.try_send(Err(error));
                return pool;
            }
        };
        let held_queue = sources.queue();
        pool.sources = Some(sources);
        {
            let counters = counters.clone();
            let stop = stop.clone();
            let directory = directory.to_path_buf();
            let master = master.clone();
            let operations = agent.operations.clone();
            let sources = held_queue;
            shared.inventory(Arc::new(move |longest| {
                let index = queue.claim(longest).expect("frozen range count");
                let saved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    inventory_work(
                        &cas, &directory, operation, index, &state, &master, &counters, &sender,
                    )
                }))
                .unwrap_or_else(|_| Err(StateError::Storage("inventory worker panicked".into())));
                let saved = match saved {
                    Ok(Some(saved)) => saved,
                    Ok(None) => return None,
                    Err(error) => {
                        stop.store(true, Ordering::Release);
                        sources.cancel();
                        let _ = sender.blocking_send(Err(error));
                        return None;
                    }
                };
                let (state, master, counters, stop, sender, operations) = (
                    state.clone(),
                    master.clone(),
                    counters.clone(),
                    stop.clone(),
                    sender.clone(),
                    operations.clone(),
                );
                let sources = sources.clone();
                Some(Box::new(move || {
                    let cancelled =
                        || stop.load(Ordering::Acquire) || operations.cancel_requested(operation);
                    counters.active_readers.fetch_add(1, Ordering::Relaxed);
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        #[cfg(test)]
                        if let Some(hooks) = &counters.hooks {
                            hooks.before_capture(index, &stop)?;
                        }
                        resume_range(
                            saved,
                            operation,
                            index,
                            &state,
                            &master,
                            &counters,
                            &cancelled,
                            &sender,
                            &|file| sources.take(file, &cancelled),
                        )
                    }))
                    .unwrap_or_else(|_| Err(StateError::Storage("capture worker panicked".into())));
                    counters.active_readers.fetch_sub(1, Ordering::Relaxed);
                    if let Err(error) = result {
                        stop.store(true, Ordering::Release);
                        sources.cancel();
                        let _ = sender.blocking_send(Err(error));
                    }
                }))
            }));
        }
    }
    let share_writer = capacity != 0;
    if share_writer {
        shared.share_writer(width);
    }
    start_lanes(
        &mut pool,
        width + usize::from(share_writer),
        counters,
        codec,
        results,
    );
    pool
}

fn start_lanes(
    pool: &mut CaptureWorkers,
    width: usize,
    counters: Arc<Counters>,
    codec: Option<Seal>,
    results: tokio::sync::mpsc::Sender<SealedResult>,
) {
    for _ in 0..width {
        let (shared, counters, stop, codec, results) = (
            pool.queue.clone(),
            counters.clone(),
            pool.stop.clone(),
            codec.clone(),
            results.clone(),
        );
        pool.threads.push(std::thread::spawn(move || {
            shared.run(&counters.admission, &stop, |plan| {
                let result = codec.as_ref().expect("codec admitted")(plan);
                let success = result.is_ok();
                results.blocking_send(result).is_ok() && success
            });
        }));
    }
}

fn open_capture_source(
    state: &State,
    counters: &Counters,
    index: usize,
) -> Result<(std::fs::File, CaptureMetadata)> {
    let (job, identity) = &state.jobs[index];
    let source = open_regular_nofollow(job.staged.as_deref().unwrap_or(&job.source))?;
    #[cfg(test)]
    counters.source_opens.fetch_add(1, Ordering::Relaxed);
    #[cfg(not(test))]
    let _ = counters;
    let metadata = capture_metadata(&source)?;
    if !identity.matches_current(&Identity::from_capture_metadata(&metadata)?) {
        return Err(StateError::Conflict(
            "streaming source replaced before open".into(),
        ));
    }
    Ok((source, metadata))
}

// Direct journal fixtures exercise the compatibility reader without constructing
// an operation. Production always supplies the operation-owned held queue.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn capture_work(
    cas_root: &Path,
    directory: &Path,
    operation: Uuid,
    work: usize,
    state: &State,
    master: &MasterKey,
    counters: &Counters,
    cancelled: &(dyn Fn() -> bool + Sync),
    sender: &tokio::sync::mpsc::Sender<Result<Receipt>>,
) -> Result<()> {
    capture_work_with_sources(
        &LocalCas::new(cas_root)?,
        directory,
        operation,
        work,
        state,
        master,
        counters,
        cancelled,
        sender,
        &|index| {
            if cancelled() {
                return Err(cancellation_error());
            }
            open_capture_source(state, counters, index)
        },
    )
}

fn validate_capture_receipt(
    receipt: &Receipt,
    range: (usize, usize),
    state: &State,
    lease: &Path,
    completed: &mut HashSet<usize>,
    prefix: &mut HashMap<usize, Vec<CapturedChunk>>,
    counters: &Counters,
) -> Result<()> {
    // The coordinator owns the receipt after handoff. Borrow its records
    // for same-batch completions and retain only unfinished prefixes.
    let mut current = HashMap::<usize, Vec<&CapturedChunk>>::with_capacity(
        receipt.chunks.len().min(receipt.files.len()),
    );
    for chunk in &receipt.chunks {
        if chunk.file < range.0
            || chunk.file >= range.1
            || chunk.lease != lease
            || completed.contains(&chunk.file)
        {
            return Err(StateError::Integrity(
                "invalid streaming capture sequence".into(),
            ));
        }
        if receipt.files.is_empty() {
            prefix.entry(chunk.file).or_default().push(chunk.clone());
        } else {
            current.entry(chunk.file).or_default().push(chunk);
        }
        counters
            .durable_bytes
            .fetch_add(chunk.source.len()?, Ordering::Relaxed);
    }
    for (index, result) in &receipt.files {
        if *index < range.0 || *index >= range.1 || !completed.insert(*index) {
            return Err(StateError::Integrity(
                "duplicate streaming file receipt".into(),
            ));
        }
        let earlier = prefix.remove(index).unwrap_or_default();
        let batch = current.remove(index).unwrap_or_default();
        if earlier.len() + batch.len() != result.manifest_file.chunks.len()
            || earlier
                .iter()
                .chain(batch)
                .zip(&result.manifest_file.chunks)
                .any(|(a, b)| a.hash != b.hash || a.source.len().ok() != Some(b.size))
        {
            return Err(StateError::Integrity(
                "streaming file/chunk receipt mismatch".into(),
            ));
        }
        if result.manifest_file.size != state.jobs[*index].1.size
            || result.manifest_file.relative_path != state.jobs[*index].0.logical.relative_path
            || result.manifest_file.logical_root
                != state.jobs[*index].0.logical.logical_root.as_token()
        {
            return Err(StateError::Integrity(
                "streaming file identity mismatch".into(),
            ));
        }
        counters
            .completed_receipt_bytes
            .fetch_add(result.manifest_file.size, Ordering::Relaxed);
    }
    for (file, chunks) in current {
        prefix
            .entry(file)
            .or_default()
            .extend(chunks.into_iter().cloned());
    }
    Ok(())
}

struct RangeState {
    directory: PathBuf,
    lease: noland_cas::CasLease,
    sequence: usize,
    completed: HashSet<usize>,
    prefix: HashMap<usize, Vec<CapturedChunk>>,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn capture_work_with_sources(
    cas: &LocalCas,
    directory: &Path,
    operation: Uuid,
    work: usize,
    state: &State,
    master: &MasterKey,
    counters: &Counters,
    cancelled: &(dyn Fn() -> bool + Sync),
    sender: &tokio::sync::mpsc::Sender<Result<Receipt>>,
    sources: &dyn Fn(usize) -> Result<(std::fs::File, CaptureMetadata)>,
) -> Result<()> {
    if let Some(saved) = inventory_work(
        cas, directory, operation, work, state, master, counters, sender,
    )? {
        resume_range(
            saved, operation, work, state, master, counters, cancelled, sender, sources,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn inventory_work(
    cas: &LocalCas,
    directory: &Path,
    operation: Uuid,
    work: usize,
    state: &State,
    master: &MasterKey,
    counters: &Counters,
    sender: &tokio::sync::mpsc::Sender<Result<Receipt>>,
) -> Result<Option<RangeState>> {
    let _inventory = counters.admission.inventory();
    let range = state.ranges[work];
    let directory = directory.join("capture").join(work.to_string());
    let aad = |name: &str| format!("backup-stream:{operation}:capture:{work}:{name}");
    let lease =
        if let Some(path) = read::<PathBuf>(&directory.join("lease.enc"), master, &aad("lease"))? {
            cas.resume_lease(&path)?
        } else {
            let lease = cas.lease()?;
            lease.checkpoint()?;
            lease.retain_for_retry();
            write_batch(
                &directory.join("lease.enc"),
                &aad("lease"),
                master,
                &lease.root(),
            )?;
            lease
        };
    let mut sequence = 0;
    let mut completed = HashSet::new();
    let mut prefix: HashMap<usize, Vec<CapturedChunk>> = HashMap::new();
    loop {
        let Some(mut receipt) = read::<Receipt>(
            &directory.join(format!("{sequence}.enc")),
            master,
            &aad(&sequence.to_string()),
        )?
        else {
            break;
        };
        sequence += 1;
        validate_capture_receipt(
            &receipt,
            range,
            state,
            lease.root(),
            &mut completed,
            &mut prefix,
            counters,
        )?;
        let done = receipt.done;
        if done && (completed.len() != range.1 - range.0 || !prefix.is_empty()) {
            return Err(StateError::Integrity(
                "incomplete final streaming capture".into(),
            ));
        }
        if receipt.done {
            receipt.completed_lease = Some(lease.root().to_path_buf());
        }
        sender
            .blocking_send(Ok(receipt))
            .map_err(|_| cancellation_error())?;
        if done {
            return Ok(None);
        }
    }
    // Frozen ranges cap completions at BATCH_FILES (1,024). Keep that bounded
    // metadata together instead of forcing tiny/empty files through four
    // separate CAS/checkpoint/queue turns per range. Payloads still flush at
    // SEGMENT_BYTES, including before large-file EOF.

    Ok(Some(RangeState {
        directory,
        lease,
        sequence,
        completed,
        prefix,
    }))
}

#[allow(clippy::too_many_arguments)]
fn resume_range(
    saved: RangeState,
    operation: Uuid,
    work: usize,
    state: &State,
    master: &MasterKey,
    counters: &Counters,
    cancelled: &(dyn Fn() -> bool + Sync),
    sender: &tokio::sync::mpsc::Sender<Result<Receipt>>,
    sources: &dyn Fn(usize) -> Result<(std::fs::File, CaptureMetadata)>,
) -> Result<()> {
    let RangeState {
        directory,
        lease,
        mut sequence,
        completed,
        mut prefix,
    } = saved;
    let range = state.ranges[work];
    let aad = |name: &str| format!("backup-stream:{operation}:capture:{work}:{name}");
    let mut chunker = ChunkFileReader::default();
    let mut permit = Some(counters.admission.enter());
    let mut pending = Receipt {
        completed_lease: None,
        chunks: Vec::new(),
        files: Vec::new(),
        done: false,
    };
    let mut pending_bytes = 0u64;
    let mut flush = |pending: &mut Receipt| -> Result<()> {
        if cancelled() {
            return Err(cancellation_error());
        }
        if pending.chunks.is_empty() && pending.files.is_empty() && !pending.done {
            return Ok(());
        }
        let durable = Instant::now();
        // EOF/file-only receipts can reference only earlier durable chunks (or
        // empty files). Do not turn an already authoritative CAS barrier into
        // another seal/directory-sync cycle when no inputs have been appended.
        if !pending.chunks.is_empty() {
            lease.checkpoint()?;
            #[cfg(test)]
            counters.capture_checkpoints.fetch_add(1, Ordering::Relaxed);
        }
        write_batch(
            &directory.join(format!("{sequence}.enc")),
            &aad(&sequence.to_string()),
            master,
            pending,
        )?;
        #[cfg(test)]
        counters.capture_receipts.fetch_add(1, Ordering::Relaxed);
        counters
            .capture_durability_us
            .fetch_add(durable.elapsed().as_micros() as u64, Ordering::Relaxed);
        sequence += 1;
        counters.durable_bytes.fetch_add(
            pending
                .chunks
                .iter()
                .map(|c| c.source.len().unwrap_or(0))
                .sum(),
            Ordering::Relaxed,
        );
        let wait = Instant::now();
        let mut receipt = std::mem::replace(
            pending,
            Receipt {
                completed_lease: None,
                chunks: Vec::new(),
                files: Vec::new(),
                done: false,
            },
        );
        if receipt.done {
            receipt.completed_lease = Some(lease.root().to_path_buf());
        }
        sender
            .blocking_send(Ok(receipt))
            .map_err(|_| cancellation_error())?;
        counters
            .capture_wait_us
            .fetch_add(wait.elapsed().as_micros() as u64, Ordering::Relaxed);
        permit = permit.take().map(|lane| lane.rebalance());
        Ok(())
    };
    let mut direct = noland_cas::direct::DirectReader::default();
    for index in (range.0..range.1).filter(|index| !completed.contains(index)) {
        let (mut source, metadata) = sources(index)?;
        if cancelled() {
            return Err(cancellation_error());
        }
        let (job, identity) = &state.jobs[index];
        if !noland_snapshot::same_file_identity(&metadata, &capture_metadata(&source)?) {
            return Err(StateError::Conflict(
                "queued source changed before capture".into(),
            ));
        }
        let old = prefix.remove(&index).unwrap_or_default();
        let offset = old
            .iter()
            .try_fold(0u64, |sum, c| Ok::<_, StateError>(sum + c.source.len()?))?;
        if offset > metadata.len() {
            return Err(StateError::Integrity(
                "capture prefix exceeds source size".into(),
            ));
        }
        let view = if !job.native_direct
            && job.staged.is_none()
            && !noland_cas::is_small_file(identity.size)
        {
            // Keep transient CoW artifacts beneath the operation-owned capture
            // tree so crash leftovers remain covered by retry cleanup too.
            noland_snapshot::create_cow_file_view(&directory.join("cow"), &job.source, &source)?
        } else {
            None
        };
        let _cleanup = view.as_ref().map(|view| SnapshotCleanup(view.root.clone()));
        let mut view_source = match &view {
            Some(view) => Some(open_regular_nofollow(&view.mappings[0].staged)?),
            None => None,
        };
        let captured_source = view_source.as_mut().unwrap_or(&mut source);
        let captured_identity = if view.is_some() {
            capture_metadata(captured_source)?
        } else {
            metadata.clone()
        };
        if offset != 0 {
            captured_source.seek(SeekFrom::Start(offset))?;
        }
        let started = Instant::now();
        let mut chunk_index = 0;
        let mut captured_bytes = 0u64;
        let mut on_chunk = |chunk: &ChunkRef, payload: &[u8]| {
            if cancelled() {
                return Err(cancellation_error());
            }
            captured_bytes = captured_bytes
                .checked_add(chunk.size)
                .ok_or_else(|| StateError::Integrity("streaming capture length overflow".into()))?;
            if captured_bytes > identity.size {
                return Err(StateError::Conflict(
                    "streaming source grew during capture".into(),
                ));
            }
            if let Some(previous) = old.get(chunk_index) {
                if previous.hash != chunk.hash || previous.source.len()? != chunk.size {
                    return Err(StateError::Integrity(
                        "captured prefix changed chunk boundaries".into(),
                    ));
                }
            } else {
                if pending_bytes > 0 && pending_bytes.saturating_add(chunk.size) > SEGMENT_BYTES {
                    flush(&mut pending)?;
                    pending_bytes = 0;
                }
                let stored = lease.capture_streaming_prehashed(&chunk.hash, payload)?;
                pending.chunks.push(CapturedChunk {
                    file: index,
                    hash: chunk.hash.clone(),
                    source: stored.source,
                    lease: lease.root().to_path_buf(),
                    small_save: noland_cas::is_small_file(identity.size)
                        && matches!(
                            job.association.semantic_role,
                            SemanticRole::UserState | SemanticRole::Secret
                        ),
                });
                pending_bytes += chunk.size;
                if pending_bytes >= SEGMENT_BYTES {
                    flush(&mut pending)?;
                    pending_bytes = 0;
                }
            }
            chunk_index += 1;
            Ok(())
        };
        // Fresh native reads share the portable worker. Prefix replay remains
        // the legacy authenticated journal adapter, not fresh capture policy.
        let summary = if job.native_direct && old.is_empty() {
            direct.capture(
                &mut *captured_source,
                identity.size,
                usize::MAX,
                &counters.read_bytes,
                &mut on_chunk,
            )?
        } else if old.is_empty() && noland_cas::is_small_file(identity.size) {
            let summary = chunker.chunk_open_file(captured_source, &mut on_chunk)?;
            counters
                .read_bytes
                .fetch_add(summary.size, Ordering::Relaxed);
            summary
        } else {
            let input = PrefixReader {
                file: &mut *captured_source,
                prefix: old.iter(),
                reader: ChunkSourceReader::default(),
                bytes: Vec::new(),
                offset: 0,
                counters,
                cancelled,
            };
            // Bound live growth even before FastCDC emits its next chunk. One
            // extra byte detects append races; never hash an unbounded writer.
            let limit = identity
                .size
                .checked_add(1)
                .ok_or_else(|| StateError::Integrity("streaming input length overflow".into()))?;
            chunker.chunk_reader(input.take(limit), &mut on_chunk)?
        };
        #[cfg(test)]
        if let Some(hooks) = &counters.hooks {
            hooks.after_source(index, cancelled)?;
        }
        // For a non-CoW read, captured_source is the original held descriptor:
        // one post-read identity check covers both, without dup/fstat/fstat.
        let captured_unchanged = noland_snapshot::same_file_identity(
            &captured_identity,
            &capture_metadata(captured_source)?,
        );
        let source_identity = Identity::read(job)?;
        #[cfg(test)]
        counters.source_opens.fetch_add(1, Ordering::Relaxed);
        if chunk_index < old.len()
            || !captured_unchanged
            || (view.is_some()
                && !noland_snapshot::same_file_identity(&metadata, &capture_metadata(&source)?))
            || !identity.matches_current(&source_identity)
            || summary.size != identity.size
        {
            return Err(StateError::Conflict(
                "streaming source changed during capture; no backup was committed".into(),
            ));
        }
        pending.files.push((
            index,
            file_result(job.clone(), &metadata, summary, elapsed_ms(started)),
        ));
    }
    if !prefix.is_empty() {
        return Err(StateError::Integrity("unconsumed capture prefix".into()));
    }
    pending.done = true;
    flush(&mut pending)
}

fn file_result(
    job: HashJob,
    metadata: &CaptureMetadata,
    summary: ChunkStreamResult,
    elapsed: u64,
) -> HashResult {
    let mut record = job.record;
    record.size = Some(summary.size.min(i64::MAX as u64) as i64);
    record.mtime_ns = metadata_mtime_ns(metadata);
    record.content_hash = Some(summary.file_hash.clone());
    #[cfg(unix)]
    {
        record.inode = Some(metadata.ino().min(i64::MAX as u64) as i64);
        record.mount_id = Some(metadata.dev().min(i64::MAX as u64) as i64);
        record.mode = Some(metadata.mode() as i64);
        record.uid = Some(metadata.uid() as i64);
        record.gid = Some(metadata.gid() as i64);
    }
    let manifest_file = ManifestFile {
        logical_root: job.logical.logical_root.as_token(),
        relative_path: job.logical.relative_path,
        source_path_hint: Some(record.canonical_path.clone()),
        file_type: "file".into(),
        size: summary.size,
        file_hash: summary.file_hash,
        chunks: summary.chunks,
        mode: record.mode.and_then(|v| v.try_into().ok()),
        mtime_ns: record.mtime_ns,
        uid: record.uid.and_then(|v| v.try_into().ok()),
        gid: record.gid.and_then(|v| v.try_into().ok()),
        symlink_target: None,
        persistence_class: job.association.persistence_class,
        semantic_role: job.association.semantic_role,
        association_confidence: job.association.confidence,
        shared_app_ids: job.shared_app_ids,
    };
    let mut file_state = file_state_from_manifest(&job.app_id, &manifest_file, &record);
    if job.staged.is_some() {
        file_state.trust = FileStateTrust::VerifyRequired;
    }
    HashResult {
        snapshot_duration_ms: elapsed,
        consistency: ConsistencyKind::Snapshot,
        // Use the checked pre-read observation, including for historical plans
        // whose saved identity predates native receipt stamps. No extra stat.
        native_stamp: capture_stamp(metadata).ok(),
        file_state,
        metrics: HashMetricsDelta {
            bytes_hashed: manifest_file.size,
            ..Default::default()
        },
        manifest_file,
        new_chunks: Vec::new(),
        remote_entries: Vec::new(),
        cas_observations: Vec::new(),
        small_file_chunk_hashes: Vec::new(),
    }
}

fn seal_task(
    agent: &StateAgent,
    master: &MasterKey,
    operation: Uuid,
    directory: &Path,
    output: &Path,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
) -> Result<Seal> {
    // A newly created private directory must finish its strict ACL and
    // durability checks before another codec can create a child in it.
    // Pack creation still independently checks the live native boundary.
    noland_cas::native::ensure_private_directory(output)?;
    let (directory, output, master) = (directory.to_owned(), output.to_owned(), master.clone());
    let cas_root = agent.config.paths.cache.join("cas/chunks");
    let operations = agent.operations.clone();
    Ok(Arc::new(move |plan| {
        if stop.load(Ordering::Acquire) || operations.cancel_requested(operation) {
            return Err(cancellation_error());
        }
        let active = counters.active_codecs.fetch_add(1, Ordering::Relaxed) + 1;
        counters.peak_codecs.fetch_max(active, Ordering::Relaxed);
        let started = Instant::now();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            #[cfg(test)]
            if let Some(hooks) = &counters.hooks {
                hooks.before_codec(plan.index, &stop)?;
            }
            let cas = LocalCas::new(&cas_root)?;
            let mut checked = HashMap::new();
            let mut checked_leases = HashSet::new();
            for chunk in &plan.chunks {
                // All inputs crossed the durable plan barrier. Validate
                // each distinct lease's ancestors once for this plan;
                // source bounds and authenticated payload reads remain
                // mandatory for every individual chunk.
                if checked_leases.insert(chunk.lease.as_path()) {
                    packing::validate_lease(&cas, &chunk.lease)?;
                    #[cfg(test)]
                    counters.lease_validations.fetch_add(1, Ordering::Relaxed);
                }
                packing::validate_source(
                    &cas,
                    &chunk.lease,
                    &chunk.hash,
                    &chunk.source,
                    &mut checked,
                )?;
            }
            let mut stats = noland_pack::CodecStats::default();
            let mut packs = noland_pack::pack_sources(
                &output,
                &master,
                plan.chunks.iter().map(|c| (c.hash.clone(), &c.source)),
                |_| stop.load(Ordering::Acquire) || operations.cancel_requested(operation),
                constants::PACK_MAX,
                constants::PACK_MAX,
                &mut stats,
            )?;
            counters
                .compression_us
                .fetch_add(stats.compression.as_micros() as u64, Ordering::Relaxed);
            counters
                .saved_bytes
                .fetch_add(stats.saved, Ordering::Relaxed);
            counters
                .verified_bytes
                .fetch_add(stats.verified_bytes, Ordering::Relaxed);
            // Cancellation in the pack API skips remaining inputs. Such
            // a partial pack must never become this plan's durable receipt.
            if stop.load(Ordering::Acquire) || operations.cancel_requested(operation) {
                for pack in packs {
                    let _ = std::fs::remove_file(pack.path);
                }
                return Err(cancellation_error());
            }
            if packs.len() != 1 {
                return Err(StateError::Integrity(
                    "streaming plan produced multiple packs".into(),
                ));
            }
            let pack = packs.pop().unwrap();
            if pack.entries.len() != plan.chunks.len()
                || pack
                    .entries
                    .iter()
                    .zip(&plan.chunks)
                    .any(|(entry, chunk)| entry.chunk_hash != chunk.hash)
            {
                return Err(StateError::Integrity(
                    "sealed stream pack differs from plan".into(),
                ));
            }
            packing::write_receipt(
                &directory.join("sealed").join(format!("{}.enc", plan.index)),
                &master,
                &format!("backup-stream:{operation}:sealed:{}", plan.index),
                &pack,
            )?;
            #[cfg(test)]
            if let Some(hooks) = &counters.hooks {
                hooks.sealed(plan.index);
            }
            Ok((plan.index, pack, elapsed_ms(started)))
        }))
        .unwrap_or_else(|_| Err(StateError::Storage("pack worker panicked".into())));
        counters.active_codecs.fetch_sub(1, Ordering::Relaxed);
        result
    }))
}

#[cfg(test)]
fn pack_workers(
    agent: &StateAgent,
    master: &MasterKey,
    operation: Uuid,
    directory: &Path,
    output: &Path,
    count: usize,
    capacity: usize,
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
) -> CaptureWorkers {
    let (_, receiver) = tokio::sync::mpsc::channel(1);
    let (results, sealed) = tokio::sync::mpsc::channel(capacity);
    let mut pool = CaptureWorkers {
        queue: WorkQueue::new(0, 0, capacity),
        receiver,
        sealed,
        stop: stop.clone(),
        threads: Vec::new(),
        sources: None,
    };
    let seal = seal_task(
        agent,
        master,
        operation,
        directory,
        output,
        counters.clone(),
        stop,
    )
    .unwrap();
    start_lanes(&mut pool, count, counters, Some(seal), results);
    pool
}

fn load_plans(directory: &Path, master: &MasterKey, operation: Uuid) -> Result<VecDeque<Plan>> {
    let directory = directory.join("plans");
    let mut indices = Vec::new();
    if directory.exists() {
        for entry in std::fs::read_dir(&directory)? {
            let path = entry?.path();
            if path.extension().is_some_and(|v| v == "enc") {
                indices.push(
                    path.file_stem()
                        .and_then(|v| v.to_str())
                        .and_then(|v| v.parse::<usize>().ok())
                        .ok_or_else(|| {
                            StateError::Integrity("invalid streaming plan name".into())
                        })?,
                );
            }
        }
    }
    indices.sort_unstable();
    let mut plans = VecDeque::new();
    for (expected, index) in indices.into_iter().enumerate() {
        if expected != index {
            return Err(StateError::Integrity("streaming plan sequence gap".into()));
        }
        let plan: Plan = read(
            &directory.join(format!("{index}.enc")),
            master,
            &format!("backup-stream:{operation}:plan:{index}"),
        )?
        .ok_or_else(|| StateError::Integrity("missing streaming plan".into()))?;
        if plan.index != index || plan.chunks.is_empty() || plan.bytes()? > constants::PACK_MAX {
            return Err(StateError::Integrity("invalid streaming plan".into()));
        }
        plans.push_back(plan);
    }
    Ok(plans)
}

fn validate_resume_capture(
    directory: &Path,
    state: &State,
    master: &MasterKey,
    operation: Uuid,
) -> Result<()> {
    for work in 0..state.ranges.len() {
        let path = directory.join("capture").join(work.to_string());
        if !path.exists() {
            continue;
        }
        // A published capture directory always has a durable lease identity.
        // Never create a replacement lease when retry metadata was lost or
        // corrupted: existing plans may still reference its immutable inputs.
        read::<PathBuf>(
            &path.join("lease.enc"),
            master,
            &format!("backup-stream:{operation}:capture:{work}:lease"),
        )?
        .ok_or_else(|| StateError::Integrity("missing streaming capture lease receipt".into()))?;
        let mut indices = Vec::new();
        for entry in std::fs::read_dir(&path)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            if name == "lease.enc" || !name.ends_with(".enc") {
                continue;
            }
            indices.push(
                name.trim_end_matches(".enc")
                    .parse::<usize>()
                    .map_err(|_| {
                        StateError::Integrity("invalid streaming capture receipt name".into())
                    })?,
            );
        }
        indices.sort_unstable();
        let mut done = false;
        for (expected, index) in indices.into_iter().enumerate() {
            if index != expected || done {
                return Err(StateError::Integrity(
                    "streaming capture receipt sequence gap".into(),
                ));
            }
            let receipt: Receipt = read(
                &path.join(format!("{index}.enc")),
                master,
                &format!("backup-stream:{operation}:capture:{work}:{index}"),
            )?
            .ok_or_else(|| StateError::Integrity("missing streaming capture receipt".into()))?;
            done = receipt.done;
        }
    }
    Ok(())
}

fn accept_sealed(
    result: Result<(usize, BuiltPack, u64)>,
    reserved: &mut HashMap<usize, u64>,
    ready: &mut VecDeque<Ready>,
    prepared: &mut PreparedBackup,
    prepared_bytes: &mut u64,
) -> Result<()> {
    let (index, pack, milliseconds) = result?;
    let reservation = reserved
        .get_mut(&index)
        .ok_or_else(|| StateError::Integrity("unexpected sealed pack".into()))?;
    if pack.bytes > *reservation {
        return Err(StateError::Integrity(
            "sealed pack exceeds its reservation".into(),
        ));
    }
    *reservation = pack.bytes;
    prepared.metrics.packing_duration_ms += milliseconds;
    prepared.metrics.bytes_packed += pack.bytes;
    *prepared_bytes += pack.bytes;
    ready.push_back(Ready::new(index, pack));
    Ok(())
}

fn extend_details(target: &mut serde_json::Value, details: serde_json::Value) {
    if let (serde_json::Value::Object(target), serde_json::Value::Object(details)) =
        (target, details)
    {
        target.extend(details);
    }
}

pub(super) async fn run_with_repository_claim(
    agent: &StateAgent,
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    operation: Uuid,
    prepared: &mut PreparedBackup,
    current: preparation::Budget,
    state: State,
    first_repository_claim: Option<&noland_storage::RemoteKey>,
) -> Result<()> {
    if first_repository_claim.is_some() && state.retry_storage.is_none() {
        return Err(StateError::Conflict(
            "missing-catalog retry requires a streaming retry checkpoint".into(),
        ));
    }
    if state.retry_storage.is_some() {
        #[cfg(unix)]
        return retry::run_with_repository_claim(
            agent,
            provider,
            master,
            operation,
            prepared,
            current,
            state,
            first_repository_claim,
        )
        .await;
        #[cfg(not(unix))]
        return Err(StateError::Invalid(
            "Unix retry-storage format on unsupported host".into(),
        ));
    }
    run_with_counters(
        agent,
        provider,
        master,
        operation,
        prepared,
        current,
        state,
        Arc::new(Counters::default()),
    )
    .await
}

// As with the owned worker entry points above, keep dependencies, frozen state,
// live admission and instrumentation explicit without changing checkpoint data.
#[allow(clippy::too_many_arguments)]
async fn run_with_counters(
    agent: &StateAgent,
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    operation: Uuid,
    prepared: &mut PreparedBackup,
    current: preparation::Budget,
    mut state: State,
    counters: Arc<Counters>,
) -> Result<()> {
    // A restart can have less memory or a newly active game. Frozen input/pack
    // identities survive retry; the saved worker count is only an upper bound.
    state.budget = state.budget.admitted(current);
    let directory = prepared_backup_path(agent, operation).with_extension("stream");
    if let Some(mut record) = agent.db.get_operation(operation)? {
        persist_operation(
            agent,
            &mut record,
            BackupState::CapturingAndUploading,
            &prepared.metrics,
        )?;
    }
    let output = agent
        .config
        .paths
        .packs
        .join(prepared.manifest.bundle_id.to_string());
    let tuning = provider.transfer_tuning().normalized();
    let slots = upload_slots(&tuning);
    // This budget covers compression + ready + active uploads, independently of
    // CPU worker count. Capture queues have their own bounded segment admission.
    let byte_limit = tuning.max_bulk_bytes;
    let requested_target = std::env::var("NOLAND_STREAM_PACK_MIB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| matches!(v, 128 | 256 | 512))
        .map(|v| v * 1024 * 1024)
        .unwrap_or(PACK_BYTES);
    let limits = Limits::new(slots, byte_limit, requested_target);
    let capacity = limits.capacity;
    let pack_max = limits.pack_max;
    let pack_target = limits.target;
    let group_limit = limits.group_limit(provider).min(tuning.max_bulk_files);
    let mut plans = load_plans(&directory, master, operation)?
        .into_iter()
        .map(QueuedPlan::new)
        .collect::<Result<VecDeque<_>>>()?;
    let codec_jobs = codec_job_bound(
        state.jobs.iter().map(|(_, identity)| identity.size),
        plans.len(),
    );
    let mut ceilings =
        WorkerCeilings::for_work(state.budget, state.ranges.len(), codec_jobs, capacity);
    // Old captures and explicit overrides retain their per-role ceilings.
    // Automatically admitted captures save an aggregate workspace budget.
    let mut width = ceilings.readers + ceilings.codecs;
    if state.elastic && preparation::Budget::automatic_limits() {
        let budget = state.budget.hashing + state.budget.packing;
        let readers = budget.saturating_sub(1).min(noland_cas::held::MAX_READERS);
        ceilings = WorkerCeilings::for_work(
            preparation::Budget {
                hashing: readers,
                packing: budget,
            },
            state.ranges.len(),
            codec_jobs,
            capacity,
        );
        width = budget.min(ceilings.readers + ceilings.codecs);
    }
    // Recovery validates persisted metadata/ciphertext before remote effects.
    // New capture still streams immediately; this only walks existing receipts.
    validate_resume_capture(&directory, &state, master, operation)?;
    let mut sealed = HashMap::new();
    for queued in &plans {
        let plan = &queued.plan;
        if let Some(pack) = packing::read_receipt(
            &directory.join("sealed").join(format!("{}.enc", plan.index)),
            master,
            &format!("backup-stream:{operation}:sealed:{}", plan.index),
        )? {
            packing::validate_receipt(
                agent,
                operation,
                &output,
                plan.chunks.iter().map(|chunk| chunk.hash.as_str()),
                constants::PACK_MAX,
                &pack,
            )?;
            if pack.bytes > queued.bytes {
                return Err(StateError::Integrity(
                    "retained pack exceeds its frozen plaintext bound".into(),
                ));
            }
            sealed.insert(plan.index, pack);
        }
    }
    let mut next_plan = plans.len();
    let mut seen = prepared
        .pack_index
        .iter()
        .map(|p| p.chunk_hash.clone())
        .collect::<HashSet<_>>();
    for queued in &plans {
        seen.extend(queued.plan.chunks.iter().map(|c| c.hash.clone()));
    }
    let binding = match repository_cache_binding(provider.storage_identity(), master) {
        Some(binding)
            if agent
                .db
                .has_remote_content(&binding, ContentObjectKind::Chunk)? =>
        {
            Some(binding)
        }
        _ => None,
    };
    // One ordered consumer, unlike parallel point lookups. Hold only
    // this batch across a builder flush and move hits into the final index.
    let remote = binding.map(|binding| {
        scoped_index::ScopedIndex::new(agent.db.clone(), binding, master.clone(), Utc::now())
    });
    let mut hints = HashMap::new();
    let mut window_left = 0usize;
    let state = Arc::new(state);
    let stop = Arc::new(AtomicBool::new(false));
    let seal = seal_task(
        agent,
        master,
        operation,
        &directory,
        &output,
        counters.clone(),
        stop.clone(),
    )?;
    let mut capture = prepare_workers(
        agent,
        operation,
        master,
        state.clone(),
        &directory,
        counters.clone(),
        stop.clone(),
        ceilings,
        width,
        capacity,
        Some(seal),
    );
    let session =
        noland_storage::PackUploadSession::new(provider, Some(&agent.db), Some(operation))
            .with_staged_packs(output.clone())
            .with_executor(capture.queue.clone());
    let mut uploads = noland_storage::RollingUploadWindow::new(slots, byte_limit);
    let mut plan_writer = PlanWriter::new(
        &directory,
        master,
        operation,
        stop,
        counters.clone(),
        capture.queue.clone(),
    );
    let mut plan_persisting = false;
    let mut plan_persist_ms = 0u64;
    let mut overlapped_records = 0u64;
    let source_bytes = state.jobs.iter().map(|(_, i)| i.size).sum::<u64>();
    let mut preparing =
        Box::pin(async { tokio::join!(session.prepare(), provider.prepare_upload(source_bytes)) });
    let adaptive = std::env::var_os("NOLAND_STREAM_PACK_MIB").is_none();
    let mut profile = provider.upload_feedback();
    let mut refresh = Instant::now();
    let mut live_target = pack_target;
    let mut prepared_remote = false;
    let mut prepare_started = false;
    let mut capture_closed = false;
    let mut pending_chunks = VecDeque::<CapturedChunk>::new();
    let mut builders: [Vec<CapturedChunk>; BUILDERS] = Default::default();
    let mut builder_bytes = [PACK_HEADER_BYTES; BUILDERS];
    let mut builder_started: [Option<Instant>; BUILDERS] = [None; BUILDERS];
    let mut owners = [None; BUILDERS];
    let mut file_switches = 0u64;
    let mut dedicated_records = 0u64;
    let mut ready = VecDeque::<Ready>::new();
    // These reservations are owned by sealing/ready items only. On upload
    // launch they move to the rolling window; partial durable receipts release
    // capacity there, without waiting for the remaining group members.
    let mut reserved = HashMap::<usize, u64>::new();
    let mut codec_count = 0usize;
    let mut leases = HashSet::new();
    let mut completed_files = noland_state_core::transfer_clock::Completions::new(state.jobs.len());
    let mut governor = noland_state_core::transfer_clock::UploadClock::new(
        ceilings.readers,
        capacity,
        ceilings.codecs,
        slots,
    )
    .with_width(width);
    let mut prepared_bytes = 0u64;
    let started = Instant::now();
    // Scheduler admission/reservation diagnostics, not socket counts or the
    // time of a network first byte.
    let mut first_upload_ms = None;
    let mut upload_started = None;
    let mut upload_active_ms = 0u64;
    let base_files = prepared.manifest.files.len() as u64;
    let base_bytes = prepared.manifest.files.iter().map(|f| f.size).sum::<u64>();
    let mut peak_uploads = 0;
    let mut peak_reserved_bytes = 0;
    let mut peak_reserved_count = 0;
    let mut peak_ready = 0;
    let mut peak_group_size = 0;
    let mut upload_groups = 0;
    let mut grouped_packs = 0;
    let mut ready_wait_us = 0u64;
    let mut max_ready_wait_us = 0u64;
    let mut codec_backpressure = WaitTime::default();
    let mut upload_backpressure = WaitTime::default();
    // Completion-to-next-admission latency includes waiting for upstream work;
    // it is intentionally not reported as transport or network latency.
    let mut refill_since: Option<Instant> = None;
    let mut completion_to_refill_us = 0u64;
    let mut max_completion_to_refill_us = 0u64;
    let mut refill_samples = 0;
    let mut last_loop = Instant::now();
    let mut slot_starvation_ms = 0u64;
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if refresh.elapsed() >= Duration::from_secs(1) {
            profile = provider.upload_feedback();
            refresh = Instant::now();
        }
        if adaptive {
            live_target = profile.map_or(pack_target, |p| p.provider_pack_target(pack_target, provider.capabilities()));
        }
        governor.provider_capacity(profile.map_or(slots, |p| p.slots));
        let transferring = uploads.len();
        let before = counters.admission.current();
        if !plans.is_empty() && !capture_closed {
            governor.remaining_readers(capture.queue.remaining_readers());
        }
        let [_, plan_limit, seal_limit, transfer_limit] = governor.sample_work(
            &counters.admission,
            Instant::now(),
            capture_closed,
            !capture.receiver.is_empty(),
            codec_count,
            transferring,
            ready.len(),
            plans.len() + usize::from(plan_persisting),
        );
        if counters.admission.current() != before {
            capture.queue.changed();
        }
        if transferring < transfer_limit && ready.is_empty() && !capture_closed {
            slot_starvation_ms += elapsed_ms(last_loop);
        }
        last_loop = Instant::now();
        let mut advanced = false;
        if agent.operations.cancel_requested(operation) {
            return Err(cancellation_error());
        }
        if capture.stop.load(Ordering::Acquire) {
            // A failed reader may be behind a full receipt channel. Plans
            // abandoned by the stopped pool cannot free that channel.
            while let Some(receipt) = capture.receiver.recv().await {
                receipt?;
            }
            return Err(StateError::Storage(
                "capture stopped without a result".into(),
            ));
        }
        // Fill the next metadata builder during the preceding plan's fsync.
        // There is still only one writer and only acknowledged plans can seal.
        if plans.len() + usize::from(plan_persisting) < plan_limit {
            if window_left == 0 && !pending_chunks.is_empty() {
                window_left = pending_chunks.len().min(scoped_index::PREFETCH_HASHES);
                if let Some(remote) = &remote {
                    hints = remote.window(
                        pending_chunks
                            .iter()
                            .take(window_left)
                            .filter(|chunk| !seen.contains(&chunk.hash))
                            .map(|chunk| chunk.hash.as_str())
                            .collect(),
                    )?;
                }
            }
            while window_left != 0 {
                window_left -= 1;
                let Some(chunk) = pending_chunks.pop_front() else {
                    break;
                };
                if seen.contains(&chunk.hash) {
                    prepared.metrics.num_chunks_reused += 1;
                    continue;
                }
                if let Some(entry) = hints.remove(&chunk.hash) {
                    native_parity::validate_chunk_location(
                        &ChunkRef {
                            hash: chunk.hash.clone(),
                            size: chunk.source.len()?,
                        },
                        &entry,
                    )?;
                    seen.insert(chunk.hash.clone());
                    prepared.metrics.num_remote_index_hits += 1;
                    prepared.metrics.num_chunks_reused += 1;
                    prepared.pack_index.push(entry);
                    continue;
                }
                let size = state
                    .jobs
                    .get(chunk.file)
                    .ok_or_else(|| {
                        StateError::Integrity("capture file outside frozen plan".into())
                    })?
                    .1
                    .size;
                let kind = builder_for(&owners, chunk.file, size, chunk.small_save);
                let target = if kind == 1 {
                    (16 * 1024 * 1024).min(pack_target)
                } else if next_plan == 0 {
                    FIRST_PACK_BYTES.min(pack_target)
                } else {
                    live_target
                };
                let record_bytes = chunk.source.len()? + CHUNK_RECORD_BYTES;
                if PACK_HEADER_BYTES + record_bytes > pack_max {
                    return Err(StateError::Invalid(
                        "streaming chunk exceeds transfer byte budget".into(),
                    ));
                }
                if !builders[kind].is_empty()
                    && builder_bytes[kind] + record_bytes > target.min(pack_max)
                {
                    window_left += 1;
                    pending_chunks.push_front(chunk);
                    if plan_persisting {
                        break;
                    }
                    let plan = Plan {
                        index: next_plan,
                        chunks: std::mem::take(&mut builders[kind]),
                    };
                    plan_writer.submit(plan)?;
                    plan_persisting = true;
                    next_plan += 1;
                    builder_bytes[kind] = PACK_HEADER_BYTES;
                    owners[kind] = None;
                    builder_started[kind] = None;
                    advanced = true;
                    break;
                }
                seen.insert(chunk.hash.clone());
                prepared.metrics.num_chunks_created += 1;
                builder_bytes[kind] += record_bytes;
                builder_started[kind].get_or_insert_with(Instant::now);
                file_switches += u64::from(owners[kind].is_some_and(|id| id != chunk.file));
                dedicated_records += u64::from(kind >= 2);
                owners[kind] = Some(chunk.file);
                overlapped_records += u64::from(plan_persisting);
                builders[kind].push(chunk);
                if !plan_persisting && builder_bytes[kind] >= target {
                    let plan = Plan {
                        index: next_plan,
                        chunks: std::mem::take(&mut builders[kind]),
                    };
                    plan_writer.submit(plan)?;
                    plan_persisting = true;
                    next_plan += 1;
                    builder_bytes[kind] = PACK_HEADER_BYTES;
                    owners[kind] = None;
                    builder_started[kind] = None;
                    advanced = true;
                    break;
                }
            }
            if !plan_persisting && pending_chunks.is_empty() {
                for kind in 0..BUILDERS {
                    if plans.len() < plan_limit
                        && scheduler::partial_builder_due(
                            !builders[kind].is_empty(),
                            capture_closed,
                            builder_started[kind].map(|start| {
                                #[cfg(test)]
                                if let Some(age) = agent.streaming_partial_builder_age {
                                    return age;
                                }
                                start.elapsed()
                            }),
                        )
                    {
                        let plan = Plan {
                            index: next_plan,
                            chunks: std::mem::take(&mut builders[kind]),
                        };
                        plan_writer.submit(plan)?;
                        plan_persisting = true;
                        next_plan += 1;
                        builder_bytes[kind] = PACK_HEADER_BYTES;
                        owners[kind] = None;
                        builder_started[kind] = None;
                        advanced = true;
                        break;
                    }
                }
            }
        }
        while let Some(queued) = plans.front() {
            // A retained compressed pack may fit a smaller transfer budget even
            // when its original plaintext estimate does not. Never rebuild it
            // to adopt a new target or change its ciphertext identity.
            let bytes = match sealed.get(&queued.plan.index) {
                Some(pack) => pack.bytes,
                None => queued.bytes,
            };
            if bytes > byte_limit {
                return Err(StateError::Invalid(
                    "retained streaming plan exceeds transfer byte budget".into(),
                ));
            }
            let (reserved_count, reserved_bytes) = reservation_snapshot(&reserved, &uploads);
            if codec_count >= seal_limit && !sealed.contains_key(&queued.plan.index) {
                break;
            }
            if reserved_count < plan_limit && reserved_bytes.saturating_add(bytes) <= byte_limit {
                let plan = plans.pop_front().unwrap().plan;
                reserved.insert(plan.index, bytes);
                advanced = true;
                peak_reserved_bytes = peak_reserved_bytes.max(reserved_bytes + bytes);
                peak_reserved_count = peak_reserved_count.max(reserved_count + 1);
                if let Some(pack) = sealed.remove(&plan.index) {
                    prepared_bytes += pack.bytes;
                    ready.push_back(Ready::new(plan.index, pack));
                    peak_ready = peak_ready.max(ready.len());
                } else {
                    capture.queue.submit(plan)?;
                    codec_count += 1;
                }
            } else {
                break;
            }
        }
        // Other codecs can have sealed while the previous event was being
        // handled. Include those already-ready objects in this request, but
        // never wait for another codec merely to make a larger group.
        while codec_count > 0 {
            match capture.sealed.try_recv() {
                Ok(result) => {
                    codec_count -= 1;
                    accept_sealed(
                        result,
                        &mut reserved,
                        &mut ready,
                        prepared,
                        &mut prepared_bytes,
                    )?;
                    peak_ready = peak_ready.max(ready.len());
                    advanced = true;
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    return Err(StateError::Storage("pack workers stopped".into()));
                }
            }
        }
        // A sealed-only tail has no future codec input to protect. Release the
        // soft lookahead, but never the absolute object/byte bound; otherwise
        // old frozen packs can leave a usable upload slot idle until a peer exits.
        let prepare_more = !capture_closed
            || !pending_chunks.is_empty()
            || builders.iter().any(|builder| !builder.is_empty())
            || !plans.is_empty()
            || plan_persisting
            || codec_count > 0;
        while uploads.len() < transfer_limit {
            let available = transfer_limit - uploads.len();
            let Some(group) = enqueue_ready_group(
                &mut ready,
                &mut reserved,
                &mut uploads,
                &limits,
                group_limit.min(available),
                prepare_more,
                &session,
            )?
            else {
                break;
            };
            let count = group.count;
            ready_wait_us = ready_wait_us.saturating_add(group.ready_wait_us);
            max_ready_wait_us = max_ready_wait_us.max(group.max_ready_wait_us);
            first_upload_ms.get_or_insert(elapsed_ms(started));
            upload_started.get_or_insert_with(Instant::now);
            if let Some(since) = refill_since.take() {
                let wait = since.elapsed().as_micros() as u64;
                completion_to_refill_us = completion_to_refill_us.saturating_add(wait);
                max_completion_to_refill_us = max_completion_to_refill_us.max(wait);
                refill_samples += 1;
            }
            peak_group_size = peak_group_size.max(count);
            upload_groups += 1;
            if count > 1 {
                grouped_packs += count;
            }
            peak_uploads = peak_uploads.max(uploads.len());
            advanced = true;
        }
        let (reserved_count, reserved_bytes) = reservation_snapshot(&reserved, &uploads);
        peak_reserved_count = peak_reserved_count.max(reserved_count);
        peak_reserved_bytes = peak_reserved_bytes.max(reserved_bytes);
        codec_backpressure.set(
            !plans.is_empty()
                && (reserved_count >= capacity
                    || plans.front().is_some_and(|queued| {
                        let bytes = sealed
                            .get(&queued.plan.index)
                            .map_or(queued.bytes, |pack| pack.bytes);
                        reserved_bytes.saturating_add(bytes) > byte_limit
                    })),
        );
        upload_backpressure.set(!ready.is_empty());
        let finished = capture_closed
            && pending_chunks.is_empty()
            && builders.iter().all(Vec::is_empty)
            && plans.is_empty()
            && !plan_persisting
            && codec_count == 0
            && ready.is_empty()
            && uploads.is_empty();
        if finished {
            break;
        }
        // Drain existing metadata/builders before receiving another segment.
        // Yield to uploads and compressors on every iteration, even if capture
        // is continuously ready, so neither producers nor a straggler monopolize.
        // Once started keep polling even after the last codec completes:
        // a new upload may already be waiting on the session's OnceCell.
        // An unacknowledged plan can still be cancelled without remote effects.
        prepare_started |= codec_count > 0;
        tokio::select! {
            result = &mut preparing, if prepare_started && !prepared_remote => {
                result.0?;
                profile = result.1.or(profile);
                refresh = Instant::now();
                prepared_remote = true;
            }
            receipt = capture.receiver.recv(), if !capture_closed && pending_chunks.is_empty() && plans.len() + usize::from(plan_persisting) < plan_limit => {
                match receipt {
                    None => {
                        // This receive is only enabled after the last pending
                        // chunk has entered a builder or been deduplicated.
                        completed_files.finish()?;
                        if leases.len() != state.ranges.len() {
                            return Err(StateError::Integrity("missing or duplicate capture lease".into()));
                        }
                        seen = HashSet::new();
                        capture_closed = true;
                    },
                    Some(result) => {
                        let receipt = result?;
                        if let Some(lease) = receipt.completed_lease {
                            leases.insert(lease);
                        }
                        pending_chunks.extend(receipt.chunks);
                         for (index, result) in receipt.files {
                             completed_files.accept(index)?;
                             let (job, identity) = state.jobs.get(index)
                                 .ok_or_else(|| StateError::Integrity("native receipt file index escaped frozen capture".into()))?;
                             crate::native_capture::record_file(
                                 agent, operation, &result.manifest_file,
                                 if job.staged.is_none() { identity.native_stamp.as_ref() } else { None },
                                 result.consistency == ConsistencyKind::Snapshot
                                     && result.file_state.trust == FileStateTrust::Trusted,
                             )?;
                             apply_result(prepared, result);
                        }
                    }
                }
            }
            result = plan_writer.receiver.recv(), if plan_persisting => {
                let (plan, milliseconds) = result.ok_or_else(|| StateError::Storage("streaming plan writer stopped".into()))??;
                plan_persisting = false;
                plan_persist_ms = plan_persist_ms.saturating_add(milliseconds);
                plans.push_back(QueuedPlan::new(plan)?);
            }
            result = capture.sealed.recv(), if codec_count > 0 => {
                let result = result.ok_or_else(|| StateError::Storage("pack workers stopped".into()))?;
                codec_count -= 1;
                accept_sealed(result, &mut reserved, &mut ready, prepared, &mut prepared_bytes)?;
                peak_ready = peak_ready.max(ready.len());
            }
            event = upload_event(&mut uploads), if !uploads.is_empty() => {
                refill_since.get_or_insert_with(Instant::now);
                if let UploadEvent::Completed(result) = event {
                    for (_, pack) in result? {
                        prepared.incremental += pack.bytes;
                        prepared.checksums.insert(pack.pack_id.clone(), pack.checksum);
                        prepared.pack_files.push((pack.pack_id, pack.path));
                        prepared.pack_index.extend(pack.entries.iter().cloned());
                        prepared.new_pack_entries.extend(pack.entries);
                    }
                    if uploads.is_empty() { upload_active_ms += upload_started.take().map(elapsed_ms).unwrap_or(0); }
                }
            }
            _ = tokio::time::sleep_until(governor.deadline().into()) => {},
            _ = tick.tick() => {
                let (reserved_count, reserved_bytes) = reservation_snapshot(&reserved, &uploads);
                let mut progress = agent.db.get_operation_progress(operation)?.unwrap_or_else(|| OperationProgress::new("capture_and_upload", 0));
                progress.phase = "capture_and_upload".into();
                progress.unit = Some("files".into()); progress.total_units = Some(base_files + state.jobs.len() as u64);
                progress.completed_units = base_files + completed_files.count as u64;
                progress.message = Some("Capturing, packing and uploading application files".into());
                progress.detail_json["streaming_pipeline"] = serde_json::json!({
                    "version":3, "selected_files":base_files + state.jobs.len() as u64, "source_total_bytes":base_bytes + source_bytes,
                    "reused_files":base_files, "reused_bytes":base_bytes, "capture_total_bytes":source_bytes,
                    "read_bytes":counters.read_bytes.load(Ordering::Relaxed), "replay_read_bytes":counters.replay_read_bytes.load(Ordering::Relaxed),
                    "completed_receipt_bytes":counters.completed_receipt_bytes.load(Ordering::Relaxed), "durable_bytes":counters.durable_bytes.load(Ordering::Relaxed),
                    "completed_files":completed_files.count, "prepared_bytes":prepared_bytes, "first_upload_ms":first_upload_ms,
                    "active_readers":counters.active_readers.load(Ordering::Relaxed), "reader_limit":ceilings.readers,
                    "active_codecs":counters.active_codecs.load(Ordering::Relaxed), "codec_limit":ceilings.codecs,
                    "stage_grants":counters.admission.current(),
                    "ready_packs":ready.len(), "inflight_uploads":uploads.len(), "upload_limit":slots,
                    "reserved_bytes":reserved_bytes, "reserved_byte_limit":byte_limit, "capture_wait_us":counters.capture_wait_us.load(Ordering::Relaxed),
                    "capture_queue_limit":ceilings.capture_queue, "capture_segment_bytes":SEGMENT_BYTES,
                    "codec_buffer_limit_bytes":ceilings.codecs as u64 * preparation::MEMORY_PER_WORKER,
                    "preparation_workspace_limit_bytes":width as u64 * preparation::MEMORY_PER_WORKER,
                    "retained_capture_logical_bytes":counters.durable_bytes.load(Ordering::Relaxed), "retained_ciphertext_bytes":prepared_bytes.saturating_sub(session.released_pack_bytes()),
                    "ready_ciphertext_bytes":ready.iter().map(|item| item.pack.bytes).sum::<u64>(), "active_upload_bytes":uploads.bytes(),
                    "upload_slot_starvation_ms":slot_starvation_ms,
                    "peak_uploads":peak_uploads, "peak_reserved_bytes":peak_reserved_bytes, "capture_complete":capture_closed,
                    "elapsed_ms":elapsed_ms(started), "waiting_on":if !ready.is_empty() { "upload_capacity" } else if codec_count > 0 { "compression" } else if plan_persisting { "plan_durability" } else if !capture_closed { "capture" } else { "provider_completion" }
                });
                extend_details(&mut progress.detail_json["streaming_pipeline"], serde_json::json!({
                    "worker_budget":width, "capture_durability_us":counters.capture_durability_us.load(Ordering::Relaxed),
                    "pack_target_bytes":pack_target, "live_pack_target_bytes":live_target,
                    "upload_estimated_bytes_per_sec":profile.map(|p|p.bytes_per_sec),
                    "provider_upload_slots":profile.map(|p|p.slots),
                    "preferred_upload_slots":provider.capabilities().map(|c|c.preferred_upload_concurrency),
                    "multipart_cutoff_bytes":provider.capabilities().and_then(|c|c.multipart_cutoff),
                    "compression_worker_us":counters.compression_us.load(Ordering::Relaxed),
                    "compression_bytes_saved":counters.saved_bytes.load(Ordering::Relaxed),
                    "verified_staging_read_bytes":counters.verified_bytes.load(Ordering::Relaxed),
                    "source_read_amplification":(source_bytes>0).then(||counters.read_bytes.load(Ordering::Relaxed) as f64/source_bytes as f64), "pack_max_bytes":pack_max,
                    "codec_lookahead_bytes":limits.lookahead_bytes, "codec_lookahead_required":prepare_more, "max_chunk_pack_bytes":MAX_CHUNK_PACK_BYTES,
                    "reserved_count":reserved_count, "reserved_count_limit":capacity, "peak_reserved_count":peak_reserved_count,
                    "plan_persist_pending":plan_persisting, "plan_persist_duration_ms":plan_persist_ms,
                    "peak_codecs":counters.peak_codecs.load(Ordering::Relaxed), "peak_ready_packs":peak_ready,
                    "upload_group_limit":group_limit, "peak_upload_group_size":peak_group_size, "upload_groups":upload_groups, "grouped_packs":grouped_packs,
                    "ready_wait_us":ready_wait_us, "max_ready_wait_us":max_ready_wait_us,
                    "codec_admission_backpressure_us":codec_backpressure.micros(), "upload_backpressure_us":upload_backpressure.micros(),
                    "completion_to_refill_us":completion_to_refill_us, "max_completion_to_refill_us":max_completion_to_refill_us, "refill_samples":refill_samples
                }));
                progress.updated_at = Utc::now();
                agent.db.set_transfer_snapshot(operation, &progress, &prepared.metrics)?;
            }
            _ = tokio::task::yield_now(), if advanced || (!pending_chunks.is_empty() && !plan_persisting && plans.len() < plan_limit) => {}
        }
    }
    // Join every producer before retiring any capture inputs.
    drop(plan_writer);
    drop(preparing);
    drop(uploads);
    let released_bytes = session.released_pack_bytes();
    drop(session);
    drop(capture);
    // Never retain operation-local lookup tables through manifest commit.
    drop((
        seen,
        remote,
        hints,
        reserved,
        ready,
        sealed,
        plans,
        pending_chunks,
    ));
    prepared.manifest.files.sort_by(|a, b| {
        (&a.logical_root, &a.relative_path).cmp(&(&b.logical_root, &b.relative_path))
    });
    prepared
        .pack_index
        .sort_by(|a, b| a.chunk_hash.cmp(&b.chunk_hash));
    prepared
        .pack_index
        .dedup_by(|a, b| a.chunk_hash == b.chunk_hash);
    // Validate every occurrence, including repeated hashes. Consume each
    // distinct expectation once from the sorted, deduplicated index.
    let mut required = HashMap::new();
    for chunk in prepared.manifest.files.iter().flat_map(|file| &file.chunks) {
        if required
            .insert(&chunk.hash, chunk.size)
            .is_some_and(|old| old != chunk.size)
        {
            return Err(StateError::Integrity(
                "streaming manifest chunk length mismatch".into(),
            ));
        }
    }
    let mut mismatch = false;
    prepared.pack_index.retain(|entry| {
        let Some(size) = required.remove(&entry.chunk_hash) else {
            return false;
        };
        mismatch |= size != u64::from(entry.plaintext_len);
        true
    });
    if !required.is_empty() {
        return Err(StateError::Integrity(
            "streaming manifest has missing pack references".into(),
        ));
    }
    if mismatch {
        return Err(StateError::Integrity(
            "streaming manifest chunk length mismatch".into(),
        ));
    }
    drop(required);
    crate::native_capture::validate_empty_complete(agent, operation, &prepared.manifest)?;
    let mode = restore_mode_for_backup(prepared.manifest.mode);
    noland_restore::embed_restore_plan(&mut prepared.manifest, mode);
    prepared.metrics.hashing_duration_ms = elapsed_ms(started);
    prepared.metrics.upload_duration_ms += upload_active_ms;
    // Publish a complete snapshot even when a tiny capture finishes before the
    // first progress tick. Clear live reservations without erasing disk-retained
    // ciphertext or leaving a stale worker/queue count during manifest commit.
    let mut progress = agent
        .db
        .get_operation_progress(operation)?
        .unwrap_or_else(|| OperationProgress::new("capture_and_upload", 0));
    progress.phase = "committing".into();
    progress.unit = Some("files".into());
    progress.total_units = Some(base_files + state.jobs.len() as u64);
    progress.completed_units = base_files + completed_files.count as u64;
    progress.message = Some("Encrypted packs uploaded; committing backup metadata".into());
    progress.detail_json["streaming_pipeline"] = serde_json::json!({
        "version":3, "selected_files":base_files + state.jobs.len() as u64, "source_total_bytes":base_bytes + source_bytes,
        "reused_files":base_files, "reused_bytes":base_bytes, "capture_total_bytes":source_bytes,
        "read_bytes":counters.read_bytes.load(Ordering::Relaxed), "replay_read_bytes":counters.replay_read_bytes.load(Ordering::Relaxed),
        "completed_receipt_bytes":counters.completed_receipt_bytes.load(Ordering::Relaxed), "durable_bytes":counters.durable_bytes.load(Ordering::Relaxed),
        "completed_files":completed_files.count, "prepared_bytes":prepared_bytes, "first_upload_ms":first_upload_ms,
        "active_readers":0, "reader_limit":ceilings.readers, "active_codecs":0, "codec_limit":ceilings.codecs,
        "stage_grants":[0,0,0,0],
        "ready_packs":0, "inflight_uploads":0, "upload_limit":slots, "reserved_bytes":0, "reserved_byte_limit":byte_limit,
        "capture_wait_us":counters.capture_wait_us.load(Ordering::Relaxed), "capture_queue_limit":ceilings.capture_queue,
        "capture_segment_bytes":SEGMENT_BYTES, "codec_buffer_limit_bytes":ceilings.codecs as u64 * preparation::MEMORY_PER_WORKER,
        "preparation_workspace_limit_bytes":width as u64 * preparation::MEMORY_PER_WORKER,
        "retained_capture_logical_bytes":0, "retained_ciphertext_bytes":prepared_bytes.saturating_sub(released_bytes), "ready_ciphertext_bytes":0, "active_upload_bytes":0,
        "upload_slot_starvation_ms":slot_starvation_ms, "peak_uploads":peak_uploads, "peak_reserved_bytes":peak_reserved_bytes,
        "capture_complete":true, "elapsed_ms":elapsed_ms(started), "waiting_on":"manifest_commit",
        "pack_file_switches":file_switches, "dedicated_file_records":dedicated_records,
        "records_during_plan_sync":overlapped_records
    });
    extend_details(
        &mut progress.detail_json["streaming_pipeline"],
        serde_json::json!({
            "worker_budget":width, "capture_durability_us":counters.capture_durability_us.load(Ordering::Relaxed),
            "pack_target_bytes":pack_target, "live_pack_target_bytes":live_target,
            "upload_estimated_bytes_per_sec":profile.map(|p|p.bytes_per_sec),
            "provider_upload_slots":profile.map(|p|p.slots),
            "preferred_upload_slots":provider.capabilities().map(|c|c.preferred_upload_concurrency),
            "multipart_cutoff_bytes":provider.capabilities().and_then(|c|c.multipart_cutoff),
            "compression_worker_us":counters.compression_us.load(Ordering::Relaxed),
            "compression_bytes_saved":counters.saved_bytes.load(Ordering::Relaxed),
            "verified_staging_read_bytes":counters.verified_bytes.load(Ordering::Relaxed),
            "source_read_amplification":(source_bytes>0).then(||counters.read_bytes.load(Ordering::Relaxed) as f64/source_bytes as f64), "pack_max_bytes":pack_max,
            "codec_lookahead_bytes":limits.lookahead_bytes, "codec_lookahead_required":false, "max_chunk_pack_bytes":MAX_CHUNK_PACK_BYTES,
            "reserved_count":0, "reserved_count_limit":capacity, "peak_reserved_count":peak_reserved_count,
            "plan_persist_pending":false, "plan_persist_duration_ms":plan_persist_ms,
            "peak_codecs":counters.peak_codecs.load(Ordering::Relaxed), "peak_ready_packs":peak_ready,
            "upload_group_limit":group_limit, "peak_upload_group_size":peak_group_size, "upload_groups":upload_groups, "grouped_packs":grouped_packs,
            "ready_wait_us":ready_wait_us, "max_ready_wait_us":max_ready_wait_us,
            "codec_admission_backpressure_us":codec_backpressure.micros(), "upload_backpressure_us":upload_backpressure.micros(),
            "completion_to_refill_us":completion_to_refill_us, "max_completion_to_refill_us":max_completion_to_refill_us, "refill_samples":refill_samples
        }),
    );
    progress.updated_at = Utc::now();
    prepared.release_capture = Some(Cleanup {
        leases: leases.into_iter().collect(),
        snapshot: state.snapshot.clone(),
    });
    write_prepared_backup(agent, master, operation, prepared)?;
    crate::native_capture::seal_captured(agent, operation, master)?;
    cleanup(agent, operation, prepared)?;
    agent.db.set_operation_progress(operation, Some(&progress))
}
