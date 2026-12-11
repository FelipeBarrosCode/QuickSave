// SPDX-License-Identifier: GPL-3.0-only
//! Native streaming composition of No Land's FastCDC, leased CAS, zstd NLPK,
//! adaptive transfer scheduler and authenticated metadata commit protocols.
//! Reference: audited No Land e81238a7536aae201540956ce76981364fd36595.
//! Direct-capture/reuse checks adapted from docker_upload{,/filesystem,/tracking}
//! at 6054cdf4d6223488f19a9a07ad10557b0b102b9f; no Docker lifecycle is used.
//!
//! A large file is never buffered or copied as a whole. Capture emits sealed CAS waves;
//! a bounded next wave overlaps actual packing/upload. Only a fully verified
//! exact file set may publish a manifest. Orphan immutable packs are not commits.
use super::*;
use noland_cas::{CasLease, ChunkFileReader, ChunkSource, LocalCas};
use noland_crypto::derive_keys;
use noland_pack::{BuiltPack, PackIndexEntry};
use noland_rclone_adapter::WorkerResources;
use noland_state_core::{
    constants::{FASTCDC_MAX, PACK_TARGET},
    BackupMode, ConsistencyKind, ManifestFile, ManifestSource, PersistenceClass, SemanticRole,
};
use noland_storage::{
    streaming_upload::{
        self, CaptureQueue, Limits, Ready, UploadEvent, CHUNK_RECORD_BYTES, PACK_HEADER_BYTES,
    },
    PackUploadSession, RollingUploadWindow,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::AtomicU64;
#[path = "retry_storage.rs"]
mod retry_storage;
#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;

const WAVE_BYTES: u64 = PACK_TARGET;
const MAX_WAVE_CHUNKS: usize = 16_384;
const WAVE_PACK_SLOTS: usize = 2;
// A Windows wave seals at PACK_TARGET, so one bounded tail pack is possible.
const MAX_WAVE_PACK_BYTES: u64 = WAVE_BYTES
    + FASTCDC_MAX
    + MAX_WAVE_CHUNKS as u64 * CHUNK_RECORD_BYTES
    + WAVE_PACK_SLOTS as u64 * PACK_HEADER_BYTES;
const MAX_WAVES: usize = 200_000;
const FILE_RECEIPT_BATCH: usize = 1024;
const CAPTURE_PROGRESS_INTERVAL: Duration = Duration::from_millis(500);
const RECEIPT_MAGIC: &[u8; 8] = b"QSWREC1\0";

/// Device authentication protects captured hashes in metadata-only plans:
/// possessing the repository key alone cannot manufacture a native receipt.
pub(super) struct ReceiptDirectory {
    root: SafeRoot,
    authority: NativeOperationAuthority,
}
impl ReceiptDirectory {
    pub(super) fn open(inner: &Inner, path: &Path) -> Result<Self> {
        let authority = inner
            .operation_authority
            .lock()
            .map_err(poison)?
            .clone()
            .context("native durable capture receipts require installed device authority")?;
        Self::with_authority(path, authority)
    }
    fn with_authority(path: &Path, authority: NativeOperationAuthority) -> Result<Self> {
        Ok(Self {
            root: SafeRoot::open(path)?,
            authority,
        })
    }
    fn mac(&self, aad: &[u8], envelope: &[u8]) -> Result<[u8; 32]> {
        let mut message = b"QuickSave Windows prepared receipt v1\0".to_vec();
        message.extend_from_slice(&(aad.len() as u64).to_le_bytes());
        message.extend_from_slice(aad);
        message.extend_from_slice(blake3::hash(envelope).as_bytes());
        (self.authority)(&message)
    }
}
impl std::ops::Deref for ReceiptDirectory {
    type Target = SafeRoot;
    fn deref(&self) -> &Self::Target {
        &self.root
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    operation: Uuid,
    parent: Option<Uuid>,
    inherited: Vec<PackIndexEntry>,
    #[serde(default)]
    capture_layout: CaptureLayout,
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CaptureLayout {
    #[default]
    LegacyFixedV1,
    // Changes to the shared range boundaries require a new layout version.
    ByteBoundedV2,
    // Freeze reader-sized ranges once; retry resource changes cannot renumber waves.
    DirectV3 {
        max_files: usize,
    },
    // Separate authenticated backing protocol; never reinterpret an old header.
    RetryStorageV4,
    // Frozen parallel capture/replay and disk/memory admission profile.
    RetryStorageV5,
}
impl CaptureLayout {
    fn direct(file_count: usize, readers: usize) -> Self {
        Self::DirectV3 {
            max_files: file_count
                .div_ceil(readers.max(1))
                .clamp(1, FILE_RECEIPT_BATCH),
        }
    }

    fn ranges(self, sizes: impl ExactSizeIterator<Item = u64>) -> Vec<(usize, usize)> {
        let count = sizes.len();
        match self {
            Self::RetryStorageV4 | Self::RetryStorageV5 => {
                (0..count).map(|index| (index, index + 1)).collect()
            }
            Self::LegacyFixedV1 => (0..count)
                .step_by(FILE_RECEIPT_BATCH)
                .map(|start| (start, (start + FILE_RECEIPT_BATCH).min(count)))
                .collect(),
            Self::ByteBoundedV2 | Self::DirectV3 { .. } => {
                let max_files = match self {
                    Self::DirectV3 { max_files } => max_files.clamp(1, FILE_RECEIPT_BATCH),
                    _ => FILE_RECEIPT_BATCH,
                };
                // A small-file wave and all of its members must stay inside
                // one durable FileBatch. Keep its ordinals and name unchanged.
                let mut sizes = sizes;
                let mut ranges = Vec::new();
                for start in (0..count).step_by(FILE_RECEIPT_BATCH) {
                    ranges.extend(
                        streaming_upload::capture_ranges(
                            sizes.by_ref().take(FILE_RECEIPT_BATCH),
                            max_files,
                        )
                        .into_iter()
                        .map(|(first, end)| (start + first, start + end)),
                    );
                }
                ranges
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WaveReceipt {
    operation: Uuid,
    file: usize,
    wave: usize,
    hashes: Vec<(String, u64)>,
    packs: Vec<BuiltPack>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileReceipt {
    operation: Uuid,
    index: usize,
    stamp: FileStamp,
    file: ManifestFile,
    waves: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBatch {
    operation: Uuid,
    batch: usize,
    files: Vec<FileReceipt>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    operation: Uuid,
    manifest: BundleManifest,
    index: Vec<PackIndexEntry>,
    packed_bytes: u64,
}
struct Wave {
    file: usize,
    wave: usize,
    hashes: Vec<(String, u64)>,
    sources: Vec<(String, ChunkSource)>,
    lease: Option<Arc<CasLease>>,
    cached: Option<WaveReceipt>,
}
#[derive(Clone, Copy)]
struct WaveBudget {
    first: usize,
    count: usize,
    bytes: u64,
}

impl WaveBudget {
    fn for_wave(sequence: usize, wave: &Wave) -> Result<Self> {
        let (count, bytes) = if let Some(saved) = &wave.cached {
            let bytes = saved
                .packs
                .iter()
                .try_fold(0u64, |sum, pack| sum.checked_add(pack.bytes))
                .context("retained native wave byte bound overflow")?;
            (saved.packs.len().max(1), bytes)
        } else {
            let body = wave
                .hashes
                .iter()
                .try_fold(0u64, |sum, (_, size)| {
                    sum.checked_add(*size)?.checked_add(CHUNK_RECORD_BYTES)
                })
                .context("native wave byte bound overflow")?;
            let count = if body.saturating_add(PACK_HEADER_BYTES) > PACK_TARGET {
                2
            } else {
                1
            };
            (
                count,
                body.checked_add(count as u64 * PACK_HEADER_BYTES)
                    .context("native wave byte bound overflow")?,
            )
        };
        ensure!(
            count <= WAVE_PACK_SLOTS && bytes <= MAX_WAVE_PACK_BYTES,
            "native wave exceeds shared pack admission bounds"
        );
        Ok(Self {
            first: sequence * WAVE_PACK_SLOTS,
            count,
            bytes,
        })
    }
}

#[derive(Default)]
struct PackHandoff {
    reserved: HashMap<usize, u64>,
    ready: VecDeque<Ready>,
    // Volatile scheduling ordinals never enter a local receipt or remote key.
    // A wave can complete only when every pack in its durable receipt does.
    remaining: HashMap<usize, (usize, usize, usize)>,
}

impl PackHandoff {
    fn reserve(&mut self, budget: WaveBudget) {
        self.reserved.insert(budget.first, budget.bytes);
        for pack in 1..budget.count {
            self.reserved.insert(budget.first + pack, 0);
        }
    }

    fn accept(
        &mut self,
        budget: WaveBudget,
        receipt: WaveReceipt,
    ) -> Result<Option<(usize, usize)>> {
        let (file, wave) = (receipt.file, receipt.wave);
        ensure!(
            receipt.packs.len() <= budget.count
                && receipt
                    .packs
                    .iter()
                    .try_fold(0u64, |sum, pack| sum.checked_add(pack.bytes))
                    .is_some_and(|size| size <= budget.bytes),
            "native sealed packs exceed their shared reservation"
        );
        for pack in 0..budget.count {
            let expected = if pack == 0 { budget.bytes } else { 0 };
            ensure!(
                self.reserved.remove(&(budget.first + pack)) == Some(expected),
                "missing native wave reservation"
            );
        }
        if receipt.packs.is_empty() {
            return Ok(Some((file, wave)));
        }
        let remaining = (1 << receipt.packs.len()) - 1;
        ensure!(
            self.remaining
                .insert(budget.first, (file, wave, remaining))
                .is_none(),
            "duplicate native wave admission"
        );
        for (ordinal, pack) in receipt.packs.into_iter().enumerate() {
            let id = budget.first + ordinal;
            self.reserved.insert(id, pack.bytes);
            self.ready.push_back(Ready::new(id, pack));
        }
        Ok(None)
    }

    fn uploaded(&mut self, id: usize) -> Result<Option<(usize, usize)>> {
        let first = id / WAVE_PACK_SLOTS * WAVE_PACK_SLOTS;
        let (file, wave, remaining) = self
            .remaining
            .get_mut(&first)
            .context("uploaded pack has no native wave owner")?;
        let flag = 1 << (id - first);
        ensure!(
            *remaining & flag != 0,
            "duplicate/foreign native wave pack completion"
        );
        *remaining &= !flag;
        if *remaining == 0 {
            let wave = (*file, *wave);
            self.remaining.remove(&first);
            Ok(Some(wave))
        } else {
            Ok(None)
        }
    }
}

struct SmallBatch {
    owner: Option<usize>,
    wave: Option<WaveBuilder>,
    files: Vec<FileReceipt>,
    reader: DirectReader,
}
impl SmallBatch {
    fn new() -> Self {
        Self {
            owner: None,
            wave: None,
            files: Vec::new(),
            reader: DirectReader::default(),
        }
    }
    fn finish(self, capture: &Capture) -> Result<()> {
        if let (Some(owner), Some(mut wave)) = (self.owner, self.wave) {
            wave.finish(capture, owner, 0)?;
        }
        for file in self.files {
            capture.send_event(Event::File(file))?;
        }
        Ok(())
    }
}
enum Event {
    Wave(Wave),
    File(FileReceipt),
    Failure(anyhow::Error),
}

/// An owned native worker can never be detached by cancellation or an error.
/// The receive side is asynchronous; Drop closes it, then joins real execution.
struct OwnedWorker<T> {
    receive: tokio::sync::oneshot::Receiver<Result<T>>,
    thread: Option<JoinHandle<()>>,
    stop_on_drop: Option<Arc<AtomicBool>>,
}
impl<T: Send + 'static> OwnedWorker<T> {
    fn start(name: &str, work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<Self> {
        let (send, receive) = tokio::sync::oneshot::channel();
        let thread = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                    .unwrap_or_else(|_| {
                        Err(anyhow::anyhow!("native capture/packing worker panicked"))
                    });
                let _ = send.send(result);
            })?;
        Ok(Self {
            receive,
            thread: Some(thread),
            stop_on_drop: None,
        })
    }
    fn stop_on_drop(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop_on_drop = Some(stop);
        self
    }
    async fn finish(mut self) -> Result<T> {
        let result = (&mut self.receive)
            .await
            .context("native worker result unavailable")?;
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("native worker join failed"))?;
        }
        result
    }
}
impl<T> Drop for OwnedWorker<T> {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop_on_drop {
            stop.store(true, Ordering::Release);
        }
        self.receive.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

type CodecTask = Box<dyn FnOnce() + Send>;

/// Codec concurrency is independent of provider slots. Dropping the scheduler
/// discards queued work and joins every codec before the operation can return.
struct CodecPool {
    send: Option<std::sync::mpsc::SyncSender<CodecTask>>,
    workers: Vec<JoinHandle<()>>,
    closing: Arc<AtomicBool>,
}
impl CodecPool {
    fn new(workers: usize) -> Result<Self> {
        let (send, receive) = std::sync::mpsc::sync_channel::<CodecTask>(workers);
        let receive = Arc::new(Mutex::new(receive));
        let mut pool = Self {
            send: Some(send),
            workers: Vec::with_capacity(workers),
            closing: Arc::new(AtomicBool::new(false)),
        };
        for _ in 0..workers {
            let receive = Arc::clone(&receive);
            let closing = Arc::clone(&pool.closing);
            pool.workers.push(
                std::thread::Builder::new()
                    .name("quicksave-win-pack".into())
                    .spawn(move || loop {
                        let task = receive
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .recv();
                        match task {
                            Ok(task) if !closing.load(Ordering::Acquire) => task(),
                            _ => break,
                        }
                    })?,
            );
        }
        Ok(pool)
    }

    fn submit<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<T>>> {
        let (send, receive) = tokio::sync::oneshot::channel();
        self.send
            .as_ref()
            .context("native codec pool closed")?
            .try_send(Box::new(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work))
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("native codec panicked")));
                let _ = send.send(result);
            }))
            .map_err(|_| anyhow::anyhow!("native codec queue unavailable"))?;
        Ok(receive)
    }
}
impl Drop for CodecPool {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::Release);
        self.send.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

struct Capture {
    plan: Arc<FrozenPlan>,
    master: MasterKey,
    directory: Arc<ReceiptDirectory>,
    roots: BTreeMap<String, Arc<SafeRoot>>,
    cas: LocalCas,
    inherited: Arc<BTreeMap<String, PackIndexEntry>>,
    previous: BTreeMap<String, (FileStamp, ManifestFile)>,
    file_batches: Mutex<BTreeMap<usize, Option<Arc<FileBatch>>>>,
    send: mpsc::Sender<Event>,
    stop: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    check: Check,
    io: Arc<CaptureIo>,
}

// Attempt-local logical I/O, not physical device reads or a throughput benchmark.
#[derive(Default)]
struct CaptureIo {
    read_bytes: AtomicU64,
    retained_bytes: AtomicU64,
    inherited_chunk_bytes: AtomicU64,
    completed_receipt_bytes: AtomicU64,
    hash_reuse_bytes: AtomicU64,
}
impl CaptureIo {
    fn value(&self) -> Value {
        json!({
            "read_bytes": self.read_bytes.load(Ordering::Relaxed),
            "retained_bytes": self.retained_bytes.load(Ordering::Relaxed),
            "inherited_chunk_bytes": self.inherited_chunk_bytes.load(Ordering::Relaxed),
            "completed_receipt_bytes": self.completed_receipt_bytes.load(Ordering::Relaxed),
            "hash_reuse_bytes": self.hash_reuse_bytes.load(Ordering::Relaxed),
        })
    }
}

#[derive(Default)]
struct DirectReader(noland_cas::direct::DirectReader);
impl DirectReader {
    fn capture(
        &mut self,
        reader: impl Read,
        size: u64,
        io: &CaptureIo,
        retain: impl FnMut(&noland_state_core::ChunkRef, &[u8]) -> noland_state_core::Result<()>,
    ) -> Result<noland_cas::ChunkStreamResult> {
        self.0
            .capture(reader, size, MAX_CHUNKS, &io.read_bytes, retain)
            .map_err(source_error)
    }
}

fn record_progress_detail(db: &StateDb, operation: Uuid, key: &str, value: Value) -> Result<()> {
    let mut progress = db
        .get_operation_progress(operation)
        .map_err(source_error)?
        .context("native operation progress missing")?;
    progress.detail_json[key] = value;
    db.set_operation_progress(operation, Some(&progress))
        .map_err(source_error)
}

pub(super) async fn upload<T: SharedStorageProvider>(
    inner: &Arc<Inner>,
    job: &Job,
    provider: &CheckedProvider<T>,
    log: UploadLog,
) -> Result<()> {
    let mut phase = Some(UploadPhase::LocalStaging);
    log.event(UploadPhase::LocalStaging, UploadReason::Started);
    let result = upload_exact(inner, job, provider, log, &mut phase).await;
    match phase {
        Some(phase) => result.inspect_err(log.on_failure(phase)),
        None => result, // The first streaming error was already logged before draining.
    }
}

async fn inherited_index(
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    app: &AppId,
    log: UploadLog,
    phase: &mut Option<UploadPhase>,
) -> Result<(Option<Uuid>, Vec<PackIndexEntry>)> {
    let catalog = load_catalog(provider, master).await.map_err(|error| {
        log.metadata_failure(UploadPhase::InheritedCatalog, &error);
        source_error(error)
    })?;
    log.event(UploadPhase::InheritedCatalog, UploadReason::Loaded);
    let parent = catalog
        .apps
        .iter()
        .find(|candidate| &candidate.app_id == app)
        .map(|candidate| candidate.latest_bundle_id);
    *phase = Some(UploadPhase::InheritedPackIndex);
    let Some(parent) = parent else {
        log.event(UploadPhase::InheritedPackIndex, UploadReason::NoParent);
        return Ok((None, Vec::new()));
    };
    log.event(UploadPhase::InheritedPackIndex, UploadReason::Started);
    let inherited = match noland_storage::read_pack_index(provider, master, app, parent).await {
        Ok(index) => index,
        Err(missing @ StateError::NotFound(_)) => {
            // The older writer could omit index.enc entirely. Only an exact,
            // authenticated, committed manifest with no payload proves that
            // nothing is missing. Preserve its lineage without reusing packs.
            let manifest = read_committed_manifest(provider, master, app, parent)
                .await
                .map_err(|error| {
                    log.metadata_failure(UploadPhase::InheritedPackIndex, &error);
                    source_error(error)
                })?;
            let declared_commit = catalog
                .apps
                .iter()
                .find(|candidate| &candidate.app_id == app)
                .and_then(|candidate| {
                    candidate
                        .bundles
                        .iter()
                        .find(|entry| entry.bundle_id == parent)
                })
                .map(|entry| entry.commit_id);
            ensure!(
                declared_commit == Some(manifest.commit_id),
                "parent manifest commit does not match the authenticated catalog"
            );
            if manifest.files.iter().all(|file| {
                file.chunks.is_empty()
                    && match file.file_type.as_str() {
                        "file" => file.size == 0,
                        "directory" | "symlink" => true,
                        _ => false,
                    }
            }) {
                log.event(
                    UploadPhase::InheritedPackIndex,
                    UploadReason::ParentHasNoChunks,
                );
                return Ok((Some(parent), Vec::new()));
            }
            log.metadata_failure(UploadPhase::InheritedPackIndex, &missing);
            return Err(source_error(missing));
        }
        Err(error) => {
            log.metadata_failure(UploadPhase::InheritedPackIndex, &error);
            return Err(source_error(error));
        }
    };
    ensure!(
        inherited.len() <= MAX_CHUNKS,
        "native inherited pack-index bound exceeded"
    );
    log.event(UploadPhase::InheritedPackIndex, UploadReason::Loaded);
    Ok((Some(parent), inherited))
}

async fn upload_exact<T: SharedStorageProvider>(
    inner: &Arc<Inner>,
    job: &Job,
    provider: &CheckedProvider<T>,
    log: UploadLog,
    phase: &mut Option<UploadPhase>,
) -> Result<()> {
    let Work::Upload {
        app,
        name,
        source_identity,
        software_instance_id,
        roots,
        files,
        bundle,
        commit,
        snapshot,
        metadata,
        complete_approved_scope,
        coverage,
        capture_scope,
        full_snapshot,
        ..
    } = &job.plan.work
    else {
        bail!("native capture plan kind mismatch");
    };
    check_roots(roots)?;
    (provider.check)().map_err(source_error)?;
    let path = operation_directory(inner, job.plan.operation, "upload")?;
    let directory = Arc::new(ReceiptDirectory::open(inner, &path)?);
    let master = &job.access.master;
    if capture_scope.is_some() {
        reject_unproven_reuse_journal(&directory, master, job.plan.operation)?;
    }
    let prepared: Prepared = match read_document(
        &directory,
        "prepared.enc",
        master,
        job.plan.operation,
    )? {
        Some(prepared) => {
            validate_prepared(&prepared, &job.plan)?;
            prepared
        }
        None => {
            // Charge the one producer and bounded queue before admission, using
            // the same conservative per-slot policy as the Unix native engine.
            let memory_per_worker = noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER
                + noland_cas::held::MEMORY_OVERHEAD_PER_WORKER;
            let total = WorkerResources::detect()
                .cpu_workers(TransferWorkload::Throughput, memory_per_worker)
                .max(2);
            let readers = total.div_ceil(2).min(noland_cas::held::MAX_READERS);
            let codecs = total - total.div_ceil(2);
            let header: Header = match read_document::<Header>(
                &directory,
                "header.enc",
                master,
                job.plan.operation,
            )? {
                Some(header) => {
                    ensure!(
                        header.operation == job.plan.operation,
                        "native inherited-index operation mismatch"
                    );
                    header
                }
                None => {
                    *phase = Some(UploadPhase::InheritedCatalog);
                    log.event(UploadPhase::InheritedCatalog, UploadReason::Started);
                    let (parent, inherited) =
                        inherited_index(provider, master, app, log, phase).await?;
                    let header = Header {
                        operation: job.plan.operation,
                        parent,
                        inherited,
                        capture_layout: CaptureLayout::RetryStorageV5,
                    };
                    *phase = Some(UploadPhase::LocalStaging);
                    retry_storage::write_header(&directory, master, &header)?;
                    header
                }
            };
            let (mut files, index, packed_bytes) = if matches!(
                header.capture_layout,
                CaptureLayout::RetryStorageV4 | CaptureLayout::RetryStorageV5
            ) {
                retry_storage::capture(inner, job, provider, &directory, &path, &header).await?
            } else {
                let mut inherited: BTreeMap<String, PackIndexEntry> = header
                    .inherited
                    .iter()
                    .map(|entry| (entry.chunk_hash.clone(), entry.clone()))
                    .collect::<BTreeMap<_, _>>();
                ensure!(
                    inherited.len() == header.inherited.len(),
                    "ambiguous inherited native chunk index"
                );
                // Durable operation-local pack receipts are loaded before admitting
                // any new wave. Retry cannot let an earlier dedup-only wave suppress
                // the original failed owner, nor repack acknowledged earlier work.
                for entry in prepared_wave_index(inner, &directory, master, job.plan.operation)? {
                    ensure!(
                        inherited.len() < MAX_CHUNKS || inherited.contains_key(&entry.chunk_hash),
                        "native resumed chunk-index bound exceeded"
                    );
                    inherited.insert(entry.chunk_hash.clone(), entry);
                }
                let inherited = Arc::new(inherited);
                let ranges = header
                    .capture_layout
                    .ranges(files.iter().map(|file| file.size));
                let tuning = provider.transfer_tuning().normalized();
                let upload_slots = streaming_upload::upload_slots(&tuning);
                // The provider window runs independently of CPU preparation. Keep
                // the legacy whole-wave floor so retained ciphertext can still drain.
                let byte_limit = tuning
                    .max_bulk_bytes
                    .max(MAX_WAVE_PACK_BYTES)
                    .min(MAX_WAVE_PACK_BYTES * upload_slots as u64);
                let limits = Limits::new(upload_slots, byte_limit, PACK_TARGET);
                let capture_workers = readers.min(ranges.len());
                let pack_workers = codecs.min(limits.capacity);
                log.capture_budget(ranges.len(), capture_workers, pack_workers, &limits);
                let cas_path = inner.paths.cache.join("cas").join("chunks");
                ensure_private_directory(&cas_path)?;
                let cas = LocalCas::new(&cas_path).map_err(source_error)?;
                let mut handles = BTreeMap::new();
                for root in roots {
                    let handle = SafeRoot::open(&root.path)?;
                    ensure!(
                        handle.identity()? == root.identity,
                        "native root changed before capture"
                    );
                    handles.insert(root.logical.clone(), Arc::new(handle));
                }
                let (send, capture_events) = mpsc::channel(pack_workers * 2);
                let failed = Arc::new(AtomicBool::new(false));
                let previous: BTreeMap<String, (FileStamp, ManifestFile)> = if capture_scope
                    .is_some()
                {
                    // Notify epochs do not qualify cross-operation metadata-only reuse.
                    BTreeMap::new()
                } else {
                    match read_document(&directory, "unchanged.enc", master, job.plan.operation)? {
                        Some(previous) => previous,
                        None => {
                            let previous = previous_files(inner, job, app)?;
                            write_document(
                                &directory,
                                "unchanged.enc",
                                master,
                                job.plan.operation,
                                &previous,
                            )?;
                            previous
                        }
                    }
                };
                let capture_io = Arc::new(CaptureIo::default());
                let capture = Arc::new(Capture {
                    plan: Arc::clone(&job.plan),
                    master: master.clone(),
                    directory: Arc::clone(&directory),
                    roots: handles,
                    cas,
                    inherited: Arc::clone(&inherited),
                    previous,
                    file_batches: Mutex::new(BTreeMap::new()),
                    send,
                    stop: Arc::clone(&job.stop),
                    failed: Arc::clone(&failed),
                    check: Arc::clone(&provider.check),
                    io: Arc::clone(&capture_io),
                });
                *phase = Some(UploadPhase::SourceCapture);
                log.event(UploadPhase::SourceCapture, UploadReason::Started);
                let producer = {
                    let capture = Arc::clone(&capture);
                    let queue = CaptureQueue::new(
                        ranges
                            .iter()
                            .map(|&(start, end)| files[start..end].iter().map(|file| file.size)),
                        noland_cas::SMALL_FILE_THRESHOLD,
                    );
                    OwnedWorker::start("quicksave-win-capture", move || {
                        if capture_workers == 0 {
                            return Ok(());
                        }
                        let source_producer = capture.source_pool(capture_workers)?;
                        let source_queue = source_producer.queue();
                        std::thread::scope(|scope| {
                            let mut workers = Vec::new();
                            for worker in 0..capture_workers {
                                let capture = Arc::clone(&capture);
                                let queue = &queue;
                                let ranges = &ranges;
                                let sources = source_queue.clone();
                                workers.push(scope.spawn(move || {
                                    loop {
                                        if capture.stopped() {
                                            break;
                                        }
                                        let Some(range) =
                                            queue.claim(worker == 0 && capture_workers > 1)
                                        else {
                                            break;
                                        };
                                        let (start, end) = ranges[range];
                                        if let Err(error) =
                                            capture.batch_from(start, end, &|index| {
                                                sources
                                                    .take(index, &|| capture.stopped())
                                                    .map_err(source_error)
                                            })
                                        {
                                            sources.cancel();
                                            capture.failed.store(true, Ordering::Release);
                                            let _ = capture.send.try_send(Event::Failure(error));
                                            return Err(anyhow::anyhow!(
                                                "native capture worker failed"
                                            ));
                                        }
                                    }
                                    Ok::<_, anyhow::Error>(())
                                }));
                            }
                            for worker in workers {
                                match worker.join() {
                                    Ok(Ok(())) => {}
                                    Ok(Err(error)) => {
                                        capture.failed.store(true, Ordering::Release);
                                        return Err(error);
                                    }
                                    Err(_) => {
                                        capture.failed.store(true, Ordering::Release);
                                        return Err(anyhow::anyhow!(
                                            "native capture scope panicked"
                                        ));
                                    }
                                }
                            }
                            Ok(())
                        })
                    })?
                    .stop_on_drop(Arc::clone(&failed))
                };
                // Only worker clones keep event senders alive. Retaining this Arc
                // would make EOF depend on the consumer itself.
                drop(capture);
                // Drop the receiver before joining the producer on every early exit.
                // This wakes any readers blocked on a full channel without polling.
                let mut receive = capture_events;
                let codecs = CodecPool::new(pack_workers)?;
                let session =
                    PackUploadSession::new(provider, Some(&inner.db), Some(job.plan.operation));
                let group_limit = limits.group_limit(provider);
                let mut preparing = RollingUploadWindow::new(pack_workers, byte_limit);
                let mut uploads = RollingUploadWindow::new(limits.slots, byte_limit);
                let mut handoff = PackHandoff::default();
                let mut waiting = None::<(WaveBudget, Wave)>;
                let mut prepared = None;
                let mut completed_waves = Vec::new();
                let mut upload_started = false;
                let mut results: Vec<Option<FileReceipt>> =
                    (0..files.len()).map(|_| None).collect();
                let mut ready_waves = vec![0usize; files.len()];
                let mut ready_wave_ids = BTreeSet::new();
                let mut batches = FileCheckpoints::new(files.len());
                let mut captured_files = 0u64;
                let mut last_progress = std::time::Instant::now();
                let mut index = (*inherited).clone();
                let mut known = inherited.keys().cloned().collect::<BTreeSet<_>>();
                let mut packed_bytes = 0u64;
                let mut wave_count = 0usize;
                let mut first_error = None;
                let mut eof = false;
                *phase = Some(UploadPhase::CapturePipeline);
                inner.progress(
                    job.plan.operation,
                    "capturing_and_uploading",
                    0,
                    Some(files.len() as u64),
                    "files",
                )?;
                loop {
                    // Collect already-sealed work before selecting a group. Do not
                    // wait for another Windows codec just to make a larger upload.
                    loop {
                        let result = if let Some(result) = prepared.take() {
                            Some(result)
                        } else {
                            tokio::select! {
                                biased;
                                result = preparing.next(), if !preparing.is_empty() => result,
                                _ = std::future::ready(()) => None,
                            }
                        };
                        let Some(result) = result else { break };
                        match result {
                            Ok((budget, receipt)) if first_error.is_none() => {
                                if let Some(wave) = handoff.accept(budget, receipt)? {
                                    completed_waves.push(wave);
                                }
                            }
                            Err(error) if first_error.is_none() => {
                                first_error = Some(source_error(error));
                                failed.store(true, Ordering::Release);
                                receive.close();
                            }
                            _ => {}
                        }
                    }
                    if first_error.is_some() {
                        break;
                    }
                    {
                        for (file, wave) in completed_waves.drain(..) {
                            ensure!(
                                file < ready_waves.len() && ready_wave_ids.insert((file, wave)),
                                "duplicate/foreign prepared native wave receipt"
                            );
                            ready_waves[file] += 1;
                            checkpoint_files(
                                &directory,
                                master,
                                job.plan.operation,
                                file,
                                &results,
                                &ready_waves,
                                &mut batches,
                            )?;
                        }
                        if let Some((budget, _)) = &waiting {
                            let (objects, bytes) =
                                streaming_upload::reservation_snapshot(&handoff.reserved, &uploads);
                            if preparing.can_push(budget.bytes)
                                && objects + budget.count <= limits.capacity
                                && bytes + budget.bytes <= limits.bytes
                            {
                                let (budget, wave) = waiting.take().unwrap();
                                handoff.reserve(budget);
                                let admitted = if let Some(cached) = &wave.cached {
                                    for entry in cached.packs.iter().flat_map(|pack| &pack.entries)
                                    {
                                        known.insert(entry.chunk_hash.clone());
                                    }
                                    BTreeSet::new()
                                } else {
                                    wave.hashes
                                        .iter()
                                        .filter(|(hash, _)| known.insert(hash.clone()))
                                        .map(|(hash, _)| hash.clone())
                                        .collect::<BTreeSet<_>>()
                                };
                                let master = master.clone();
                                let directory = Arc::clone(&directory);
                                let path = path.clone();
                                let operation = job.plan.operation;
                                let db = inner.db.clone();
                                let check = Arc::clone(&provider.check);
                                if wave_count == 1 {
                                    log.event(UploadPhase::PreparePack, UploadReason::Started);
                                }
                                *phase = Some(UploadPhase::PreparePack);
                                let worker = codecs.submit(move || {
                                    prepare_wave(
                                        wave, admitted, &directory, &path, &master, operation, &db,
                                        &check,
                                    )
                                })?;
                                *phase = Some(UploadPhase::CapturePipeline);
                                preparing
                                    .push(budget.bytes, async move {
                                        worker
                                            .await
                                            .context("native codec result unavailable")
                                            .and_then(|result| result)
                                            .map(|receipt| (budget, receipt))
                                            .inspect_err(log.on_failure(UploadPhase::PreparePack))
                                            .map_err(|_| {
                                                StateError::Storage(
                                                    "native prepared wave failed".into(),
                                                )
                                            })
                                    })
                                    .map_err(source_error)?;
                            }
                        }
                        let prepare_more = !eof || waiting.is_some() || !preparing.is_empty();
                        *phase = Some(UploadPhase::UploadPacks);
                        while streaming_upload::enqueue_ready_group(
                            &mut handoff.ready,
                            &mut handoff.reserved,
                            &mut uploads,
                            &limits,
                            group_limit,
                            prepare_more,
                            &session,
                        )
                        .map_err(source_error)?
                        .is_some()
                        {
                            if !upload_started {
                                log.event(UploadPhase::UploadPacks, UploadReason::Started);
                                upload_started = true;
                            }
                        }
                        *phase = Some(UploadPhase::CapturePipeline);
                    }
                    if eof
                        && waiting.is_none()
                        && handoff.ready.is_empty()
                        && preparing.is_empty()
                        && uploads.is_empty()
                    {
                        break;
                    }
                    // Every blocked wave must have admitted work to release its budget.
                    ensure!(
                        (!eof && waiting.is_none()) || !preparing.is_empty() || !uploads.is_empty(),
                        "native shared scheduler has no work able to release capacity"
                    );
                    tokio::select! {
                        event = receive.recv(), if !eof && waiting.is_none() => {
                            match event {
                                None => eof = true,
                                Some(Event::Failure(error)) => {
                                    if first_error.is_none() {
                                        log.event(UploadPhase::SourceCapture, UploadReason::Failed);
                                        first_error = Some(error);
                                    }
                                    failed.store(true, Ordering::Release);
                                    receive.close();
                                }
                                Some(Event::File(receipt)) if first_error.is_none() => {
                                    if receipt.index >= results.len() || results[receipt.index].is_some() {
                                        log.event(UploadPhase::CapturePipeline, UploadReason::Failed);
                                        first_error = Some(anyhow::anyhow!("duplicate or foreign native captured file receipt"));
                                        failed.store(true, Ordering::Release);
                                        receive.close();
                                    } else {
                                        let file_index = receipt.index;
                                        results[file_index] = Some(receipt);
                                        captured_files += 1;
                                        checkpoint_files(&directory, master, job.plan.operation, file_index,
                                            &results, &ready_waves, &mut batches)?;
                                        if captured_files == 1 || captured_files == files.len() as u64
                                            || last_progress.elapsed() >= CAPTURE_PROGRESS_INTERVAL
                                        {
                                            inner.progress(job.plan.operation, "capturing_and_uploading",
                                                captured_files, Some(files.len() as u64), "files")?;
                                            record_progress_detail(&inner.db, job.plan.operation, "local_capture", capture_io.value())?;
                                            last_progress = std::time::Instant::now();
                                        }
                                    }
                                }
                                Some(Event::Wave(wave)) if first_error.is_none() => {
                                    if last_progress.elapsed() >= CAPTURE_PROGRESS_INTERVAL {
                                        record_progress_detail(&inner.db, job.plan.operation, "local_capture", capture_io.value())?;
                                        last_progress = std::time::Instant::now();
                                    }
                                    wave_count += 1;
                                    if wave_count > MAX_WAVES {
                                        log.event(UploadPhase::CapturePipeline, UploadReason::Failed);
                                        first_error = Some(anyhow::anyhow!("native streaming capture wave bound exceeded"));
                                        failed.store(true, Ordering::Release);
                                        receive.close();
                                        continue;
                                    }
                                    match WaveBudget::for_wave(wave_count, &wave) {
                                        Ok(budget) => waiting = Some((budget, wave)),
                                        Err(error) => {
                                            log.event(UploadPhase::PreparePack, UploadReason::Failed);
                                            first_error = Some(error);
                                            failed.store(true, Ordering::Release);
                                            receive.close();
                                        }
                                    }
                                }
                                Some(_) => {} // Failure drain: never admit more work.
                            }
                        }
                        result = preparing.next(), if !preparing.is_empty() => {
                            prepared = result;
                        }
                        event = streaming_upload::upload_event(&mut uploads), if !uploads.is_empty() => {
                            match event {
                                UploadEvent::Completed(Ok(packs)) if first_error.is_none() => {
                                    for (ordinal, pack) in packs {
                                        packed_bytes = packed_bytes.saturating_add(pack.bytes);
                                        for entry in pack.entries {
                                            ensure!(index.len() < MAX_CHUNKS || index.contains_key(&entry.chunk_hash),
                                                "native prepared pack-index bound exceeded");
                                            index.insert(entry.chunk_hash.clone(), entry);
                                        }
                                        if let Some(wave) = handoff.uploaded(ordinal)? {
                                            completed_waves.push(wave);
                                        }
                                    }
                                }
                                UploadEvent::Completed(Err(error)) if first_error.is_none() => {
                                    log.pack_failure(&error);
                                    first_error = Some(source_error(error));
                                    failed.store(true, Ordering::Release);
                                    receive.close();
                                }
                                _ => {}
                            }
                        }
                    }
                }
                receive.close();
                // Window futures own the reaped helper and its checked credential
                // attempt. Stop siblings instead of polling their retry budgets;
                // durable pack receipts and ciphertext survive for the same plan.
                drop(uploads);
                drop(preparing);
                drop(codecs);
                let producer_result = producer.finish().await;
                record_progress_detail(
                    &inner.db,
                    job.plan.operation,
                    "local_capture",
                    capture_io.value(),
                )?;
                if let Some(error) = first_error {
                    *phase = None;
                    return Err(error);
                }
                *phase = Some(UploadPhase::SourceCapture);
                producer_result?;
                ensure!(
                    handoff.reserved.is_empty()
                        && handoff.remaining.is_empty()
                        && ready_wave_ids.len() == wave_count
                        && batches.remaining.iter().all(|&count| count == 0),
                    "native capture drained without all shared upload receipts"
                );
                let mut files = results
                    .into_iter()
                    .map(|file| {
                        file.map(|receipt| receipt.file)
                            .context("native capture did not verify every frozen file")
                    })
                    .collect::<Result<Vec<_>>>()?;
                (files, index, packed_bytes)
            };
            files.extend(materialize_metadata(roots, metadata)?);
            *phase = Some(UploadPhase::CapturePipeline);
            let required = files
                .iter()
                .flat_map(|f| &f.chunks)
                .map(|chunk| chunk.hash.as_str())
                .collect::<BTreeSet<_>>();
            for file in &files {
                for chunk in &file.chunks {
                    ensure!(
                        index
                            .get(&chunk.hash)
                            .is_some_and(|entry| u64::from(entry.plaintext_len) == chunk.size),
                        "native captured chunk lacks its authenticated pack reference"
                    );
                }
            }
            let index: Vec<PackIndexEntry> = index
                .into_iter()
                .filter_map(|(hash, entry)| required.contains(hash.as_str()).then_some(entry))
                .collect::<Vec<_>>();
            let mut manifest = BundleManifest::new(
                manifest_app(app, name, source_identity.as_ref()),
                ManifestSource {
                    instance_id: inner.instance,
                    image_id: "quicksave-native-windows".into(),
                    captured_at: job.plan.created_at,
                },
                if *complete_approved_scope {
                    BackupMode::CompleteApplication
                } else {
                    BackupMode::Custom
                },
            );
            // Only explicit authenticated full_scope coverage becomes a complete
            // approved-scope bundle. Selecting every visible row is not proof.
            manifest.bundle_id = *bundle;
            manifest.commit_id = *commit;
            manifest.parent_bundle_id = header.parent;
            manifest.consistency = ConsistencyKind::BestEffort;
            manifest.files = files;
            let selected_roots = manifest
                .files
                .iter()
                .map(|file| file.logical_root.as_str())
                .collect::<BTreeSet<_>>();
            let source_layouts = native_root_layouts_value(
                app,
                software_instance_id,
                roots,
                if full_snapshot.is_some() {
                    None
                } else {
                    Some(&selected_roots)
                },
            )?;
            manifest.environment = json!({
                "platform":"windows","capture_consistency":"validated_stable_files_not_application_atomic",
                "snapshot_identity":snapshot,"automatic_retirement":false,
                "software_instance_id":software_instance_id,
                "native_identity":"volume_and_128_bit_file_id","keeps_local_copy":true,
                "completeness":if *complete_approved_scope {"complete_approved_scope"} else {"selected_scope"},
                "quicksave_native_root_layouts":source_layouts,
                "native_symlink_directory_hints":metadata.iter().filter_map(|entry|
                    entry.link.as_ref().and_then(|link| link.target_is_directory).map(|directory|
                        (file_id(&entry.root, &entry.relative), directory))).collect::<BTreeMap<_, _>>(),
                "windowsSymlinkMetadata":metadata.iter().filter_map(|entry|
                    entry.link.as_ref().and_then(|link| link.target_is_directory).map(|directory|
                        json!({"logicalRoot":entry.root,"relativePath":entry.relative,
                            "targetIsDirectory":directory}))).collect::<Vec<_>>(),
                "quicksave_native":{
                    "platform":"windows","coverage":coverage,
                    "software_instance_id":software_instance_id,
                    "operation_id":job.plan.operation,
                    "rootsFingerprint":native_roots_fingerprint(app, roots)?,
                    "selection":{"coverage":coverage,"capture_scope":capture_scope,
                        "software_instance_id":software_instance_id,
                        "roots_fingerprint":native_roots_fingerprint(app, roots)?},
                },
            });
            if let Some(full) = full_snapshot {
                full.revalidate_roots(roots)?;
                let parent = match header.parent {
                    Some(parent) => Some(
                        read_committed_manifest(provider, master, app, parent)
                            .await
                            .map_err(source_error)?,
                    ),
                    None => None,
                };
                full.apply_manifest(&mut manifest, parent.as_ref(), roots)?;
            }
            noland_state_core::native_layout::native_root_layouts(&manifest)
                .map_err(source_error)?;
            let prepared = Prepared {
                operation: job.plan.operation,
                manifest,
                index,
                packed_bytes,
            };
            validate_prepared(&prepared, &job.plan)?;
            if matches!(
                header.capture_layout,
                CaptureLayout::RetryStorageV4 | CaptureLayout::RetryStorageV5
            ) {
                retry_storage::persist_prepared(&directory, &path, master, &job.plan, &prepared)?;
            } else {
                write_document(
                    &directory,
                    "prepared.enc",
                    master,
                    job.plan.operation,
                    &prepared,
                )?;
            }
            prepared
        }
    };
    *phase = Some(UploadPhase::VerifyPacks);
    (provider.check)().map_err(source_error)?;
    check_roots(roots)?;
    let verify = log.begin(UploadPhase::VerifyPacks);
    inner.progress(job.plan.operation, "verifying_packs", 0, None, "packs")?;
    // No recapture or changed selection on retries. All packs were uploaded
    // before prepared.enc; the source's immutable completion receipts remain the
    // authority for retransmission, not local plaintext or a UI enabled bit.
    *phase = Some(UploadPhase::ReadRetiredPackIndex);
    let read_retired = log.begin(UploadPhase::ReadRetiredPackIndex);
    let retired = noland_storage::retired_pack_ids(provider, master)
        .await
        .map_err(source_error)?;
    ensure!(
        !prepared
            .index
            .iter()
            .any(|entry| retired.contains(&entry.pack_id)),
        "original frozen revision references explicitly deleted packs"
    );
    read_retired.finish(Some(retired.len()));
    verify_referenced_packs(provider, &prepared.index, log, phase).await?;
    verify.finish(None);
    *phase = Some(UploadPhase::AcceptCapture);
    let accept = log.begin(UploadPhase::AcceptCapture);
    inner.progress(job.plan.operation, "validating_capture", 0, None, "files")?;
    capture::accept(inner, job, &prepared.manifest)?;
    retry_storage::publication_guard(provider, master, &job.plan, &directory, &path, true).await?;
    (provider.check)().map_err(source_error)?;
    accept.finish(None);
    *phase = Some(UploadPhase::CommitManifest);
    let commit_manifest = log.begin(UploadPhase::CommitManifest);
    inner.progress(job.plan.operation, "publishing_manifest", 0, None, "files")?;
    noland_storage::commit_bundle_with_pack_index_for_operation(
        provider,
        master,
        &prepared.manifest,
        &[],
        Some(&prepared.index),
        Some(&inner.db),
        Some(job.plan.operation),
    )
    .await
    .map_err(source_error)?;
    commit_manifest.finish(None);
    *phase = Some(UploadPhase::PublishCatalog);
    let publish_catalog = log.begin(UploadPhase::PublishCatalog);
    (provider.check)().map_err(source_error)?;
    check_roots(roots)?;
    inner.progress(job.plan.operation, "publishing_catalog", 0, None, "files")?;
    retry_storage::publication_guard(provider, master, &job.plan, &directory, &path, true).await?;
    (provider.check)().map_err(source_error)?;
    let catalog = noland_storage::update_catalog_with_bundle(
        provider,
        master,
        &prepared.manifest,
        prepared.packed_bytes,
    )
    .await
    .map_err(source_error)?;
    ensure!(
        catalog
            .apps
            .iter()
            .filter(|candidate| &candidate.app_id == app)
            .flat_map(|candidate| &candidate.bundles)
            .any(|candidate| candidate.bundle_id == *bundle && candidate.commit_id == *commit),
        "native committed revision was not verified in the live catalog"
    );
    publish_catalog.finish(None);
    *phase = Some(UploadPhase::CommittedReceipt);
    (provider.check)().map_err(source_error)?;
    check_roots(roots)?;
    if job.controller.is_some() {
        log.event(UploadPhase::CommittedReceipt, UploadReason::Started);
    }
    completion::record_committed(inner, job, provider, &prepared.manifest).await?;
    *phase = Some(UploadPhase::TerminalJournal);
    inner.progress(
        job.plan.operation,
        "completed",
        prepared.manifest.files.len() as u64,
        Some(prepared.manifest.files.len() as u64),
        "files",
    )
}

impl Capture {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire) || self.failed.load(Ordering::Acquire)
    }
    fn send_event(&self, event: Event) -> Result<()> {
        ensure!(!self.stopped(), "native capture consumer stopped");
        self.send
            .blocking_send(event)
            .map_err(|_| anyhow::anyhow!("native capture consumer closed"))
    }
    fn source_pool(
        self: &Arc<Self>,
        readers: usize,
    ) -> Result<
        noland_cas::held::HeldProducer<Option<(File, FileStamp, noland_snapshot::WindowsMetadata)>>,
    > {
        let memory_per_worker = noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER
            + noland_cas::held::MEMORY_OVERHEAD_PER_WORKER;
        let memory = (readers as u64)
            .checked_mul(memory_per_worker)
            .context("native capture memory admission overflow")?;
        let admission = noland_cas::held::Admission::new(
            readers,
            noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER,
            memory,
            noland_cas::held::DESCRIPTOR_LIMIT,
        )
        .map_err(source_error)?;
        let capture = Arc::clone(self);
        noland_cas::held::HeldProducer::start(admission, move |index| {
            capture.open_work(index).map_err(native_capture_error)
        })
        .map_err(source_error)
    }
    #[cfg(test)]
    fn batch(self: &Arc<Self>, start: usize, end: usize) -> Result<()> {
        let producer = self.source_pool(1)?;
        let queue = producer.queue();
        self.batch_from(start, end, &|index| {
            queue.take(index, &|| self.stopped()).map_err(source_error)
        })
    }
    fn batch_from(
        &self,
        start: usize,
        end: usize,
        sources: &dyn Fn(
            usize,
        )
            -> Result<Option<(File, FileStamp, noland_snapshot::WindowsMetadata)>>,
    ) -> Result<()> {
        (self.check)().map_err(source_error)?;
        let mut small = SmallBatch::new();
        for index in start..end {
            self.file_held(index, sources(index)?, &mut small)?;
        }
        small.finish(self)
    }
    fn open_work(
        &self,
        index: usize,
    ) -> Result<Option<(File, FileStamp, noland_snapshot::WindowsMetadata)>> {
        ensure!(!self.stopped(), "native capture stopped");
        (self.check)().map_err(source_error)?;
        // Completed authenticated receipts require no new source handle.
        if self.saved_file(index)?.is_some() {
            return Ok(None);
        }
        let Work::Upload { files, .. } = &self.plan.work else {
            bail!("native capture kind mismatch")
        };
        let expected = &files[index];
        let root = self
            .roots
            .get(&expected.root)
            .context("native source root missing")?;
        let held = capture::read_source_payload(root, &expected.relative)?;
        ensure!(
            held.1 == expected.stamp,
            "uncaptured native file changed; start a new frozen revision"
        );
        Ok(Some(held))
    }
    #[cfg(test)]
    fn file(&self, index: usize, small: &mut SmallBatch) -> Result<()> {
        self.file_held(index, self.open_work(index)?, small)
    }
    fn file_held(
        &self,
        index: usize,
        held: Option<(File, FileStamp, noland_snapshot::WindowsMetadata)>,
        small: &mut SmallBatch,
    ) -> Result<()> {
        ensure!(!self.stopped(), "native capture stopped");
        let Work::Upload {
            files,
            capture_scope,
            ..
        } = &self.plan.work
        else {
            bail!("native capture kind mismatch");
        };
        let expected = &files[index];
        if let Some(receipt) = self.saved_file(index)? {
            self.check_file_receipt(&receipt, expected, index)?;
            for wave in 0..receipt.waves {
                let saved = self
                    .wave_receipt(index, wave)?
                    .context("verified native file is missing a prepared wave receipt")?;
                self.send_event(Event::Wave(Wave {
                    file: index,
                    wave,
                    hashes: saved.hashes.clone(),
                    sources: Vec::new(),
                    lease: None,
                    cached: Some(saved),
                }))?;
            }
            self.io
                .completed_receipt_bytes
                .fetch_add(receipt.file.size, Ordering::Relaxed);
            return self.send_event(Event::File(receipt));
        }
        let root = self
            .roots
            .get(&expected.root)
            .context("native source root missing")?;
        let (mut file, stamp, native_before) = held.context("native held-file work missing")?;
        capture::verify_source_payload(root, &expected.relative, &file, &stamp, &native_before)?;
        ensure!(
            stamp == expected.stamp,
            "uncaptured native file changed; start a new frozen revision"
        );
        if let Some((prior_stamp, prior_file)) = self.previous.get(&expected.id) {
            if capture_scope.is_none()
                && prior_stamp == &stamp
                && prior_file.file_hash == expected.hash
                && prior_file.size == expected.size
                && prior_file.chunks.iter().all(|chunk| {
                    self.inherited
                        .get(&chunk.hash)
                        .is_some_and(|entry| u64::from(entry.plaintext_len) == chunk.size)
                })
            {
                capture::verify_source_payload(
                    root,
                    &expected.relative,
                    &file,
                    &stamp,
                    &native_before,
                )?;
                let receipt = FileReceipt {
                    operation: self.plan.operation,
                    index,
                    stamp,
                    file: {
                        let mut file = prior_file.clone();
                        let Work::Upload { roots, .. } = &self.plan.work else {
                            unreachable!()
                        };
                        let root = roots
                            .iter()
                            .find(|root| root.logical == expected.root)
                            .context("native reused file root role missing")?;
                        (file.persistence_class, file.semantic_role) = root.role.classification();
                        file
                    },
                    waves: 0,
                };
                // Only hash-qualified plans can reuse cross-operation file content.
                // Notify epochs cannot prove Docker's launch-lock/write-audit coverage.
                self.io
                    .hash_reuse_bytes
                    .fetch_add(receipt.file.size, Ordering::Relaxed);
                return self.send_event(Event::File(receipt));
            }
        }
        if expected.size <= noland_cas::SMALL_FILE_THRESHOLD {
            if small.wave.is_none() {
                small.owner = Some(index);
                small.wave = Some(WaveBuilder::new(self, index, 0)?);
            }
            let wave = small.wave.as_mut().unwrap();
            let result =
                small
                    .reader
                    .capture(&mut file, expected.size, &self.io, |chunk, bytes| {
                        if self.stopped() {
                            return Err(StateError::Conflict(
                                "native small-file capture stopped".into(),
                            ));
                        }
                        wave.add(self, chunk.hash.clone(), chunk.size, bytes)
                            .map_err(native_capture_error)
                    })?;
            capture::verify_source_payload(
                root,
                &expected.relative,
                &file,
                &stamp,
                &native_before,
            )?;
            ensure!(
                result.size == expected.size
                    && (capture_scope.is_some() || result.file_hash == expected.hash),
                "actual native small-file capture differs from canonical expected evidence"
            );
            let manifest = self.manifest_file(expected, &stamp, result)?;
            small.files.push(FileReceipt {
                operation: self.plan.operation,
                index,
                stamp,
                file: manifest,
                waves: usize::from(small.owner == Some(index)),
            });
            return Ok(());
        }
        let mut wave = 0usize;
        let mut builder = WaveBuilder::new(self, index, wave)?;
        let mut reader = DirectReader::default();
        let result = reader.capture(&mut file, expected.size, &self.io, |chunk, bytes| {
            if self.stopped() {
                return Err(StateError::Conflict("native capture stopped".into()));
            }
            if builder.bytes > 0
                && (builder.bytes.saturating_add(chunk.size) > WAVE_BYTES
                    || builder.hashes.len() == MAX_WAVE_CHUNKS)
            {
                builder
                    .finish(self, index, wave)
                    .map_err(native_capture_error)?;
                wave += 1;
                builder = WaveBuilder::new(self, index, wave).map_err(native_capture_error)?;
            }
            builder
                .add(self, chunk.hash.clone(), chunk.size, bytes)
                .map_err(native_capture_error)
        })?;
        if !builder.hashes.is_empty() {
            builder.finish(self, index, wave)?;
            wave += 1;
        }
        capture::verify_source_payload(root, &expected.relative, &file, &stamp, &native_before)?;
        ensure!(
            result.size == expected.size
                && (capture_scope.is_some() || result.file_hash == expected.hash),
            "actual native capture differs from canonical expected file evidence"
        );
        ensure!(
            result.chunks.len() <= MAX_CHUNKS,
            "single file exceeds native chunk-index bound"
        );
        let manifest = self.manifest_file(expected, &stamp, result)?;
        self.send_event(Event::File(FileReceipt {
            operation: self.plan.operation,
            index,
            stamp,
            file: manifest,
            waves: wave,
        }))
    }

    fn manifest_file(
        &self,
        expected: &ExpectedFile,
        stamp: &FileStamp,
        result: noland_cas::ChunkStreamResult,
    ) -> Result<ManifestFile> {
        let mtime = Some(mtime_ns_from_stamp(stamp)?);
        let Work::Upload { roots, .. } = &self.plan.work else {
            unreachable!()
        };
        let approved = roots
            .iter()
            .find(|root| root.logical == expected.root)
            .context("native captured file root role missing")?;
        let (persistence_class, semantic_role) = approved.role.classification();
        Ok(ManifestFile {
            logical_root: expected.root.clone(),
            relative_path: expected.relative.clone(),
            source_path_hint: None,
            file_type: "file".into(),
            size: result.size,
            file_hash: result.file_hash,
            chunks: result.chunks,
            mode: None,
            mtime_ns: mtime,
            uid: None,
            gid: None,
            symlink_target: None,
            persistence_class,
            semantic_role,
            association_confidence: 1.0,
            shared_app_ids: Vec::new(),
        })
    }

    fn wave_receipt(&self, file: usize, wave: usize) -> Result<Option<WaveReceipt>> {
        read_document(
            &self.directory,
            &wave_name(file, wave),
            &self.master,
            self.plan.operation,
        )
    }
    fn saved_file(&self, index: usize) -> Result<Option<FileReceipt>> {
        let Work::Upload { files, .. } = &self.plan.work else {
            bail!("native capture kind mismatch");
        };
        let batch = index / FILE_RECEIPT_BATCH;
        let mut batches = self.file_batches.lock().map_err(poison)?;
        if !batches.contains_key(&batch) {
            let saved = read_document::<FileBatch>(
                &self.directory,
                &file_batch_name(batch),
                &self.master,
                self.plan.operation,
            )?;
            if let Some(saved) = &saved {
                ensure!(
                    saved.operation == self.plan.operation
                        && saved.batch == batch
                        && saved.files.len()
                            == (files.len() - batch * FILE_RECEIPT_BATCH).min(FILE_RECEIPT_BATCH)
                        && saved
                            .files
                            .iter()
                            .enumerate()
                            .all(|(offset, receipt)| receipt.index
                                == batch * FILE_RECEIPT_BATCH + offset),
                    "native stable-file receipt batch binding changed"
                );
            }
            batches.insert(batch, saved.map(Arc::new));
        }
        Ok(batches
            .get(&batch)
            .and_then(|saved| saved.as_ref())
            .and_then(|saved| saved.files.get(index % FILE_RECEIPT_BATCH))
            .cloned())
    }
    fn check_file_receipt(
        &self,
        receipt: &FileReceipt,
        expected: &ExpectedFile,
        index: usize,
    ) -> Result<()> {
        ensure!(
            receipt.operation == self.plan.operation
                && receipt.index == index
                && receipt.stamp == expected.stamp
                && receipt.file.logical_root == expected.root
                && receipt.file.relative_path == expected.relative
                && receipt.file.size == expected.size
                && (matches!(
                    &self.plan.work,
                    Work::Upload {
                        capture_scope: Some(_),
                        ..
                    }
                ) || receipt.file.file_hash == expected.hash)
                && receipt.waves <= MAX_WAVES,
            "native captured file receipt differs from original frozen scope"
        );
        ensure!(
            receipt.file.file_hash == canonical_hash(&receipt.file.file_hash)?,
            "native captured file receipt lacks its actual canonical BLAKE3 hash"
        );
        Ok(())
    }
}

struct WaveBuilder {
    hashes: Vec<(String, u64)>,
    sources: BTreeMap<String, ChunkSource>,
    lease: Option<Arc<CasLease>>,
    cached: Option<WaveReceipt>,
    bytes: u64,
}
impl WaveBuilder {
    fn new(capture: &Capture, file: usize, wave: usize) -> Result<Self> {
        let cached = capture.wave_receipt(file, wave)?;
        if let Some(saved) = &cached {
            ensure!(
                saved.operation == capture.plan.operation
                    && saved.file == file
                    && saved.wave == wave,
                "native prepared wave identity changed"
            );
        }
        Ok(Self {
            hashes: Vec::new(),
            sources: BTreeMap::new(),
            lease: None,
            cached,
            bytes: 0,
        })
    }
    fn add(&mut self, capture: &Capture, hash: String, size: u64, bytes: &[u8]) -> Result<()> {
        ensure!(
            size == bytes.len() as u64 && size <= FASTCDC_MAX,
            "native chunk size mismatch"
        );
        if let Some(entry) = capture.inherited.get(&hash) {
            ensure!(
                entry.chunk_hash == hash && u64::from(entry.plaintext_len) == size,
                "native inherited chunk length differs from captured content"
            );
            referenced_record_end(entry)?;
            capture
                .io
                .inherited_chunk_bytes
                .fetch_add(size, Ordering::Relaxed);
        }
        if self.cached.is_none()
            && !capture.inherited.contains_key(&hash)
            && !self.sources.contains_key(&hash)
        {
            if self.lease.is_none() {
                let lease = Arc::new(capture.cas.lease().map_err(source_error)?);
                lease.retain_for_retry();
                self.lease = Some(lease);
            }
            let source = self
                .lease
                .as_ref()
                .unwrap()
                .capture_streaming_prehashed(&hash, bytes)
                .map_err(source_error)?;
            if !source.reused {
                capture.io.retained_bytes.fetch_add(size, Ordering::Relaxed);
            }
            self.sources.insert(hash.clone(), source.source);
        }
        self.hashes.push((hash, size));
        self.bytes = self
            .bytes
            .checked_add(size)
            .context("native wave size overflow")?;
        Ok(())
    }
    fn finish(&mut self, capture: &Capture, file: usize, wave: usize) -> Result<()> {
        (capture.check)().map_err(source_error)?;
        if let Some(cached) = &self.cached {
            ensure!(
                cached.hashes == self.hashes,
                "retry captured a different original chunk wave"
            );
        }
        if let Some(lease) = &self.lease {
            lease.sync_all().map_err(source_error)?;
        }
        capture.send_event(Event::Wave(Wave {
            file,
            wave,
            hashes: std::mem::take(&mut self.hashes),
            sources: std::mem::take(&mut self.sources).into_iter().collect(),
            lease: self.lease.take(),
            cached: self.cached.take(),
        }))?;
        self.bytes = 0;
        Ok(())
    }
}

fn prepare_wave(
    wave: Wave,
    admitted: BTreeSet<String>,
    directory: &ReceiptDirectory,
    path: &Path,
    master: &MasterKey,
    operation: Uuid,
    db: &StateDb,
    check: &Check,
) -> Result<WaveReceipt> {
    check().map_err(source_error)?;
    if let Some(receipt) = wave.cached {
        ensure!(
            receipt.operation == operation
                && receipt.file == wave.file
                && receipt.wave == wave.wave
                && receipt.hashes == wave.hashes,
            "native wave replay changed original scope"
        );
        for pack in &receipt.packs {
            let remote = noland_state_core::pack_key(&pack.pack_id);
            if !db
                .sync_journal_completed(operation, &remote)
                .map_err(source_error)?
            {
                verify_pack(path, pack, true)?;
            }
        }
        return Ok(receipt);
    }
    let leaf = format!("packs-{:08x}-{:08x}", wave.file, wave.wave);
    directory.create_dir(&leaf)?;
    let pack_path = path.join(&leaf);
    let packs = noland_pack::pack_chunk_files(&pack_path, master, wave.sources, |hash| {
        !admitted.contains(hash)
    })
    .map_err(source_error)?;
    // PackWriter already hashed exactly the emitted ciphertext while writing.
    // Check native confinement/privacy/size now; do not immediately reread an
    // entire freshly built pack merely to compute the same checksum again.
    for pack in &packs {
        verify_pack(path, pack, false)?;
    }
    let receipt = WaveReceipt {
        operation,
        file: wave.file,
        wave: wave.wave,
        hashes: wave.hashes,
        packs,
    };
    write_document(
        directory,
        &wave_name(wave.file, wave.wave),
        master,
        operation,
        &receipt,
    )?;
    let item = format!("native-wave:{}:{}", wave.file, wave.wave);
    db.start_sync_journal_item(
        operation,
        &item,
        noland_state_core::ContentObjectKind::Other,
        noland_state_core::SyncDirection::Upload,
        None,
        None,
        Some(0),
    )
    .map_err(source_error)?;
    db.complete_sync_journal_item(operation, &item, 0)
        .map_err(source_error)?;
    // Prepared ciphertext/index receipt is durable before plaintext staging may
    // be released. This removes only a No Land operation-owned lease, never user
    // source files or history; upload errors retain ciphertext for exact retry.
    if let Some(lease) = wave.lease {
        let lease_path = lease.root().to_owned();
        drop(lease);
        // Use the actual lease's verified CAS ancestor, never a guessed target.
        let actual_cas = lease_path
            .parent()
            .and_then(Path::parent)
            .context("native CAS lease ancestry missing")?;
        LocalCas::new(actual_cas)
            .map_err(source_error)?
            .release_lease(&lease_path)
            .map_err(source_error)?;
    }
    Ok(receipt)
}

fn verify_pack(operation_path: &Path, pack: &BuiltPack, checksum: bool) -> Result<()> {
    ensure!(
        pack.path.starts_with(operation_path)
            && pack.path.extension().and_then(|s| s.to_str()) == Some("pack"),
        "prepared native pack is outside its operation"
    );
    let relative = pack
        .path
        .strip_prefix(operation_path)?
        .to_str()
        .context("native pack path is not Unicode")?
        .replace('\\', "/");
    validate_relative(&relative)?;
    let root = SafeRoot::open(operation_path)?;
    let (mut file, stamp) = root.read_file(&relative)?;
    verify_private_file(&file)?;
    ensure!(
        stamp.size == pack.bytes && pack.bytes <= noland_state_core::constants::PACK_MAX,
        "prepared native pack size changed"
    );
    if checksum {
        let mut digest = blake3::Hasher::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        ensure!(
            pack.checksum == format!("blake3:{}", digest.finalize().to_hex()),
            "prepared native pack checksum changed"
        );
    }
    root.verify_file(&relative, &stamp)
}

fn validate_prepared(prepared: &Prepared, plan: &FrozenPlan) -> Result<()> {
    ensure!(
        prepared.operation == plan.operation && prepared.index.len() <= MAX_CHUNKS,
        "prepared native operation/index binding changed"
    );
    validate_captured_manifest(&prepared.manifest, plan)
}

/// Immutable local/remote manifest validation only; never opens a live source.
pub(super) fn validate_captured_manifest(
    manifest: &BundleManifest,
    plan: &FrozenPlan,
) -> Result<()> {
    let Work::Upload {
        app,
        roots,
        files,
        bundle,
        commit,
        metadata,
        capture_scope,
        name,
        source_identity,
        complete_approved_scope,
        software_instance_id,
        coverage,
        full_snapshot,
        ..
    } = &plan.work
    else {
        bail!("prepared native plan kind mismatch")
    };
    ensure!(
        manifest.app.app_id == *app
            && manifest.bundle_id == *bundle
            && manifest.commit_id == *commit
            && manifest.files.len() == files.len().saturating_add(metadata.len())
            && manifest.mode
                == if *complete_approved_scope {
                    BackupMode::CompleteApplication
                } else {
                    BackupMode::Custom
                }
            && manifest.tombstones.len()
                == full_snapshot.as_ref().map_or(0, |full| full.deleted.len())
            && manifest.source.instance_id == plan.instance
            && manifest.source.captured_at == plan.created_at
            && manifest.environment["software_instance_id"] == *software_instance_id
            && manifest.environment["quicksave_native"]["coverage"]
                == serde_json::to_value(coverage)?
            && serde_json::to_value(&manifest.app)?
                == serde_json::to_value(manifest_app(app, name, source_identity.as_ref()))?
            && manifest.consistency == ConsistencyKind::BestEffort
            && manifest.environment["capture_consistency"]
                == "validated_stable_files_not_application_atomic",
        "prepared native manifest identity/count changed"
    );
    noland_state_core::native_layout::native_root_layouts(manifest).map_err(source_error)?;
    if let Some(full) = full_snapshot {
        ensure!(
            manifest.environment["quicksave_native"]["full_scope"]["evidenceHash"]
                == full_scope::metadata_digest(&full.evidence)?,
            "prepared native full-scope proof changed"
        );
    }
    let actual = manifest
        .files
        .iter()
        .map(|file| (file_id(&file.logical_root, &file.relative_path), file))
        .collect::<BTreeMap<_, _>>();
    ensure!(
        actual.len() == files.len().saturating_add(metadata.len()),
        "prepared native manifest duplicates files"
    );
    let selected = manifest
        .files
        .iter()
        .map(|file| file.logical_root.as_str())
        .collect::<BTreeSet<_>>();
    ensure!(
        manifest.environment["quicksave_native_root_layouts"]
            == frozen_root_layouts_value(
                app,
                software_instance_id,
                roots,
                if full_snapshot.is_some() {
                    None
                } else {
                    Some(&selected)
                }
            )?,
        "immutable native root layout differs from the exact original kind/leaf/role scope"
    );
    for file in &manifest.files {
        let root = roots
            .iter()
            .find(|root| root.logical == file.logical_root)
            .context("captured native file has no original approved root")?;
        let (persistence, semantic) = root.role.classification();
        ensure!(file.persistence_class == persistence && file.semantic_role == semantic
            && file.mode.is_none() && file.uid.is_none() && file.gid.is_none(),
            "immutable native classification/ownership differs from original Windows source context");
    }
    for expected in files {
        let file = actual
            .get(&expected.id)
            .context("prepared manifest omitted exact selected file")?;
        let expected_mtime = Some(mtime_ns_from_stamp(&expected.stamp)?);
        ensure!(
            (capture_scope.is_some() || file.file_hash == expected.hash)
                && file.size == expected.size
                && file.file_type == "file"
                && file.mtime_ns == expected_mtime
                && file.mode.is_none()
                && file.symlink_target.is_none()
                && file.uid.is_none()
                && file.gid.is_none(),
            "prepared native payload differs from canonical expected evidence"
        );
        ensure!(
            file.file_hash == canonical_hash(&file.file_hash)?,
            "prepared native payload has a noncanonical BLAKE3 hash"
        );
    }
    for expected in metadata {
        let file = actual
            .get(&file_id(&expected.root, &expected.relative))
            .context("prepared manifest omitted frozen native metadata")?;
        ensure!(
            file.file_type
                == if expected.directory {
                    "directory"
                } else {
                    "symlink"
                }
                && file.symlink_target == expected.link.as_ref().map(|link| link.target.clone())
                && file.uid.is_none()
                && file.gid.is_none(),
            "prepared native metadata changed"
        );
    }
    Ok(())
}

fn materialize_metadata(
    roots: &[RootSpec],
    metadata: &[FrozenMetadata],
) -> Result<Vec<ManifestFile>> {
    let mut files = Vec::with_capacity(metadata.len());
    for entry in metadata {
        let root = roots
            .iter()
            .find(|root| root.logical == entry.root)
            .context("frozen native metadata root disappeared")?;
        let handle = SafeRoot::open(&root.path)?;
        ensure!(
            handle.identity()? == root.identity,
            "native metadata root changed"
        );
        if let Some(link) = &entry.link {
            handle.verify_link(&entry.relative, link)?;
        } else {
            let actual = noland_snapshot::SourcePath::new(&root.path.join(&entry.relative))
                .and_then(|path| path.open_directory())
                .map_err(source_error)?;
            ensure!(
                capture::stamp(&actual)? == entry.stamp,
                "native captured directory identity/metadata changed"
            );
        }
        let (persistence_class, semantic_role) = root.role.classification();
        let target = entry.link.as_ref().map(|link| link.target.clone());
        files.push(ManifestFile {
            logical_root: entry.root.clone(),
            relative_path: entry.relative.clone(),
            source_path_hint: None,
            file_type: if entry.directory {
                "directory"
            } else {
                "symlink"
            }
            .into(),
            size: 0,
            file_hash: noland_cas::blake3_hex(target.as_deref().unwrap_or("").as_bytes()),
            chunks: Vec::new(),
            mode: None,
            mtime_ns: Some(mtime_ns_from_stamp(&entry.stamp)?),
            uid: None,
            gid: None,
            symlink_target: target,
            persistence_class,
            semantic_role,
            association_confidence: 1.0,
            shared_app_ids: Vec::new(),
        });
    }
    Ok(files)
}

pub(super) async fn download<T: SharedStorageProvider>(
    inner: &Arc<Inner>,
    job: &Job,
    provider: &CheckedProvider<T>,
) -> Result<()> {
    use noland_restore::{DownloadJournal, PipelineOptions, RestorePlan};
    use noland_state_core::RestoreMode;
    let Work::Download {
        app,
        bundle,
        commit,
        manifest_hash,
        files,
        destination,
        identity,
        ..
    } = &job.plan.work
    else {
        bail!("native restore plan kind mismatch");
    };
    let root = SafeRoot::open(destination)?;
    ensure!(
        &root.identity()? == identity,
        "native restore destination identity changed"
    );
    let mut manifest = read_committed_manifest(provider, &job.access.master, app, *bundle)
        .await
        .map_err(source_error)?;
    ensure!(
        manifest.commit_id == *commit
            && noland_storage::compact_json_hash(&manifest).map_err(source_error)?
                == *manifest_hash,
        "authenticated restore payload changed from original frozen revision"
    );
    restore::select_payload(&mut manifest, files.as_ref())?;
    let control = job.restore.as_ref().context(
        "native restore lost its original frozen control; preview again, never downgrade",
    )?;
    restore::check_frozen_control(&job.plan, control)?;
    let mappings = control.logical_roots().map_err(source_error)?;
    control
        .validate_payload(&manifest, RestoreMode::CompleteApplication)
        .map_err(source_error)?;
    let index = noland_storage::read_pack_index(provider, &job.access.master, app, *bundle)
        .await
        .map_err(source_error)?;
    ensure!(
        index.len() <= MAX_CHUNKS,
        "native restore pack-index bound exceeded"
    );
    restore::install_recorders(inner, job.plan.operation, control)?;
    if let Some(lifecycle) = &job.access.lifecycle {
        let lifecycle = Arc::clone(lifecycle);
        control
            .set_credential_checkpoint(Arc::new(move || {
                lifecycle.checkpoint().map_err(|_| {
                    StateError::Conflict(
                        "native credential checkpoint failed before restore publication".into(),
                    )
                })
            }))
            .map_err(source_error)?;
    }
    let reports = restore::recover_recorded(inner, job.plan.operation, control)?;
    if let Some(report) = reports.last() {
        ensure!(
            report.retained_artifacts.is_empty()
                && report.owned_artifacts_clean
                && report.metadata_only_workspace,
            "native restore recovery retained artifacts; explicit native inspection is required"
        );
        if report.committed {
            return Ok(());
        }
        ensure!(
            report.rolled_back,
            "native restore recovery did not confirm rollback"
        );
    }
    control
        .validate_fresh(&manifest, RestoreMode::CompleteApplication, &mappings)
        .map_err(source_error)?;
    let (attempt, workspace) = restore::new_workspace(inner, job.plan.operation)?;
    let restore = RestorePlan {
        restore_id: attempt,
        staging: workspace,
        pack_cache: inner.paths.cache.join("restore-packs"),
        manifest,
        mode: RestoreMode::CompleteApplication,
    }
    .into_shared()
    .with_native_control(Arc::clone(control));
    let options = PipelineOptions::for_transfer_tuning(
        WorkerResources::detect(),
        TransferWorkload::Throughput,
        &provider.transfer_tuning(),
    );
    let report = noland_restore::restore_pipelined(
        provider,
        &job.access.master,
        &restore,
        &index,
        &mappings,
        Some(&inner.db),
        Some(DownloadJournal {
            db: &inner.db,
            operation_id: job.plan.operation,
        }),
        options,
        |progress| {
            (provider.check)()?;
            inner
                .progress(
                    job.plan.operation,
                    &progress.phase,
                    progress.verified_bytes,
                    Some(progress.total_bytes),
                    "bytes",
                )
                .map_err(native_capture_error)
        },
    )
    .await
    .map_err(source_error)?;
    record_progress_detail(
        &inner.db,
        job.plan.operation,
        "pipeline",
        json!({"io": report.io}),
    )?;
    let completion = restore.verify_native_completion().map_err(source_error)?;
    ensure!(
        completion.is_clean_committed(),
        "native restore completion is not authenticated/clean; retain original recovery artifacts"
    );
    ensure!(
        &root.identity()? == identity,
        "native destination changed after verified restore"
    );
    (provider.check)().map_err(source_error)
}

pub(super) struct DeletionProgressSink<'a> {
    pub inner: &'a Arc<Inner>,
    pub job: &'a Job,
}
impl noland_storage::DeletionObserver for DeletionProgressSink<'_> {
    fn progress(
        &self,
        progress: &noland_storage::DeletionProgress,
    ) -> noland_state_core::Result<()> {
        if self.job.stop.load(Ordering::Acquire) {
            return Err(StateError::Conflict("native deletion cancelled".into()));
        }
        self.inner
            .progress(
                self.job.plan.operation,
                &progress.phase,
                progress.verified_absent_bytes,
                Some(progress.total_bytes),
                "bytes",
            )
            .map_err(native_capture_error)
    }
}

pub(super) fn operation_directory(inner: &Inner, operation: Uuid, kind: &str) -> Result<PathBuf> {
    if kind == "restore" {
        let root = SafeRoot::open(&inner.paths.restore)?;
        let name = operation.to_string();
        root.create_dir(&name)?;
        let path = inner.paths.restore.join(name);
        ensure_private_directory(&path)?;
        return Ok(path);
    }
    let root = SafeRoot::open(&inner.paths.packs)?;
    let name = format!("native-{kind}-{operation}");
    root.create_dir(&name)?;
    let path = inner.paths.packs.join(name);
    ensure_private_directory(&path)?;
    Ok(path)
}

fn wave_name(file: usize, wave: usize) -> String {
    format!("wave-{file:08x}-{wave:08x}.enc")
}
fn file_batch_name(batch: usize) -> String {
    format!("files-{batch:08x}.enc")
}

fn prepared_wave_index(
    inner: &Inner,
    directory: &ReceiptDirectory,
    master: &MasterKey,
    operation: Uuid,
) -> Result<Vec<PackIndexEntry>> {
    let records = inner
        .db
        .list_sync_journal_entries(operation, None)
        .map_err(source_error)?;
    ensure!(
        records.len() <= MAX_WAVES * 4,
        "native operation receipt journal bound exceeded"
    );
    let mut index = Vec::new();
    for record in records {
        let Some(rest) = record.item_key.strip_prefix("native-wave:") else {
            continue;
        };
        let (file, wave) = rest
            .split_once(':')
            .context("invalid native wave journal key")?;
        let file = file.parse::<usize>()?;
        let wave = wave.parse::<usize>()?;
        ensure!(
            file < MAX_FILES && wave <= MAX_WAVES,
            "native wave journal identity bound exceeded"
        );
        let receipt: WaveReceipt =
            read_document(directory, &wave_name(file, wave), master, operation)?
                .context("native prepared-wave journal lost its authenticated receipt")?;
        ensure!(
            receipt.operation == operation && receipt.file == file && receipt.wave == wave,
            "native prepared-wave journal/receipt binding mismatch"
        );
        for pack in receipt.packs {
            ensure!(
                index.len().saturating_add(pack.entries.len()) <= MAX_CHUNKS,
                "native resumed pack-index bound exceeded"
            );
            index.extend(pack.entries);
        }
    }
    Ok(index)
}

struct FileCheckpoints {
    ready: Vec<bool>,
    remaining: Vec<usize>,
}
impl FileCheckpoints {
    fn new(files: usize) -> Self {
        Self {
            ready: vec![false; files],
            remaining: (0..files)
                .step_by(FILE_RECEIPT_BATCH)
                .map(|start| (files - start).min(FILE_RECEIPT_BATCH))
                .collect(),
        }
    }

    fn mark_ready(&mut self, file: usize) -> bool {
        if std::mem::replace(&mut self.ready[file], true) {
            return false;
        }
        let remaining = &mut self.remaining[file / FILE_RECEIPT_BATCH];
        *remaining -= 1;
        *remaining == 0
    }
}

fn checkpoint_files(
    directory: &ReceiptDirectory,
    master: &MasterKey,
    operation: Uuid,
    file: usize,
    files: &[Option<FileReceipt>],
    ready_waves: &[usize],
    checkpoints: &mut FileCheckpoints,
) -> Result<()> {
    let Some(receipt) = &files[file] else {
        return Ok(());
    };
    ensure!(
        ready_waves[file] <= receipt.waves,
        "extra waves for captured file"
    );
    if ready_waves[file] != receipt.waves || !checkpoints.mark_ready(file) {
        return Ok(());
    }
    let batch = file / FILE_RECEIPT_BATCH;
    let start = batch * FILE_RECEIPT_BATCH;
    let end = (start + FILE_RECEIPT_BATCH).min(files.len());
    let name = file_batch_name(batch);
    if read_document::<FileBatch>(directory, &name, master, operation)?.is_none() {
        let batch = FileBatch {
            operation,
            batch,
            files: files[start..end]
                .iter()
                .map(|file| file.as_ref().unwrap().clone())
                .collect(),
        };
        write_document(directory, &name, master, operation, &batch)?;
    }
    Ok(())
}

fn reject_unproven_reuse_journal(
    directory: &ReceiptDirectory,
    master: &MasterKey,
    operation: Uuid,
) -> Result<()> {
    let previous: Option<BTreeMap<String, (FileStamp, ManifestFile)>> =
        read_document(directory, "unchanged.enc", master, operation)?;
    // Older metadata-only operations could turn these hints into zero-wave file
    // receipts, indistinguishable from members of a captured small-file batch.
    // Do not silently recapture/rewrite their frozen ciphertext or publish it.
    ensure!(
        previous.is_none_or(|previous| previous.is_empty()),
        "legacy metadata-only capture has unproven reuse hints; start a new frozen revision"
    );
    Ok(())
}

fn previous_files(
    inner: &Inner,
    job: &Job,
    app: &AppId,
) -> Result<BTreeMap<String, (FileStamp, ManifestFile)>> {
    if matches!(
        &job.plan.work,
        Work::Upload {
            capture_scope: Some(_),
            ..
        }
    ) {
        // A matching notify uncertainty epoch is not write/mmap coverage proof.
        return Ok(BTreeMap::new());
    }
    // A small metadata projection finds the last local committed revision; no
    // source-tree enumeration or content hashing is performed for this lookup.
    for operation in inner
        .db
        .recent_matching_operations(Some(app), 16)
        .map_err(source_error)?
    {
        if operation.kind != "backup" || operation.state != "COMPLETED" {
            continue;
        }
        let prior = match inner.read_plan(operation.operation_id, &job.access.master) {
            Ok(prior)
                if prior.provider == job.plan.provider && prior.storage == job.plan.storage =>
            {
                prior
            }
            _ => continue, // Optional authenticated cache hint, not remote authority.
        };
        let Work::Upload {
            files,
            software_instance_id: prior_instance,
            roots: prior_roots,
            ..
        } = &prior.work
        else {
            continue;
        };
        let Work::Upload {
            software_instance_id: current_instance,
            roots: current_roots,
            ..
        } = &job.plan.work
        else {
            continue;
        };
        if prior_instance != current_instance || prior_roots != current_roots {
            continue;
        }

        let path = inner
            .paths
            .packs
            .join(format!("native-upload-{}", operation.operation_id));
        let directory = match ReceiptDirectory::open(inner, &path) {
            Ok(directory) => directory,
            Err(_) => continue,
        };
        let Some(prepared) = read_document::<Prepared>(
            &directory,
            "prepared.enc",
            &job.access.master,
            operation.operation_id,
        )?
        else {
            continue;
        };
        validate_prepared(&prepared, &prior)?;
        let stamps = files
            .iter()
            .map(|file| (file.id.clone(), file.stamp.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut previous = BTreeMap::new();
        for file in prepared.manifest.files {
            let id = file_id(&file.logical_root, &file.relative_path);
            if let Some(stamp) = stamps.get(&id) {
                previous.insert(id, (stamp.clone(), file));
            }
        }
        return Ok(previous);
    }
    Ok(BTreeMap::new())
}

// Shared source format validation plus the active fork's resource ceilings.
fn referenced_record_end(entry: &PackIndexEntry) -> Result<u64> {
    ensure!(
        Uuid::parse_str(&entry.pack_id).is_ok_and(|id| id.to_string() == entry.pack_id)
            && u64::from(entry.ciphertext_len) <= FASTCDC_MAX + 1024
            && u64::from(entry.plaintext_len) <= FASTCDC_MAX,
        "invalid native referenced pack record"
    );
    let end = entry.record_end().map_err(source_error)?;
    ensure!(
        end <= noland_state_core::constants::PACK_MAX,
        "native referenced pack bound overflow"
    );
    Ok(end)
}

async fn verify_referenced_packs(
    provider: &dyn SharedStorageProvider,
    index: &[PackIndexEntry],
    log: UploadLog,
    phase: &mut Option<UploadPhase>,
) -> Result<()> {
    *phase = Some(UploadPhase::BuildPackBounds);
    let build = log.begin(UploadPhase::BuildPackBounds);
    let mut bounds = BTreeMap::<String, u64>::new();
    for entry in index {
        let end = referenced_record_end(entry)?;
        bounds
            .entry(entry.pack_id.clone())
            .and_modify(|bound| *bound = (*bound).max(end))
            .or_insert(end);
    }
    let count = bounds.len();
    build.finish(Some(count));
    *phase = Some(UploadPhase::VerifyReferencedPacks);
    let stats = log.begin(UploadPhase::VerifyReferencedPacks);
    let width = provider
        .transfer_tuning()
        .max_parallel_downloads
        .clamp(1, 8);
    let mut window = RollingUploadWindow::new(width, width as u64);
    let mut pending = bounds.into_iter();
    let mut exhausted = false;
    let mut failure = None;
    loop {
        while failure.is_none() && !exhausted && window.can_push(1) {
            match pending.next() {
                None => exhausted = true,
                Some((pack, minimum)) => window
                    .push(1, async move {
                        let key =
                            noland_storage::RemoteKey::new(noland_state_core::pack_key(&pack));
                        let meta = provider.stat(&key).await?.ok_or_else(|| {
                            StateError::Integrity("referenced immutable pack is missing".into())
                        })?;
                        if meta.key != key
                            || meta.size < minimum
                            || meta.size > noland_state_core::constants::PACK_MAX
                        {
                            return Err(StateError::Integrity(
                                "referenced immutable pack size changed".into(),
                            ));
                        }
                        Ok(())
                    })
                    .map_err(source_error)?,
            }
        }
        match window.next().await {
            None => break,
            Some(Err(error)) if failure.is_none() => failure = Some(source_error(error)),
            _ => {}
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    stats.finish(Some(count));
    Ok(())
}

pub(super) fn read_document<T: DeserializeOwned>(
    directory: &ReceiptDirectory,
    name: &str,
    master: &MasterKey,
    operation: Uuid,
) -> Result<Option<T>> {
    let (file, stamp) = match directory.read_file(name) {
        Ok(value) => value,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error),
    };
    verify_private_file(&file)?;
    ensure!(
        stamp.size <= noland_storage::MAX_METADATA_BYTES + 1024 * 1024,
        "native retry receipt exceeds metadata bound"
    );
    let mut bytes = Vec::new();
    file.take(noland_storage::MAX_METADATA_BYTES + 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    directory.verify_file(name, &stamp)?;
    let aad = format!("quicksave-windows-prepared-v1:{operation}:{name}");
    ensure!(
        bytes.len() >= 40 && &bytes[..8] == RECEIPT_MAGIC,
        "native prepared receipt lacks its device-authenticated frame"
    );
    let expected = directory.mac(aad.as_bytes(), &bytes[40..])?;
    ensure!(
        bytes[8..40]
            .iter()
            .zip(expected)
            .fold(0u8, |d, (a, b)| d | (*a ^ b))
            == 0,
        "native prepared receipt device-HMAC authentication failed"
    );
    bytes.drain(..40);
    Ok(Some(
        noland_storage::open_metadata(&derive_keys(master).manifest, aad.as_bytes(), bytes)
            .map_err(source_error)?,
    ))
}

pub(super) fn write_document<T: Serialize>(
    directory: &ReceiptDirectory,
    name: &str,
    master: &MasterKey,
    operation: Uuid,
    document: &T,
) -> Result<()> {
    let aad = format!("quicksave-windows-prepared-v1:{operation}:{name}");
    let bytes =
        noland_storage::seal_metadata(&derive_keys(master).manifest, aad.as_bytes(), document)
            .map_err(source_error)?
            .envelope;
    let mac = directory.mac(aad.as_bytes(), &bytes)?;
    directory.write_new(name, |file| {
        file.write_all(RECEIPT_MAGIC)?;
        file.write_all(&mac)?;
        file.write_all(&bytes)?;
        Ok(())
    })
}

fn native_capture_error(_: anyhow::Error) -> StateError {
    StateError::Integrity(
        "native capture/publication verification failed; private details withheld".into(),
    )
}
