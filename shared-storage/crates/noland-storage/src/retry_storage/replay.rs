// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::{DownloadStreamConsumer, RemoteKey, SharedStorageProvider};
use async_trait::async_trait;
use noland_crypto::MasterKey;
use noland_pack::PackStreamDecoder;
use noland_state_core::Result;
use std::collections::VecDeque;
use std::io::{Read, Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

pub fn replay_key_binding(master: &MasterKey) -> Digest {
    blake3::derive_key("QuickSave retry repository key binding v1", &master.0)
}
pub fn provider_binding(provider: &dyn SharedStorageProvider) -> Result<Digest> {
    let identity = provider
        .storage_identity()
        .ok_or_else(|| invalid("provider lacks frozen root identity"))?;
    Ok(digest(&serde_json::to_vec(&identity)?))
}

/// May borrow a provider whose futures are !Send. Never spawned by the core.
/// Implementations must stream directly, not use an unaccounted disk fallback.
#[async_trait(?Send)]
pub trait ReplayProvider {
    fn identity(&self) -> Result<Digest>;
    async fn stream(&self, key: &RemoteKey, consumer: &dyn DownloadStreamConsumer) -> Result<()>;
}
/// Adapter for the existing direct-streaming LocalStorage/RcloneStorage APIs.
/// The empty scratch argument is unused by these implementations. Providers
/// advertising streaming support MUST NOT allocate a fallback scratch object.
pub struct StreamingReplayProvider<'a>(pub &'a dyn SharedStorageProvider);
#[async_trait(?Send)]
impl ReplayProvider for StreamingReplayProvider<'_> {
    fn identity(&self) -> Result<Digest> {
        provider_binding(self.0)
    }
    async fn stream(&self, key: &RemoteKey, consumer: &dyn DownloadStreamConsumer) -> Result<()> {
        if !self.0.supports_streaming_downloads() {
            return Err(invalid("bounded replay requires direct provider streaming"));
        }
        self.0
            .download_stream_observed(key, std::path::Path::new(""), consumer, None)
            .await
    }
}

/// Exact operation-owned local handle lookup; verify seal/native identity before
/// AND after the read. Fill the entire supplied slice or fail. No pathname from
/// a journal is ever used as authority. Core additionally checks BLAKE3/length.
pub trait LocalReplay {
    fn read_exact(&self, operation: Uuid, local: &LocalSlice, output: &mut [u8]) -> Result<()>;
}

/// Native cache file opened exclusively under an approved directory handle.
/// verify() rejects replacement, links/reparse points and changed ownership.
/// release() unlinks only this exact owned object, closes its allocation-holding
/// handles and completes native release barriers BEFORE returning success. Failure
/// retains the accounting charge/owner for explicit native recovery.
/// Drop closes handles only: it must not delete or alter permissions.
pub trait CacheFile: Read + Write + Seek + Send {
    fn truncate(&mut self) -> Result<()>;
    fn allocated_bytes(&self) -> Result<u64>;
    fn verify(&self) -> Result<()>;
    fn release(&mut self) -> Result<()>;
}
pub trait CacheFactory {
    /// Include block rounding/metadata allocation; reserve BEFORE create/write.
    fn allocation_bound(&self, logical_bytes: u64) -> Result<u64>;
    fn create(&mut self, operation: Uuid, artifact: Uuid) -> Result<Box<dyn CacheFile>>;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayMetrics {
    pub replay_remote_bytes: u64,
    pub replay_local_bytes: u64,
    pub cache_hits: u64,
    pub downloads: u64,
}
struct Meter {
    metrics: ReplayMetrics,
    remote_limit: u64,
}
struct Cached {
    file: Box<dyn CacheFile>,
    charge: DiskLease,
    bytes: u64,
    hasher: blake3::Hasher,
    verified_hash: Option<Digest>,
    transport_complete: bool,
    failed: bool,
}
struct CacheEntry {
    pack: PackReference,
    data: Arc<Mutex<Cached>>,
}
struct Sink {
    data: Arc<Mutex<Cached>>,
    expected: CiphertextIdentity,
    meter: Arc<Mutex<Meter>>,
}
#[async_trait]
impl DownloadStreamConsumer for Sink {
    async fn restart(&self) -> Result<()> {
        let mut c = self.data.lock().expect("replay cache");
        {
            let m = self.meter.lock().expect("replay meter");
            if self.expected.bytes > m.remote_limit.saturating_sub(m.metrics.replay_remote_bytes) {
                c.failed = true;
                return Err(invalid(
                    "insufficient frozen budget for complete pack transfer",
                ));
            }
        }
        c.failed = true;
        c.verified_hash = None;
        c.transport_complete = false;
        c.file.verify()?;
        c.file.truncate()?;
        c.file.seek(SeekFrom::Start(0))?;
        let allocated = c.file.allocated_bytes()?;
        c.charge.reconcile(allocated)?;
        c.bytes = 0;
        c.hasher = blake3::Hasher::new();
        c.failed = false;
        Ok(())
    }
    async fn write(&self, bytes: &[u8]) -> Result<()> {
        let mut c = self.data.lock().expect("replay cache");
        let invalid_state = c.failed || c.verified_hash.is_some();
        c.failed = true;
        {
            let mut m = self.meter.lock().expect("replay meter");
            m.metrics.replay_remote_bytes = m
                .metrics
                .replay_remote_bytes
                .saturating_add(bytes.len() as u64);
            if m.metrics.replay_remote_bytes > m.remote_limit {
                return Err(invalid("frozen remote replay budget exhausted"));
            }
        }
        if invalid_state {
            return Err(invalid("download requires restart"));
        }
        let end = c
            .bytes
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| invalid("download length overflow"))?;
        if end > self.expected.bytes {
            return Err(invalid("download exceeds exact pack length"));
        }
        let write = c.file.write_all(bytes);
        let allocated = c.file.allocated_bytes()?;
        let accounting = c.charge.reconcile(allocated);
        write?;
        accounting?;
        c.hasher.update(bytes);
        c.bytes = end;
        c.failed = false;
        Ok(())
    }
    async fn finish(&self) -> Result<()> {
        let mut c = self.data.lock().expect("replay cache");
        if c.failed || c.bytes != self.expected.bytes {
            c.failed = true;
            return Err(invalid("missing/truncated pack"));
        }
        c.failed = true;
        c.file.flush()?;
        c.file.verify()?;
        let hash = *c.hasher.finalize().as_bytes();
        if self
            .expected
            .blake3
            .is_some_and(|expected| expected != hash)
        {
            return Err(invalid("ciphertext hash mismatch"));
        }
        c.verified_hash = Some(hash);
        c.failed = false;
        Ok(())
    }
}

struct Request {
    reference: ReplayRef,
    reply: oneshot::Sender<Result<Vec<u8>>>,
}
/// Non-cloneable worker capability. At most one outstanding decoded chunk per
/// worker; the borrowed ReplayBytes prevents another request until it is dropped.
pub struct ReplayWorker {
    tx: mpsc::Sender<Request>,
}
pub struct ReplayBytes<'a> {
    bytes: Vec<u8>,
    _worker: PhantomData<&'a mut ReplayWorker>,
}
impl AsRef<[u8]> for ReplayBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
impl ReplayWorker {
    /// Blocking capture-thread bridge. Never call on a Tokio executor thread.
    pub fn read(&mut self, reference: ReplayRef) -> Result<ReplayBytes<'_>> {
        let (reply, receive) = oneshot::channel();
        self.tx
            .blocking_send(Request { reference, reply })
            .map_err(|_| invalid("replay coordinator stopped"))?;
        let bytes = receive
            .blocking_recv()
            .map_err(|_| invalid("replay request cancelled"))??;
        Ok(ReplayBytes {
            bytes,
            _worker: PhantomData,
        })
    }
    pub async fn read_async(&mut self, reference: ReplayRef) -> Result<ReplayBytes<'_>> {
        let (reply, receive) = oneshot::channel();
        self.tx
            .send(Request { reference, reply })
            .await
            .map_err(|_| invalid("replay coordinator stopped"))?;
        let bytes = receive
            .await
            .map_err(|_| invalid("replay request cancelled"))??;
        Ok(ReplayBytes {
            bytes,
            _worker: PhantomData,
        })
    }
    /// A lazy ordered prefix reader; no whole-file payload or unbounded pending
    /// reference map. The iterator should use Journal::replay_ref on demand.
    pub fn reader<I>(
        &mut self,
        file: Uuid,
        expected_chunks: u64,
        expected_bytes: u64,
        references: I,
    ) -> ReplayReader<'_, I>
    where
        I: Iterator<Item = Result<ReplayRef>>,
    {
        ReplayReader {
            worker: self,
            references,
            file,
            expected_chunks,
            expected_bytes,
            ordinal: 0,
            offset: 0,
            bytes: Vec::new(),
            cursor: 0,
            failed: false,
        }
    }
}

pub struct ReplayReader<'a, I> {
    worker: &'a mut ReplayWorker,
    references: I,
    file: Uuid,
    expected_chunks: u64,
    expected_bytes: u64,
    ordinal: u64,
    offset: u64,
    bytes: Vec<u8>,
    cursor: usize,
    failed: bool,
}
impl<I: Iterator<Item = Result<ReplayRef>>> Read for ReplayReader<'_, I> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(std::io::Error::other("retry prefix reader failed"));
        }
        let result = (|| -> Result<usize> {
            if self.cursor == self.bytes.len() {
                // Drop the previous output before requesting another MAX-sized chunk.
                self.bytes = Vec::new();
                let Some(reference) = self.references.next() else {
                    if self.ordinal != self.expected_chunks || self.offset != self.expected_bytes {
                        return Err(invalid("truncated prefix reference sequence"));
                    }
                    return Ok(0);
                };
                let reference = reference?;
                let r = &reference.reference;
                if r.file != self.file
                    || r.ordinal != self.ordinal
                    || r.file_offset != self.offset
                    || self.ordinal >= self.expected_chunks
                    || self
                        .offset
                        .checked_add(u64::from(r.plaintext_len))
                        .is_none_or(|end| end > self.expected_bytes)
                {
                    return Err(invalid("prefix order/file mismatch"));
                }
                self.ordinal += 1;
                self.offset += u64::from(r.plaintext_len);
                self.bytes = self.worker.read(reference)?.bytes;
                self.cursor = 0;
            }
            let count = out.len().min(self.bytes.len() - self.cursor);
            out[..count].copy_from_slice(&self.bytes[self.cursor..self.cursor + count]);
            self.cursor += count;
            Ok(count)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result.map_err(|e| std::io::Error::other(e.to_string()))
    }
}

/// One operation-wide cache, shared across files and all replay workers. Only
/// one provider transfer/decoder is active. `serve_once` is intentionally !Send
/// compatible and can be driven by select! in the provider-owning upload loop.
pub struct ReplayCache {
    header: Header,
    binding: Digest,
    master: MasterKey,
    budget: DiskBudget,
    rx: mpsc::Receiver<Request>,
    entries: VecDeque<CacheEntry>,
    meter: Arc<Mutex<Meter>>,
}
impl ReplayCache {
    pub fn new(journal: &Journal, master: MasterKey) -> Result<(Self, Vec<ReplayWorker>)> {
        journal.validate_local_accounting()?;
        let header = journal.header().clone();
        let budget = journal.disk_budget();
        if journal.is_poisoned() {
            return Err(invalid("ambiguous journal cannot start replay"));
        }
        let binding = header.binding_digest()?;
        if budget.operation() != header.operation
            || budget.limit() != header.limits.disk_bytes
            || replay_key_binding(&master) != header.key_binding
        {
            return Err(invalid("replay disk/key binding mismatch"));
        }
        let (tx, rx) = mpsc::channel(header.limits.queued_requests as usize);
        let workers = (0..header.limits.workers)
            .map(|_| ReplayWorker { tx: tx.clone() })
            .collect();
        let meter = Arc::new(Mutex::new(Meter {
            metrics: ReplayMetrics::default(),
            remote_limit: header.limits.remote_bytes,
        }));
        Ok((
            Self {
                header,
                binding,
                master,
                budget,
                rx,
                entries: VecDeque::new(),
                meter,
            },
            workers,
        ))
    }
    pub fn metrics(&self) -> ReplayMetrics {
        self.meter.lock().expect("replay meter").metrics
    }
    pub fn cache_reserved_bytes(&self) -> u64 {
        self.entries
            .iter()
            .map(|e| e.data.lock().expect("replay cache").charge.reserved())
            .sum()
    }
    /// Cancelling this future drops only the current reply, not its cache charge
    /// or owned object. A partial cache entry is reset before reuse. On shutdown,
    /// drop workers/close(), join capture threads, then explicitly release_cache.
    /// Request errors are delivered to the worker; false means channel EOF.
    pub async fn serve_once(
        &mut self,
        provider: &dyn ReplayProvider,
        local: &dyn LocalReplay,
        factory: &mut dyn CacheFactory,
    ) -> Result<bool> {
        let Some(request) = self.rx.recv().await else {
            return Ok(false);
        };
        if request.reply.is_closed() {
            return Ok(true);
        }
        let result = self
            .resolve(&request.reference, provider, local, factory)
            .await;
        let _ = request.reply.send(result);
        Ok(true)
    }
    /// Reject queued requests and unblock blocking workers. Does not delete data.
    pub fn close(&mut self) {
        self.rx.close();
        while let Ok(request) = self.rx.try_recv() {
            let _ = request
                .reply
                .send(Err(invalid("replay coordinator stopped")));
        }
    }
    pub fn release_cache(&mut self) -> Result<()> {
        while !self.entries.is_empty() {
            self.evict_front()?;
        }
        Ok(())
    }
    fn evict_front(&mut self) -> Result<()> {
        let entry = self.entries.front().expect("cache entry");
        {
            let mut c = entry.data.lock().expect("replay cache");
            let Cached { file, charge, .. } = &mut *c;
            charge.release_owned(None, || {
                file.verify()?;
                file.release()
            })?;
        }
        self.entries.pop_front();
        Ok(())
    }
    async fn resolve(
        &mut self,
        token: &ReplayRef,
        provider: &dyn ReplayProvider,
        local: &dyn LocalReplay,
        factory: &mut dyn CacheFactory,
    ) -> Result<Vec<u8>> {
        if token.binding != self.binding {
            return Err(invalid("foreign replay token"));
        }
        let r = &token.reference;
        r.validate(&self.header)?;
        if let Some(slice) = r.backing.local() {
            self.budget
                .validate_local(slice.artifact, slice.object_bytes)?;
            let mut bytes = vec![0; r.plaintext_len as usize];
            local.read_exact(self.header.operation, slice, &mut bytes)?;
            if chunk_hash(&bytes) != r.chunk_hash {
                return Err(invalid("local slice hash mismatch"));
            }
            let mut meter = self.meter.lock().expect("replay meter");
            meter.metrics.replay_local_bytes = meter
                .metrics
                .replay_local_bytes
                .saturating_add(bytes.len() as u64);
            return Ok(bytes);
        }
        if provider.identity()? != self.header.provider_identity {
            return Err(invalid("provider scope mismatch"));
        }
        let pack = r.backing.pack().expect("remote backing");
        let position = self.entries.iter().position(|e| {
            e.pack.repository == pack.repository
                && e.pack.entry.pack_id == pack.entry.pack_id
                && e.pack.ciphertext == pack.ciphertext
        });
        let data = if let Some(position) = position {
            let entry = self.entries.remove(position).expect("cached pack");
            let data = entry.data.clone();
            self.entries.push_back(entry);
            data
        } else {
            let bound = factory.allocation_bound(pack.ciphertext.bytes)?;
            if bound < pack.ciphertext.bytes || bound > self.header.limits.cache_bytes {
                return Err(invalid("pack exceeds ciphertext cache budget"));
            }
            while self
                .cache_reserved_bytes()
                .checked_add(bound)
                .is_none_or(|bytes| bytes > self.header.limits.cache_bytes)
                || self.entries.len() >= self.header.limits.cache_packs as usize
                || self
                    .budget
                    .usage()
                    .charged
                    .checked_add(bound)
                    .is_none_or(|bytes| bytes > self.budget.limit())
            {
                if self.entries.is_empty() {
                    return Err(invalid("operation disk budget exhausted"));
                }
                self.evict_front()?;
            }
            let artifact = Uuid::new_v4();
            let mut charge = self
                .budget
                .reserve(artifact, DiskKind::DownloadCache, bound)?;
            let file = factory.create(self.header.operation, artifact)?;
            charge.reconcile(file.allocated_bytes()?)?;
            let data = Arc::new(Mutex::new(Cached {
                file,
                charge,
                bytes: 0,
                hasher: blake3::Hasher::new(),
                verified_hash: None,
                transport_complete: false,
                failed: true,
            }));
            self.entries.push_back(CacheEntry {
                pack: pack.clone(),
                data: data.clone(),
            });
            data
        };
        let ready = {
            let c = data.lock().expect("replay cache");
            !c.failed && c.transport_complete && c.verified_hash.is_some()
        };
        if !ready {
            let sink = Sink {
                data: data.clone(),
                expected: pack.ciphertext.clone(),
                meter: self.meter.clone(),
            };
            // Do not depend on providers remembering to call restart initially.
            sink.restart().await?;
            self.meter.lock().expect("replay meter").metrics.downloads += 1;
            // Transport success is necessary even if it called finish earlier.
            if let Err(error) = provider.stream(&pack.remote_key(), &sink).await {
                let mut c = data.lock().expect("replay cache");
                c.failed = true;
                c.verified_hash = None;
                return Err(error);
            }
            sink.finish().await?;
            data.lock().expect("replay cache").transport_complete = true;
        } else {
            self.meter.lock().expect("replay meter").metrics.cache_hits += 1;
        }
        decode_cached(&data, pack, &self.master).await
    }
}

async fn decode_cached(
    data: &Arc<Mutex<Cached>>,
    pack: &PackReference,
    master: &MasterKey,
) -> Result<Vec<u8>> {
    let expected = {
        let mut c = data.lock().expect("replay cache");
        let expected = c
            .verified_hash
            .ok_or_else(|| invalid("unverified ciphertext cache"))?;
        c.failed = true;
        c.file.verify()?;
        c.file.seek(SeekFrom::Start(0))?;
        expected
    };
    let mut decoder = PackStreamDecoder::new(&pack.entry.pack_id, vec![(&pack.entry).into()])?;
    let mut output = None;
    let mut hasher = blake3::Hasher::new();
    let mut count = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = data.lock().expect("replay cache").file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .ok_or_else(|| invalid("cache size overflow"))?;
        if count > pack.ciphertext.bytes {
            return Err(invalid("cache grew past exact pack length"));
        }
        hasher.update(&buffer[..n]);
        decoder.push_owned(&buffer[..n], master, |_, bytes| {
            output = Some(bytes);
            Ok(())
        })?;
        // Cooperate with the provider owner's select/cancellation loop; no native
        // lock is held across the yield and no partial plaintext is exposed.
        tokio::task::yield_now().await;
    }
    decoder.finish()?;
    let mut c = data.lock().expect("replay cache");
    c.file.verify()?;
    if count != pack.ciphertext.bytes || hasher.finalize().as_bytes() != &expected {
        return Err(invalid("ciphertext cache changed/truncated"));
    }
    c.failed = false;
    output.ok_or_else(|| invalid("missing selected pack record"))
}
