// SPDX-License-Identifier: GPL-3.0-only
//! Keep the portable core's !Send verifier on one joined executor thread. The
//! authorized provider remains borrowed by the operation task: no new session,
//! credential access, unbounded payload queue, or unsafe Send assertion.
use super::*;
use noland_storage::{DownloadStreamConsumer, RemoteKey};
use tokio::sync::{mpsc, oneshot};

const FRAME_BYTES: usize = 64 * 1024;
const STACK_BYTES: usize = 2 * 1024 * 1024;
// One frame being consumed and one queued; the executor has an explicit stack.
pub(super) const MEMORY_BYTES: u64 = (STACK_BYTES + 2 * FRAME_BYTES) as u64;
enum Frame {
    Restart(oneshot::Sender<Result<()>>),
    Bytes(Vec<u8>, oneshot::Sender<Result<()>>),
    Finish(oneshot::Sender<Result<()>>),
    Done(Result<()>),
}
struct Request {
    key: RemoteKey,
    frames: mpsc::Sender<Frame>,
}
struct Provider {
    identity: rs::Digest,
    requests: mpsc::Sender<Request>,
}
#[async_trait::async_trait(?Send)]
impl rs::ReplayProvider for Provider {
    fn identity(&self) -> Result<rs::Digest> {
        Ok(self.identity)
    }
    async fn stream(&self, key: &RemoteKey, consumer: &dyn DownloadStreamConsumer) -> Result<()> {
        let (frames, mut incoming) = mpsc::channel(1);
        self.requests
            .send(Request {
                key: key.clone(),
                frames,
            })
            .await
            .map_err(|_| bad("replay provider owner stopped"))?;
        while let Some(frame) = incoming.recv().await {
            match frame {
                Frame::Restart(reply) => {
                    let _ = reply.send(consumer.restart().await);
                }
                Frame::Bytes(bytes, reply) => {
                    let _ = reply.send(consumer.write(&bytes).await);
                }
                Frame::Finish(reply) => {
                    let _ = reply.send(consumer.finish().await);
                }
                // finish() is NOT successful provider completion.
                Frame::Done(result) => return result,
            }
        }
        Err(bad("replay transport cancelled"))
    }
}
struct Sink {
    frames: mpsc::Sender<Frame>,
    owner: SharedOwner,
    bytes: u64,
    live: Arc<diagnostics::Live>,
}
impl Sink {
    fn reserve(&self) -> Result<()> {
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        let next = o
            .checkpoint
            .remote_reserved
            .checked_add(self.bytes)
            .ok_or_else(|| bad("network reservation overflow"))?;
        if next > o.checkpoint.header.limits.remote_bytes {
            return Err(bad("frozen restart network budget exhausted"));
        }
        o.checkpoint.remote_reserved = next;
        o.save()?;
        self.live
            .download_reservations
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    async fn send(&self, frame: Frame, result: oneshot::Receiver<Result<()>>) -> Result<()> {
        self.frames
            .send(frame)
            .await
            .map_err(|_| bad("replay decoder stopped"))?;
        result.await.map_err(|_| bad("replay decoder cancelled"))?
    }
}
#[async_trait::async_trait]
impl DownloadStreamConsumer for Sink {
    async fn restart(&self) -> Result<()> {
        self.reserve()?;
        let (reply, result) = oneshot::channel();
        self.send(Frame::Restart(reply), result).await
    }
    async fn write(&self, bytes: &[u8]) -> Result<()> {
        // Transport bytes include failed attempts; they are not verified output.
        self.live
            .download_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        for bytes in bytes.chunks(FRAME_BYTES) {
            let (reply, result) = oneshot::channel();
            self.send(Frame::Bytes(bytes.to_vec(), reply), result)
                .await?;
        }
        Ok(())
    }
    async fn finish(&self) -> Result<()> {
        let (reply, result) = oneshot::channel();
        self.send(Frame::Finish(reply), result).await
    }
}

pub(super) struct Transfers {
    requests: mpsc::Receiver<Request>,
    owner: SharedOwner,
    extents: BTreeMap<String, u64>,
    live: Arc<diagnostics::Live>,
}
impl Transfers {
    pub async fn serve(&mut self, provider: &dyn SharedStorageProvider) -> Result<()> {
        while let Some(request) = self.requests.recv().await {
            let result = async {
                let bytes = *self
                    .extents
                    .get(&request.key.0)
                    .ok_or_else(|| bad("replay pack lacks authenticated extent"))?;
                let meta = provider
                    .stat(&request.key)
                    .await?
                    .ok_or_else(|| bad("replay pack missing"))?;
                if meta.key != request.key || meta.size != bytes || bytes > constants::PACK_MAX {
                    return Err(bad("replay pack extent invalid"));
                }
                let sink = Sink {
                    frames: request.frames.clone(),
                    owner: self.owner.clone(),
                    bytes,
                    live: self.live.clone(),
                };
                // Match core's rule: providers need not call restart initially.
                // Charge before invoking one; each explicit restart conservatively
                // charges again, including an eager initial restart callback.
                sink.reserve()?;
                let _active = diagnostics::Active::new(&self.live.active_downloads);
                provider
                    .download_stream_observed(&request.key, Path::new(""), &sink, None)
                    .await
            }
            .await;
            // Errors belong to the exact requesting worker, not another source.
            let _ = request.frames.send(Frame::Done(result)).await;
        }
        std::future::pending::<Result<()>>().await
    }
}

pub(super) struct Decoder {
    stop: Option<oneshot::Sender<bool>>,
    thread: Option<std::thread::JoinHandle<Result<rs::ReplayMetrics>>>,
}
impl Decoder {
    pub fn start(
        mut cache: rs::ReplayCache,
        runtime: &Runtime,
        identity: rs::Digest,
    ) -> Result<(Self, Transfers)> {
        let owner = runtime.owner.clone();
        // Production drains retained local prefixes before decoder startup. Only
        // frozen parent packs and already-durable uploaded prefixes can be read.
        let mut extents = BTreeMap::new();
        let mut add = |id: &str, bytes: u64| -> Result<()> {
            if extents
                .insert(pack_key(id), bytes)
                .is_some_and(|old| old != bytes)
            {
                return Err(bad("conflicting authenticated pack extents"));
            }
            Ok(())
        };
        for pack in runtime.authority.parent.values() {
            add(&pack.entry.pack_id, pack.ciphertext.bytes)?;
        }
        for upload in &owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .checkpoint
            .uploads
        {
            add(&upload.pack.pack_id, upload.pack.bytes)?;
        }
        let (requests, incoming) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let local = files::LocalFiles {
            owner: owner.clone(),
        };
        let mut factory = files::CacheFactory::new(owner.clone());
        let live = runtime.live.clone();
        let thread = std::thread::Builder::new()
            .name("retry-prefix-decoder".into())
            .stack_size(STACK_BYTES)
            .spawn(move || {
                let executor = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                executor.block_on(async move {
                    let provider = Provider { identity, requests };
                    let service = async {
                        loop {
                            let served = cache.serve_once(&provider, &local, &mut factory).await;
                            *live
                                .replay
                                .lock()
                                .map_err(|_| bad("diagnostic replay lock"))? = cache.metrics();
                            if !served? {
                                std::future::pending::<()>().await;
                            }
                        }
                        #[allow(unreachable_code)]
                        Ok::<(), StateError>(())
                    };
                    let release = {
                        tokio::pin!(service);
                        tokio::select! {
                            release = stopped => release.unwrap_or(false),
                            result = &mut service => { result?; false }
                        }
                    };
                    cache.close();
                    let metrics = cache.metrics();
                    *live
                        .replay
                        .lock()
                        .map_err(|_| bad("diagnostic replay lock"))? = metrics;
                    if release {
                        cache.release_cache()?;
                    }
                    Ok(metrics)
                })
            })?;
        Ok((
            Self {
                stop: Some(stop),
                thread: Some(thread),
            },
            Transfers {
                requests: incoming,
                owner,
                extents,
                live: runtime.live.clone(),
            },
        ))
    }
    pub fn finish(mut self, release: bool) -> Result<rs::ReplayMetrics> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(release);
        }
        self.thread
            .take()
            .ok_or_else(|| bad("decoder already joined"))?
            .join()
            .map_err(|_| bad("decoder panicked"))?
    }
}
impl Drop for Decoder {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(false);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
