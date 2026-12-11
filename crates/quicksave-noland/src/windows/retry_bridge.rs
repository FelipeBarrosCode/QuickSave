// SPDX-License-Identifier: GPL-3.0-only
//! Windows adaptation of the active Unix retry/bridge.rs joined executor.
//! Core !Send verification stays local; the authorized provider remains borrowed
//! on the operation task. No credentials, provider session or unsafe Send shim.
use super::*;
use noland_storage::{DownloadStreamConsumer, RemoteKey};
use tokio::sync::oneshot;

type StorageResult<T> = noland_state_core::Result<T>;
const FRAME_BYTES: usize = 64 * 1024;
const STACK_BYTES: usize = 2 * 1024 * 1024;
pub(super) const MEMORY_BYTES: u64 = (STACK_BYTES + 2 * FRAME_BYTES) as u64;
fn stopped(message: &str) -> StateError {
    StateError::Integrity(format!("native retry bridge: {message}"))
}
enum Frame {
    Restart(oneshot::Sender<StorageResult<()>>),
    Bytes(Vec<u8>, oneshot::Sender<StorageResult<()>>),
    Finish(oneshot::Sender<StorageResult<()>>),
    Done(StorageResult<()>),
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
    fn identity(&self) -> StorageResult<rs::Digest> {
        Ok(self.identity)
    }
    async fn stream(
        &self,
        key: &RemoteKey,
        consumer: &dyn DownloadStreamConsumer,
    ) -> StorageResult<()> {
        let (frames, mut incoming) = mpsc::channel(1);
        self.requests
            .send(Request {
                key: key.clone(),
                frames,
            })
            .await
            .map_err(|_| stopped("provider owner stopped"))?;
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
                // A consumer finish is not immutable/provider success.
                Frame::Done(result) => return result,
            }
        }
        Err(stopped("transport cancelled"))
    }
}
struct Sink {
    frames: mpsc::Sender<Frame>,
}
impl Sink {
    async fn send(
        &self,
        frame: Frame,
        result: oneshot::Receiver<StorageResult<()>>,
    ) -> StorageResult<()> {
        self.frames
            .send(frame)
            .await
            .map_err(|_| stopped("decoder stopped"))?;
        result.await.map_err(|_| stopped("decoder cancelled"))?
    }
}
#[async_trait::async_trait]
impl DownloadStreamConsumer for Sink {
    async fn restart(&self) -> StorageResult<()> {
        let (reply, result) = oneshot::channel();
        self.send(Frame::Restart(reply), result).await
    }
    async fn write(&self, bytes: &[u8]) -> StorageResult<()> {
        for bytes in bytes.chunks(FRAME_BYTES) {
            let (reply, result) = oneshot::channel();
            self.send(Frame::Bytes(bytes.to_vec(), reply), result)
                .await?;
        }
        Ok(())
    }
    async fn finish(&self) -> StorageResult<()> {
        let (reply, result) = oneshot::channel();
        self.send(Frame::Finish(reply), result).await
    }
}
pub(super) struct Transfers {
    requests: mpsc::Receiver<Request>,
}
impl Transfers {
    pub async fn serve(&mut self, provider: &PersistentReplayProvider<'_>) -> Result<()> {
        while let Some(request) = self.requests.recv().await {
            let sink = Sink {
                frames: request.frames.clone(),
            };
            // This checks authenticated extents and reserves the initial attempt
            // BEFORE provider download, even if it never calls restart().
            let result = provider.stream(&request.key, &sink).await;
            let _ = request.frames.send(Frame::Done(result)).await;
        }
        // EOF may precede the final capture events. Only the drive owns shutdown.
        std::future::pending::<Result<()>>().await
    }
}

pub(super) struct Decoder {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<Result<rs::ReplayCache>>>,
}
impl Decoder {
    pub fn start(
        mut cache: rs::ReplayCache,
        inventory: Arc<Mutex<Inventory>>,
        identity: rs::Digest,
        metrics: Arc<Mutex<rs::ReplayMetrics>>,
    ) -> Result<(Self, Transfers)> {
        let (requests, incoming) = mpsc::channel(1);
        let (stop, stopped) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name("quicksave-win-retry-decoder".into())
            .stack_size(STACK_BYTES)
            .spawn(move || {
                let executor = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let local = native::Local(Arc::clone(&inventory));
                let mut factory = native::CacheFactory::new(inventory);
                let provider = Provider { identity, requests };
                let result = executor.block_on(async {
                    let service = async {
                        loop {
                            let served = cache.serve_once(&provider, &local, &mut factory).await;
                            *metrics.lock().map_err(poison)? = cache.metrics();
                            if !served.map_err(source_error)? {
                                std::future::pending::<()>().await;
                            }
                        }
                        #[allow(unreachable_code)]
                        Ok::<(), anyhow::Error>(())
                    };
                    tokio::pin!(service);
                    tokio::select! {
                        _ = stopped => Ok(()),
                        result = &mut service => result,
                    }
                });
                // Drop the in-flight reply, reject queued replies, then return
                // ownership. Exact cache release waits for the reader join.
                cache.close();
                *metrics.lock().map_err(poison)? = cache.metrics();
                result?;
                Ok(cache)
            })?;
        Ok((
            Self {
                stop: Some(stop),
                thread: Some(thread),
            },
            Transfers { requests: incoming },
        ))
    }
    pub fn finish(mut self) -> Result<rs::ReplayCache> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.thread
            .take()
            .context("retry decoder already joined")?
            .join()
            .map_err(|_| anyhow::anyhow!("retry decoder panicked"))?
    }
}
impl Drop for Decoder {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_are_64k_and_wait_for_ack_or_cancellation() -> Result<()> {
        let (frames, mut incoming) = mpsc::channel(1);
        let sink = Sink { frames };
        let bytes = vec![7; 2 * FRAME_BYTES + 17];
        let writing = sink.write(&bytes);
        tokio::pin!(writing);
        for expected in [FRAME_BYTES, FRAME_BYTES, 17] {
            let frame = tokio::select! {
                frame = incoming.recv() => frame.context("missing bridge frame")?,
                result = &mut writing => panic!("write finished before acknowledgement: {result:?}"),
                _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("bridge stalled"),
            };
            let Frame::Bytes(bytes, reply) = frame else {
                panic!("unexpected bridge frame")
            };
            assert_eq!(bytes.len(), expected);
            assert!(tokio::time::timeout(Duration::from_millis(5), &mut writing)
                .await
                .is_err());
            assert!(
                incoming.try_recv().is_err(),
                "unacknowledged payload accumulated"
            );
            reply.send(Ok(())).unwrap();
        }
        writing.await?;

        let (frames, mut incoming) = mpsc::channel(1);
        let sink = Sink { frames };
        let writing = sink.write(b"cancelled");
        tokio::pin!(writing);
        let frame = tokio::select! {
            frame = incoming.recv() => frame.context("missing cancellation frame")?,
            result = &mut writing => panic!("unexpected completion: {result:?}"),
        };
        drop(frame);
        assert!(tokio::time::timeout(Duration::from_secs(5), writing)
            .await?
            .is_err());
        Ok(())
    }

    struct Consumer;
    #[async_trait::async_trait]
    impl DownloadStreamConsumer for Consumer {
        async fn restart(&self) -> StorageResult<()> {
            Ok(())
        }
        async fn write(&self, _: &[u8]) -> StorageResult<()> {
            Ok(())
        }
        async fn finish(&self) -> StorageResult<()> {
            Ok(())
        }
    }
    #[tokio::test]
    async fn decoder_finish_does_not_hide_later_provider_failure() -> Result<()> {
        let (requests, mut incoming) = mpsc::channel(1);
        let provider = Provider {
            identity: [3; 32],
            requests,
        };
        let key = RemoteKey::new("fixture.pack");
        let stream = rs::ReplayProvider::stream(&provider, &key, &Consumer);
        tokio::pin!(stream);
        let request = tokio::select! {
            request = incoming.recv() => request.context("missing provider request")?,
            result = &mut stream => panic!("premature stream completion: {result:?}"),
        };
        assert_eq!(request.key, key);
        let sink = Sink {
            frames: request.frames.clone(),
        };
        tokio::select! {
            result = sink.finish() => result?,
            result = &mut stream => panic!("finish treated as provider success: {result:?}"),
        }
        assert!(tokio::time::timeout(Duration::from_millis(5), &mut stream)
            .await
            .is_err());
        request
            .frames
            .send(Frame::Done(Err(stopped("synthetic provider failure"))))
            .await
            .map_err(|_| anyhow::anyhow!("bridge request disappeared"))?;
        assert!(tokio::time::timeout(Duration::from_secs(5), stream)
            .await?
            .is_err());
        Ok(())
    }
}
