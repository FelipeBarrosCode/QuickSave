// SPDX-License-Identifier: GPL-3.0-only
//! One joined durable capture transaction at a time. Provider futures can be
//! polled while the transaction hashes, encrypts checkpoints and syncs files.
use super::*;

pub(super) const STACK_BYTES: usize = 2 << 20;
pub(super) struct Work {
    pub owner: SharedOwner,
    pub journal: Arc<Mutex<rs::Journal>>,
    pub io: Arc<Mutex<files::JournalFile>>,
    pub authority: Arc<Authority>,
    pub budget: rs::DiskBudget,
    pub operation: Uuid,
    pub index: usize,
    pub ordinal: u64,
    pub offset: (u64, u64),
    pub chunk: ChunkRef,
    pub payload: Vec<u8>,
    pub backing: Option<rs::Backing>,
    pub batch_headroom: u64,
}

pub(super) struct Captured {
    pub local: Option<(rs::LocalSlice, rs::DiskLease)>,
    pub alias: Option<(Uuid, Uuid, u64)>,
}

impl Work {
    pub fn run(self) -> Result<Captured> {
        let payload_digest = blake3::hash(&self.payload);
        if self.ordinal != self.offset.0
            || self.payload.len() as u64 != self.chunk.size
            || format!("blake3:{}", payload_digest.to_hex()) != self.chunk.hash
        {
            return Err(bad("capture coordinates/payload mismatch"));
        }
        let mut local = None;
        let backing = if let Some(backing) = self.backing {
            backing
        } else {
            let (mut held, mut lease) = files::create_payload(
                &self.owner,
                &self.budget,
                self.chunk.size,
                self.batch_headroom,
            )?;
            let id = lease.artifact();
            let written = held.write_all(&self.payload);
            let account = lease.reconcile(held.allocated()?);
            written?;
            account?;
            if !self
                .owner
                .lock()
                .map_err(|_| bad("owner lock"))?
                .checkpoint
                .restart_only
            {
                held.sync()?;
            }
            let slice = rs::LocalSlice {
                artifact: id,
                offset: 0,
                object_bytes: self.chunk.size,
                seal: *payload_digest.as_bytes(),
                native_proof: held.proof()?,
            };
            local = Some((slice.clone(), lease));
            rs::Backing::LocalSlice { local: slice }
        };
        let reference = rs::ChunkReference {
            file: file_id(self.operation, self.index),
            ordinal: self.ordinal,
            file_offset: self.offset.1,
            plaintext_len: self
                .chunk
                .size
                .try_into()
                .map_err(|_| bad("chunk too large"))?,
            chunk_hash: self.chunk.hash,
            backing,
        };
        let mut io = self.io.lock().map_err(|_| bad("journal I/O lock"))?;
        io.stage(files::FrameMutation::Capture {
            index: self.index,
            count: self
                .ordinal
                .checked_add(1)
                .ok_or_else(|| bad("capture ordinal overflow"))?,
            bytes: self
                .offset
                .1
                .checked_add(self.chunk.size)
                .ok_or_else(|| bad("capture offset overflow"))?,
            new_local: local.as_ref().map(|(slice, _)| slice.clone()),
        })?;
        let alias = reference
            .backing
            .local()
            .map(|local| (local.artifact, reference.file, reference.ordinal));
        self.journal
            .lock()
            .map_err(|_| bad("journal lock"))?
            .capture(reference, self.authority.as_ref(), &mut *io)?;
        Ok(Captured { local, alias })
    }
}

type Job = (Work, tokio::sync::oneshot::Sender<Result<Captured>>);

pub(super) struct Worker {
    pool: Option<Arc<WorkQueue<codec::Task>>>,
    send: Option<std::sync::mpsc::SyncSender<Job>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Worker {
    pub fn shared(pool: Arc<WorkQueue<codec::Task>>) -> Self {
        Self {
            pool: Some(pool),
            send: None,
            thread: None,
        }
    }
    pub fn new() -> Result<Self> {
        let (send, receive) = std::sync::mpsc::sync_channel::<Job>(1);
        let thread = std::thread::Builder::new()
            .name("retry-capture-commit".into())
            .stack_size(STACK_BYTES)
            .spawn(move || {
                while let Ok((work, reply)) = receive.recv() {
                    let result =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work.run()))
                            .unwrap_or_else(|_| Err(bad("capture transaction panicked")));
                    let _ = reply.send(result);
                }
            })?;
        Ok(Self {
            pool: None,
            send: Some(send),
            thread: Some(thread),
        })
    }
    pub fn submit(&self, work: Work) -> Result<Pending<'_>> {
        let (send, receive) = tokio::sync::oneshot::channel();
        if let Some(pool) = &self.pool {
            pool.persist(Box::new(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work.run()))
                    .unwrap_or_else(|_| Err(bad("capture transaction panicked")));
                let _ = send.send(result);
            }))?;
            return Ok(Pending {
                _worker: self,
                receive,
            });
        }
        self.send
            .as_ref()
            .ok_or_else(|| bad("capture worker stopped"))?
            .try_send((work, send))
            .map_err(|_| bad("capture worker queue full or stopped"))?;
        Ok(Pending {
            _worker: self,
            receive,
        })
    }
}

pub(super) struct Pending<'a> {
    _worker: &'a Worker,
    receive: tokio::sync::oneshot::Receiver<Result<Captured>>,
}
impl Pending<'_> {
    pub async fn finish(&mut self) -> Result<Captured> {
        (&mut self.receive)
            .await
            .map_err(|_| bad("capture transaction stopped"))?
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        // Dropping the operation must never release its native lock while a
        // detached transaction is still writing. Bound this to one transaction.
        drop(self.send.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
