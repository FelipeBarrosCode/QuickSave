// SPDX-License-Identifier: GPL-3.0-only
//! Bounded additive transfers. The backend can acknowledge individual members;
//! only the journal owner consumes those notices and releases native credits.
use super::*;
use noland_storage::streaming_upload::ready_group_sizes;
use noland_storage::{
    ImmutableUpload, ImmutableUploadCompletion, ImmutableUploadObserver, RemoteKey, RemoteMeta,
    RollingUploadWindow, UploadReservation,
};
use tokio::sync::{mpsc, OnceCell};

struct Member {
    plan: Uuid,
    receipt: Option<rs::Digest>,
    checksum: rs::Digest,
    bytes: u64,
    source: Held,
    transfer: ImmutableUpload,
}
struct Notice {
    plan: Uuid,
    receipt: rs::Digest,
    bytes: u64,
    credit: UploadReservation,
}
struct Observer {
    members: Mutex<Vec<Member>>,
    send: mpsc::Sender<Notice>,
    credit: UploadReservation,
}
impl Observer {
    fn acknowledge(&self, member: &mut Member, snapshot: bool) -> Result<()> {
        let Some(receipt) = member.receipt else {
            return Ok(());
        };
        let hash = if snapshot {
            member.source.transfer_hash()?
        } else {
            member.source.hash()?
        };
        if member.source.len()? != member.bytes || hash != member.checksum {
            return Err(bad("immutable upload source changed"));
        }
        self.send
            .try_send(Notice {
                plan: member.plan,
                receipt,
                bytes: member.bytes,
                credit: self.credit.clone(),
            })
            .map_err(|_| bad("immutable member notice exceeds transfer window"))?;
        member.receipt = None;
        Ok(())
    }

    fn finish(&self, returned: Vec<RemoteMeta>, snapshot: bool) -> Result<()> {
        let mut sizes = HashMap::new();
        for meta in returned {
            if sizes.insert(meta.key, meta.size).is_some() {
                return Err(bad("duplicate immutable upload result"));
            }
        }
        let mut members = self
            .members
            .lock()
            .map_err(|_| bad("upload members lock"))?;
        if sizes.len() != members.len()
            || members
                .iter()
                .any(|m| sizes.get(&m.transfer.key) != Some(&m.bytes))
        {
            return Err(bad("immutable upload result differs from sealed plan"));
        }
        for m in members.iter_mut() {
            self.acknowledge(m, snapshot)?;
        }
        Ok(())
    }
}
impl ImmutableUploadObserver for Observer {
    fn completed(
        &self,
        uploads: &[ImmutableUpload],
        _completion: ImmutableUploadCompletion,
    ) -> Result<()> {
        let mut members = self
            .members
            .lock()
            .map_err(|_| bad("upload members lock"))?;
        // Actual group backends can report their staging pathname. Never open
        // a reported path or derive authority from it; match the submitted key.
        if uploads.len() > members.len()
            || uploads
                .iter()
                .any(|u| !members.iter().any(|m| m.transfer.key == u.key))
        {
            return Err(bad("immutable upload notice outside its group"));
        }
        for upload in uploads {
            let member = members
                .iter_mut()
                .find(|m| m.transfer.key == upload.key)
                .unwrap();
            self.acknowledge(member, true)?;
        }
        Ok(())
    }
}

pub(super) struct Finished {
    copies: Vec<Uuid>,
    result: Result<()>,
}

// Do not use the SQLite-capable session or its size-only inventory shortcut.
// The observed additive call is the provider's authoritative member interface.
async fn transfer(
    provider: &dyn SharedStorageProvider,
    root_ready: Arc<OnceCell<()>>,
    pool: Option<Arc<WorkQueue<codec::Task>>>,
    observer: Observer,
    copies: Vec<Uuid>,
    uploads: Vec<ImmutableUpload>,
) -> Result<Finished> {
    let result = async {
        root_ready
            .get_or_try_init(|| provider.ensure_root())
            .await?;
        let returned = if copies.is_empty() {
            let one = &uploads[0];
            vec![provider.upload_immutable(&one.local, &one.key).await?]
        } else {
            provider
                .upload_immutable_bulk_observed(&uploads, Some(&observer))
                .await?
        };
        let snapshot = !copies.is_empty();
        if let Some(pool) = pool {
            use noland_state_core::transfer_clock::PublicationExecutor;
            let (reply, receive) = tokio::sync::oneshot::channel();
            let check = Box::new(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    observer.finish(returned, snapshot)
                }))
                .unwrap_or_else(|_| Err(bad("upload verification panicked")));
                let _ = reply.send(result);
            });
            if let Err(inline) = pool.try_publish(check) {
                inline();
            }
            receive
                .await
                .map_err(|_| bad("upload verification stopped"))?
        } else {
            observer.finish(returned, snapshot)
        }
    }
    .await;
    Ok(Finished { copies, result })
}

pub(super) struct Uploads<'a> {
    provider: &'a dyn SharedStorageProvider,
    pub limits: Limits,
    pub transfer_limit: usize,
    window: RollingUploadWindow<'a, Finished>,
    root_ready: Arc<OnceCell<()>>,
    send: mpsc::Sender<Notice>,
    receive: mpsc::Receiver<Notice>,
    queued: HashSet<Uuid>,
    group_limit: usize,
    snapshot: bool,
}

pub(super) struct Inventory {
    pub waiting: bool,
    pub count: usize,
    pub bytes: u64,
    pub no_uploads: bool,
}
impl<'a> Uploads<'a> {
    /// Drive provider I/O without mutating journal state while a durable capture
    /// transaction is in flight. Settle these completions only after it joins.
    pub async fn pump(&mut self) -> Result<Finished> {
        self.window
            .next()
            .await
            .ok_or_else(|| bad("upload window stopped"))?
    }

    pub fn settle(&mut self, runtime: &mut Runtime, finished: Finished) -> Result<()> {
        while let Ok(notice) = self.receive.try_recv() {
            self.accept(runtime, notice)?;
        }
        let Finished { copies, result } = finished;
        result?;
        for id in copies {
            runtime.release_transfer(id)?;
        }
        Ok(())
    }
    pub fn new(
        runtime: &Runtime,
        provider: &'a dyn SharedStorageProvider,
        target: u64,
        recovery: bool,
    ) -> Result<Self> {
        let tuning = provider.transfer_tuning().normalized();
        let slots = upload_slots(&tuning);
        let snapshot = provider.supports_parallel_upload_groups();
        let group_limit = Limits::new(slots, 1, target)
            .group_limit(provider)
            .min(tuning.max_bulk_files);
        let mut o = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
        o.transfer_headroom = 0;
        let room = o.work_available()?;
        // A child can keep completed snapshot paths until it exits, even
        // after their network credits permit another child to start.
        let overhead = files::TRANSFER_OVERHEAD * (slots * group_limit) as u64;
        let normal_bytes = if snapshot {
            room.saturating_sub(overhead) / 4
        } else {
            room / 2
        };
        let retained_max = if recovery {
            o.checkpoint
                .sealed
                .values()
                .map(|p| p.bytes)
                .max()
                .unwrap_or(0)
        } else {
            0
        };
        let bytes = tuning.max_bulk_bytes.min(normal_bytes.max(retained_max));
        if snapshot {
            // Keep room for transport snapshots separate from replay cache and
            // from plaintext/codec allocations, without inventing disk leases.
            // A resumed, larger immutable pack can use the lane by itself.
            o.transfer_headroom = bytes.saturating_mul(2).saturating_add(overhead).min(room);
        }
        let limits = Limits::new(slots, bytes, target);
        let (send, receive) = mpsc::channel(slots);
        Ok(Self {
            provider,
            limits,
            transfer_limit: slots,
            window: RollingUploadWindow::new(slots, bytes),
            root_ready: Arc::new(OnceCell::new()),
            send,
            receive,
            queued: HashSet::new(),
            group_limit,
            snapshot,
        })
    }
    pub fn is_empty(&self) -> bool {
        self.window.is_empty()
    }
    pub fn len(&self) -> usize {
        self.window.len()
    }
    pub fn bytes(&self) -> u64 {
        self.window.bytes()
    }

    pub fn enqueue(&mut self, runtime: &mut Runtime, prepare_more: bool) -> Result<Inventory> {
        loop {
            let available = self.transfer_limit.saturating_sub(self.len());
            let (mut candidates, contents, copy_room) = {
                let o = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
                let sealed = &o.checkpoint.sealed;
                let candidates = sealed
                    .iter()
                    .filter(|(id, _)| !self.queued.contains(*id))
                    .take(self.group_limit.min(available))
                    .map(|(&id, pack)| (id, pack.bytes))
                    .collect::<Vec<_>>();
                (
                    candidates,
                    Inventory {
                        waiting: available == 0 && sealed.len() > self.queued.len(),
                        count: sealed.len() - self.queued.len() + self.len(),
                        bytes: runtime.sealed_bytes,
                        no_uploads: o.checkpoint.uploads.is_empty(),
                    },
                    o.transfer_available()?,
                )
            };
            if candidates.is_empty() {
                return Ok(contents);
            }
            if candidates[0].1 > self.limits.bytes {
                return Err(bad("frozen sealed pack exceeds current transfer admission"));
            }
            if self.snapshot {
                let mut remaining = copy_room;
                let mut fit = 0;
                for &(_, bytes) in &candidates {
                    let amount = files::transfer_allocation(bytes)?;
                    if amount > remaining {
                        break;
                    }
                    remaining -= amount;
                    fit += 1;
                }
                candidates.truncate(fit);
                if fit == 0 && self.is_empty() {
                    return Err(bad("frozen sealed pack exceeds transfer snapshot headroom"));
                }
            }
            let count = ready_group_sizes(
                candidates.iter().map(|&(_, bytes)| bytes),
                &self.window,
                &self.limits,
                prepare_more,
            );
            if count == 0 {
                return Ok(Inventory {
                    waiting: true,
                    ..contents
                });
            }
            let mut copies = Vec::new();
            let mut members = Vec::with_capacity(count);
            let mut uploads = Vec::with_capacity(count);
            let mut bytes = 0;
            for (plan, size) in candidates.into_iter().take(count) {
                // The checkpoint alone owns the potentially large index until
                // durable promotion. Give the provider only its exact witness.
                let (mut source, path, key, hash, receipt) = {
                    let o = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
                    let pack = o
                        .checkpoint
                        .sealed
                        .get(&plan)
                        .ok_or_else(|| bad("sealed plan missing"))?;
                    if size != pack.bytes {
                        return Err(bad("sealed plan size changed"));
                    }
                    (
                        Runtime::open_sealed(&o, plan, pack)?,
                        pack.path.clone(),
                        RemoteKey::new(pack_key(&pack.pack_id)),
                        checksum(&pack.checksum)?,
                        json_digest(&(plan, pack))?,
                    )
                };
                let (path, source) = if self.snapshot {
                    let (id, path, source) = runtime.stage_transfer(size, hash, source)?;
                    copies.push(id);
                    (path, source)
                } else {
                    if source.hash()? != hash {
                        return Err(bad("upload ciphertext changed"));
                    }
                    (path, source)
                };
                let transfer = ImmutableUpload::new(path, key);
                uploads.push(transfer.clone());
                bytes += size;
                self.queued.insert(plan);
                members.push(Member {
                    plan,
                    bytes: size,
                    receipt: Some(receipt),
                    checksum: hash,
                    source,
                    transfer,
                });
            }
            let send = self.send.clone();
            // Record exact owned ciphertext and transfer objects before any
            // provider side effect, including in restart-only capture mode.
            runtime
                .owner
                .lock()
                .map_err(|_| bad("owner lock"))?
                .persist()?;
            let provider = self.provider;
            let root_ready = self.root_ready.clone();
            let pool = runtime.live.pool.get().and_then(std::sync::Weak::upgrade);
            self.window.push_tracked(count, bytes, move |credit| {
                transfer(
                    provider,
                    root_ready,
                    pool,
                    Observer {
                        members: Mutex::new(members),
                        send,
                        credit,
                    },
                    copies,
                    uploads,
                )
            })?;
            runtime.peak_uploads = runtime.peak_uploads.max(self.len());
        }
    }

    fn accept(&mut self, runtime: &mut Runtime, notice: Notice) -> Result<()> {
        let Notice {
            plan,
            receipt,
            bytes,
            credit,
        } = notice;
        if !self.queued.remove(&plan) {
            return Err(bad("immutable completion is not queued"));
        }
        runtime.accept_upload(plan, receipt)?;
        credit.completed(1, bytes);
        Ok(())
    }
    pub async fn next(
        &mut self,
        runtime: &mut Runtime,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        tokio::select! {
            biased;
            notice = self.receive.recv() => {
                if cancelled() { return Err(cancellation_error()); }
                self.accept(runtime, notice.ok_or_else(|| bad("member notice stream stopped"))?)?;
            }
            finished = self.window.next() => {
                if cancelled() { return Err(cancellation_error()); }
                // Finish can be ready in the same poll that queued a callback.
                // Persist each confirmed member even if another member failed.
                // Only retire copies when the borrowed provider future (and any
                // held backend staging links) has exited. On errors retain them
                // for exact native cleanup on the next retry.
                self.settle(runtime, finished.ok_or_else(|| bad("upload window stopped"))??)?;
            }
        }
        Ok(())
    }
}

impl Runtime {
    fn open_sealed(o: &files::Owner, id: Uuid, pack: &BuiltPack) -> Result<Held> {
        o.check()?;
        let artifact = o
            .checkpoint
            .inventory
            .get(&id)
            .filter(|a| a.kind == 2)
            .ok_or_else(|| bad("upload inventory missing"))?;
        if pack.path != o.root.path().join(&artifact.name) {
            return Err(bad("upload path escaped held inventory"));
        }
        let held = Held::open(o.root.clone(), artifact)?;
        if held.len()? != pack.bytes {
            return Err(bad("upload ciphertext length changed"));
        }
        Ok(held)
    }
    fn stage_transfer(
        &mut self,
        bytes: u64,
        hash: rs::Digest,
        mut source: Held,
    ) -> Result<(Uuid, PathBuf, Held)> {
        let id = Uuid::new_v4();
        let allocation = files::transfer_allocation(bytes)?;
        let mut charge = self
            .budget
            .reserve(id, rs::DiskKind::SealedPack, allocation)?;
        let (mut held, cloned) = files::create_transfer(&self.owner, id, allocation, &source)?;
        let copied = if cloned {
            Ok(held.len()?)
        } else {
            std::io::copy(&mut Read::by_ref(&mut source).take(bytes), &mut held)
        };
        let allocated = held.allocated()?;
        charge.reconcile(allocated)?;
        if copied? != bytes || source.len()? != bytes {
            return Err(bad("upload snapshot length differs from sealed ciphertext"));
        }
        if allocated > files::transfer_copy_allocation(bytes)? {
            return Err(bad(
                "upload snapshot exceeded its filesystem allocation reservation",
            ));
        }
        if held.hash()? != hash {
            return Err(bad(
                "upload snapshot checksum differs from sealed ciphertext",
            ));
        }
        source.verify()?;
        held.sync()?;
        let path = {
            let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            let artifact = o.checkpoint.inventory.get_mut(&id).unwrap();
            artifact.sealed_proof = Some(hash);
            let name = artifact.name.clone();
            o.save_progress(256)?;
            o.root.path().join(name)
        };
        self.leases.insert(id, charge);
        Ok((id, path, held))
    }
    pub(super) fn release_transfer(&mut self, id: Uuid) -> Result<()> {
        let (root, artifact) = {
            let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            let artifact = o
                .checkpoint
                .inventory
                .get(&id)
                .filter(|a| a.kind == files::TRANSFER_COPY)
                .ok_or_else(|| bad("unowned transfer snapshot"))?;
            (o.root.clone(), artifact.clone())
        };
        // Strict single-link, owner-controlled release. Backend staging links
        // may legitimately have changed ctime; only the snapshot uses a content
        // seal. The original retry ciphertext still uses its native generation.
        let mut held = Held::open(root, &artifact)?;
        let owner = self.owner.clone();
        self.leases
            .get_mut(&id)
            .ok_or_else(|| bad("missing transfer snapshot charge"))?
            .release_owned(None, || {
                files::release_owned(&owner, id, &mut held, files::ReleaseReason::Transfer)
            })?;
        self.leases.remove(&id);
        Ok(())
    }
}
