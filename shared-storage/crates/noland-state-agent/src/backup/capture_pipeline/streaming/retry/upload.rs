// SPDX-License-Identifier: GPL-3.0-only
//! Bounded additive transfers. The backend can acknowledge individual members;
//! only the journal owner consumes those notices and releases native credits.
use super::*;
use noland_storage::streaming_upload::ready_group_len;
use noland_storage::{
    ImmutableUpload, ImmutableUploadCompletion, ImmutableUploadObserver, RemoteKey, RemoteMeta,
    RollingUploadWindow, UploadReservation,
};
use tokio::sync::{mpsc, OnceCell};

struct Member {
    plan: Uuid,
    pack: BuiltPack,
    source: Held,
    transfer: ImmutableUpload,
    noticed: bool,
}
struct Notice {
    plan: Uuid,
    pack: BuiltPack,
    credit: UploadReservation,
}
struct Observer {
    members: Mutex<Vec<Member>>,
    send: mpsc::Sender<Notice>,
    credit: UploadReservation,
}
impl Observer {
    fn acknowledge(&self, member: &mut Member, snapshot: bool) -> Result<()> {
        if member.noticed {
            return Ok(());
        }
        let hash = if snapshot {
            member.source.transfer_hash()?
        } else {
            member.source.hash()?
        };
        if member.source.len()? != member.pack.bytes || hash != checksum(&member.pack.checksum)? {
            return Err(bad("immutable upload source changed"));
        }
        self.send
            .try_send(Notice {
                plan: member.plan,
                pack: member.pack.clone(),
                credit: self.credit.clone(),
            })
            .map_err(|_| bad("immutable member notice exceeds transfer window"))?;
        member.noticed = true;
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
                .any(|m| sizes.get(&m.transfer.key) != Some(&m.pack.bytes))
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
        observer.finish(returned, !copies.is_empty())
    }
    .await;
    Ok(Finished { copies, result })
}

pub(super) struct Uploads<'a> {
    provider: &'a dyn SharedStorageProvider,
    pub limits: Limits,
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
            let (mut ready, candidates, contents, copy_room) = {
                let o = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
                let sealed = &o.checkpoint.sealed;
                let candidates = sealed
                    .iter()
                    .filter(|(id, _)| !self.queued.contains(*id))
                    .take(self.group_limit)
                    .map(|(&id, pack)| (id, pack.clone()))
                    .collect::<Vec<_>>();
                let ready = candidates
                    .iter()
                    .enumerate()
                    .map(|(i, (_, p))| Ready::new(i, p.clone()))
                    .collect::<VecDeque<_>>();
                (
                    ready,
                    candidates,
                    Inventory {
                        waiting: false,
                        count: sealed.len() - self.queued.len() + self.len(),
                        bytes: sealed.values().map(|p| p.bytes).sum(),
                        no_uploads: o.checkpoint.uploads.is_empty(),
                    },
                    o.transfer_available()?,
                )
            };
            if ready.is_empty() {
                return Ok(contents);
            }
            if ready[0].pack.bytes > self.limits.bytes {
                return Err(bad("frozen sealed pack exceeds current transfer admission"));
            }
            if self.snapshot {
                let mut remaining = copy_room;
                let mut fit = 0;
                for r in &ready {
                    let amount = files::transfer_allocation(r.pack.bytes)?;
                    if amount > remaining {
                        break;
                    }
                    remaining -= amount;
                    fit += 1;
                }
                ready.truncate(fit);
                if fit == 0 && self.is_empty() {
                    return Err(bad("frozen sealed pack exceeds transfer snapshot headroom"));
                }
            }
            let count = ready_group_len(
                &ready,
                &self.window,
                &self.limits,
                self.group_limit,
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
            for (plan, pack) in candidates.into_iter().take(count) {
                let mut source = runtime.open_sealed(plan, &pack)?;
                let (path, source) = if self.snapshot {
                    let (id, path, source) = runtime.stage_transfer(&pack, source)?;
                    copies.push(id);
                    (path, source)
                } else {
                    if source.hash()? != checksum(&pack.checksum)? {
                        return Err(bad("upload ciphertext changed"));
                    }
                    (pack.path.clone(), source)
                };
                let transfer = ImmutableUpload::new(path, RemoteKey::new(pack_key(&pack.pack_id)));
                uploads.push(transfer.clone());
                bytes += pack.bytes;
                self.queued.insert(plan);
                members.push(Member {
                    plan,
                    pack,
                    source,
                    transfer,
                    noticed: false,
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
            self.window.push_tracked(count, bytes, move |credit| {
                transfer(
                    provider,
                    root_ready,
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
        let Notice { plan, pack, credit } = notice;
        if !self.queued.remove(&plan) {
            return Err(bad("immutable completion is not queued"));
        }
        let bytes = pack.bytes;
        runtime.accept_upload(plan, pack)?;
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
    fn open_sealed(&self, id: Uuid, pack: &BuiltPack) -> Result<Held> {
        let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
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
        pack: &BuiltPack,
        mut source: Held,
    ) -> Result<(Uuid, PathBuf, Held)> {
        let id = Uuid::new_v4();
        let allocation = files::transfer_allocation(pack.bytes)?;
        let mut charge = self
            .budget
            .reserve(id, rs::DiskKind::SealedPack, allocation)?;
        let (mut held, cloned) = files::create_transfer(&self.owner, id, allocation, &source)?;
        let copied = if cloned {
            Ok(held.len()?)
        } else {
            std::io::copy(&mut Read::by_ref(&mut source).take(pack.bytes), &mut held)
        };
        let allocated = held.allocated()?;
        charge.reconcile(allocated)?;
        if copied? != pack.bytes || source.len()? != pack.bytes {
            return Err(bad("upload snapshot length differs from sealed ciphertext"));
        }
        if allocated > files::transfer_copy_allocation(pack.bytes)? {
            return Err(bad(
                "upload snapshot exceeded its filesystem allocation reservation",
            ));
        }
        if held.hash()? != checksum(&pack.checksum)? {
            return Err(bad(
                "upload snapshot checksum differs from sealed ciphertext",
            ));
        }
        source.verify()?;
        held.sync()?;
        let path = {
            let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            let artifact = o.checkpoint.inventory.get_mut(&id).unwrap();
            artifact.sealed_proof = Some(checksum(&pack.checksum)?);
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
