// SPDX-License-Identifier: GPL-3.0-only
//! Joined, bounded codec execution. Only the operation task may authorize plans
//! or accept a result into the native checkpoint.
use super::*;
use tokio::sync::mpsc;

const STACK: usize = 2 << 20;
pub(super) const MEMORY_PER_CODEC: u64 = preparation::MEMORY_PER_WORKER + STACK as u64;

#[cfg(test)]
pub(super) type Hook = Arc<dyn Fn(Uuid, &AtomicBool) -> Result<()> + Send + Sync>;

pub(super) struct SealPlan {
    pub id: Uuid,
    pub root: noland_cas::native::PrivateRoot,
    pub bytes: u64,
    pub allocation: u64,
    // Ordered by authenticated file and offset. One pin per unique local object
    // stays alive until this specific result is durably accepted or abandoned.
    pub inputs: Vec<(String, (rs::ReplayRef, files::Artifact))>,
}

pub(super) struct Sealed {
    pub plan: SealPlan,
    pub pack: BuiltPack,
    pub artifact: files::Artifact,
    pub unpublished: UnacceptedPack,
}

/// A joined codec owns its output until the operation starts the durable
/// handoff. Cancellation or a dropped completion must release only that exact
/// pinned output, never sweep the retry directory or guess at unknown files.
pub(super) struct UnacceptedPack(Option<Held>);

impl UnacceptedPack {
    fn new(plan: &SealPlan, pack: &BuiltPack) -> Result<Self> {
        let name = format!("{}.pack", pack.pack_id);
        if pack.path != plan.root.path().join(&name)
            || !Uuid::parse_str(&pack.pack_id)
                .is_ok_and(|id| !id.is_nil() && id.to_string() == pack.pack_id)
        {
            return Err(bad("codec output is outside its owned root"));
        }
        let artifact = files::Artifact {
            identity: Some(plan.root.source(&name)?.native_identity()?.into()),
            name,
            sealed_proof: None,
            kind: 2,
            bound: plan.allocation,
            retired: false,
        };
        Ok(Self(Some(Held::open(plan.root.clone(), &artifact)?)))
    }

    pub fn handoff(&mut self) {
        // A failed CAS response can still mean the checkpoint was persisted.
        // Once handoff starts, recovery alone owns the artifact.
        self.0.take();
    }
}

impl Drop for UnacceptedPack {
    fn drop(&mut self) {
        if let Some(held) = self.0.as_mut() {
            let _ = held.release();
        }
    }
}

fn verify_source(
    root: &noland_cas::native::PrivateRoot,
    token: &rs::ReplayRef,
    artifact: &files::Artifact,
) -> Result<()> {
    let local = token
        .reference()
        .backing
        .local()
        .ok_or_else(|| bad("nonlocal codec input"))?;
    let held = Held::open(root.clone(), artifact)?;
    if held.len()? != local.object_bytes || held.proof()? != local.native_proof {
        return Err(bad("codec input native generation changed"));
    }
    Ok(())
}

fn check_stop(stop: &AtomicBool) -> Result<()> {
    if stop.load(Ordering::Acquire) {
        return Err(cancellation_error());
    }
    Ok(())
}

fn seal(
    plan: SealPlan,
    master: &MasterKey,
    stop: &AtomicBool,
    counters: &Counters,
) -> Result<Sealed> {
    let sources = plan
        .inputs
        .iter()
        .map(|(hash, (token, artifact))| {
            check_stop(stop)?;
            verify_source(&plan.root, token, artifact)?;
            Ok((
                hash.clone(),
                ChunkSource::File(plan.root.path().join(&artifact.name)),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    // The existing codec authenticates each payload as it reads it. Its stop
    // predicate can produce a partial pack; never accept such a result.
    let mut stats = noland_pack::CodecStats::default();
    let mut packs = noland_pack::pack_sources(
        plan.root.path(),
        master,
        sources,
        |_| stop.load(Ordering::Acquire),
        plan.bytes,
        plan.bytes,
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
    let mut unpublished = packs
        .iter()
        .map(|pack| UnacceptedPack::new(&plan, pack))
        .collect::<Result<Vec<_>>>()?;
    check_stop(stop)?;
    if packs.len() != 1 {
        return Err(bad("frozen pack produced unexpected object count"));
    }
    let pack = packs.pop().unwrap();
    let name = format!("{}.pack", pack.pack_id);
    if !Uuid::parse_str(&pack.pack_id)
        .is_ok_and(|id| !id.is_nil() && id.to_string() == pack.pack_id)
        || pack.path != plan.root.path().join(&name)
        || pack.bytes > plan.bytes
        || pack.entries.len() != plan.inputs.len()
    {
        return Err(bad("sealed pack differs from frozen plan"));
    }
    let mut end = PACK_HEADER_BYTES;
    for (entry, (hash, (token, artifact))) in pack.entries.iter().zip(&plan.inputs) {
        check_stop(stop)?;
        if &entry.chunk_hash != hash
            || entry.pack_id != pack.pack_id
            || entry.plaintext_len != token.reference().plaintext_len
            || entry.offset != end
        {
            return Err(bad("sealed record differs from frozen plan"));
        }
        end = entry.record_end()?;
        verify_source(&plan.root, token, artifact)?;
    }
    if end != pack.bytes {
        return Err(bad("sealed pack extent differs from index"));
    }
    let mut artifact = files::Artifact {
        identity: Some(plan.root.source(&name)?.native_identity()?.into()),
        name,
        sealed_proof: None,
        kind: 2,
        bound: plan.allocation,
        retired: false,
    };
    let mut held = Held::open(plan.root.clone(), &artifact)?;
    let proof = held.proof()?;
    if held.len()? != pack.bytes
        || held.hash_checked(|| check_stop(stop))? != checksum(&pack.checksum)?
    {
        return Err(bad("sealed ciphertext identity mismatch"));
    }
    held.sync()?;
    if held.proof()? != proof {
        return Err(bad("sealed ciphertext generation changed"));
    }
    artifact.sealed_proof = Some(proof);
    check_stop(stop)?;
    Ok(Sealed {
        plan,
        pack,
        artifact,
        unpublished: unpublished.pop().unwrap(),
    })
}

type Completion = (Uuid, Result<Sealed>);
pub(super) type Task = Box<dyn FnOnce() + Send>;

pub(super) struct Codecs {
    limit: usize,
    stop: Arc<AtomicBool>,
    send: mpsc::Sender<Completion>,
    receive: mpsc::Receiver<Completion>,
    jobs: BTreeMap<Uuid, u64>,
    queue: Arc<noland_state_core::transfer_clock::WorkQueue<Task>>,
    workers: Vec<std::thread::JoinHandle<()>>,
    shared: bool,
    bytes: u64,
}
impl Codecs {
    pub fn new(limit: usize) -> Self {
        let (send, receive) = mpsc::channel(limit.max(1));
        Self {
            limit,
            stop: Arc::new(AtomicBool::new(false)),
            send,
            receive,
            jobs: BTreeMap::new(),
            queue: noland_state_core::transfer_clock::WorkQueue::new(0, 0, limit),
            workers: Vec::new(),
            shared: false,
            bytes: 0,
        }
    }
    pub fn attach(&mut self, queue: Arc<WorkQueue<Task>>) {
        self.queue = queue;
        self.shared = true;
    }
    pub fn len(&self) -> usize {
        self.jobs.len()
    }
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn has_slot(&self) -> bool {
        self.len() < self.limit
    }
    pub fn submit(&mut self, runtime: &Runtime, plan: SealPlan, master: &MasterKey) -> Result<()> {
        let (id, bytes) = (plan.id, plan.bytes);
        if !self.has_slot() || self.jobs.contains_key(&id) {
            return Err(bad("codec window admission exceeded"));
        }
        let (stop, send, live, key) = (
            self.stop.clone(),
            self.send.clone(),
            runtime.live.clone(),
            master.clone(),
        );
        #[cfg(test)]
        let hook = runtime.codec_hook.clone();
        let total = self
            .bytes
            .checked_add(bytes)
            .ok_or_else(|| bad("codec byte overflow"))?;
        // Lazy growth: a retained, already sealed tail needs no codec thread.
        if !self.shared && self.workers.len() <= self.jobs.len() {
            let (queue, stop, counters) =
                (self.queue.clone(), self.stop.clone(), live.counters.clone());
            self.workers.push(
                std::thread::Builder::new()
                    .name("retry-pack-codec".into())
                    .stack_size(STACK)
                    .spawn(move || {
                        queue.run(&counters.admission, &stop, |task| {
                            task();
                            true
                        })
                    })?,
            );
        }
        self.queue.submit(Box::new(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _active = diagnostics::Active::new(&live.counters.active_codecs);
                #[cfg(test)]
                if let Some(hook) = hook {
                    hook(id, &stop)?;
                }
                seal(plan, &key, &stop, &live.counters)
            }))
            .unwrap_or_else(|_| Err(bad("codec task panicked")));
            let _ = send.blocking_send((id, result));
        }))?;
        self.jobs.insert(id, bytes);
        self.bytes = total;
        Ok(())
    }
    pub async fn next(&mut self) -> Result<Sealed> {
        let completion = self
            .receive
            .recv()
            .await
            .ok_or_else(|| bad("codec window stopped"))?;
        self.complete(completion)
    }
    pub fn try_next(&mut self) -> Result<Option<Sealed>> {
        match self.receive.try_recv() {
            Ok(result) => self.complete(result).map(Some),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(bad("codec window stopped")),
        }
    }
    fn complete(&mut self, (id, result): Completion) -> Result<Sealed> {
        let bytes = self
            .jobs
            .remove(&id)
            .ok_or_else(|| bad("unknown codec completion"))?;
        self.bytes -= bytes;
        let sealed = result?;
        if sealed.plan.id != id {
            return Err(bad("codec result identity mismatch"));
        }
        Ok(sealed)
    }
}
impl Drop for Codecs {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.receive.close();
        self.queue.close();

        for thread in self.workers.drain(..) {
            let _ = thread.join();
        }
    }
}
