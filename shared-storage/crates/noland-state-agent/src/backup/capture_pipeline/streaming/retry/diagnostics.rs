// SPDX-License-Identifier: GPL-3.0-only
//! Aggregate-only progress. Never serialize inventory names, source paths, pack
//! IDs, hashes, provider identities, authority material or checkpoint contents.
use super::*;

#[derive(Clone)]
pub(super) struct Schedule {
    pub waiting_on: Option<&'static str>,
    pub resource_waiting: bool,
    pub capture_complete: bool,
    pub reader_limit: usize,
    pub codec_limit: usize,
    pub inflight_uploads: usize,
    pub active_upload_bytes: u64,
    pub upload_limit: usize,
    pub upload_byte_limit: u64,
    pub pending_payload_bytes: u64,
    pub retained_payload_bytes: u64,
    pub queued_messages: usize,
    pub capture_queue_limit: usize,
    pub peak_uploads: usize,
    pub chunks_during_upload: u64,
    pub pack_target_admitted: u64,
}
impl Default for Schedule {
    fn default() -> Self {
        Self {
            waiting_on: Some("retry_recovery"),
            resource_waiting: false,
            capture_complete: false,
            reader_limit: 1,
            codec_limit: 1,
            inflight_uploads: 0,
            active_upload_bytes: 0,
            upload_limit: 0,
            upload_byte_limit: 0,
            pending_payload_bytes: 0,
            retained_payload_bytes: 0,
            queued_messages: 0,
            capture_queue_limit: 1,
            peak_uploads: 0,
            chunks_during_upload: 0,
            pack_target_admitted: 0,
        }
    }
}
#[derive(Default)]
pub(super) struct Live {
    pub pool: std::sync::OnceLock<std::sync::Weak<WorkQueue<codec::Task>>>,
    pub counters: Arc<Counters>,
    pub schedule: Mutex<Schedule>,
    pub replay: Mutex<rs::ReplayMetrics>,
    pub download_bytes: AtomicU64,
    pub download_reservations: AtomicU64,
    pub active_downloads: AtomicUsize,
    pub peak_readers: AtomicUsize,
}
pub(super) struct Active<'a>(&'a AtomicUsize);
impl<'a> Active<'a> {
    pub fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) struct Reporter {
    owner: SharedOwner,
    budget: rs::DiskBudget,
    live: Arc<Live>,
    policy: RetryPolicy,
    files: usize,
    source_bytes: u64,
    started: Instant,
    last_snapshot: Mutex<Option<serde_json::Value>>,
}
impl Reporter {
    pub fn new(runtime: &Runtime, state: &State) -> Result<Self> {
        Ok(Self {
            owner: runtime.owner.clone(),
            budget: runtime.budget.clone(),
            live: runtime.live.clone(),
            policy: state
                .retry_storage
                .clone()
                .ok_or_else(|| bad("missing diagnostics policy"))?,
            files: state.jobs.len(),
            source_bytes: state.jobs.iter().try_fold(0u64, |n, (_, file)| {
                n.checked_add(file.size)
                    .ok_or_else(|| bad("source total overflow"))
            })?,
            started: Instant::now(),
            last_snapshot: Mutex::new(None),
        })
    }
    pub fn snapshot(&self) -> Result<serde_json::Value> {
        // Do not hold the diagnostic lock across authority or disk I/O.
        let s = self
            .live
            .schedule
            .lock()
            .map_err(|_| bad("diagnostic schedule lock"))?
            .clone();
        let replay = *self
            .live
            .replay
            .lock()
            .map_err(|_| bad("diagnostic replay lock"))?;
        let o = match self.owner.try_lock() {
            Ok(owner) => owner,
            Err(std::sync::TryLockError::Poisoned(_)) => return Err(bad("owner lock")),
            Err(std::sync::TryLockError::WouldBlock) => {
                // The capture worker may be inside a durable checkpoint write.
                // Never park the async network/progress driver behind it.
                let mut detail = self
                    .last_snapshot
                    .lock()
                    .map_err(|_| bad("diagnostic snapshot lock"))?
                    .clone()
                    .ok_or_else(|| bad("initial diagnostic snapshot unavailable"))?;
                detail["checkpoint_busy"] = true.into();
                detail["metadata_snapshot_stale"] = true.into();
                detail["waiting_on"] = "checkpoint".into();
                detail["elapsed_ms"] = elapsed_ms(self.started).into();
                detail["fresh_source_bytes"] =
                    self.live.counters.read_bytes.load(Ordering::Relaxed).into();
                detail["active_readers"] = self
                    .live
                    .counters
                    .active_readers
                    .load(Ordering::Relaxed)
                    .into();
                return Ok(detail);
            }
        };
        let limits = &o.checkpoint.header.limits;
        let usage = self.budget.usage();
        let mut objects = [0usize; 4];
        let mut cache_reservation_bytes = 0u64;
        for artifact in o.checkpoint.inventory.values().filter(|a| !a.retired) {
            if let Some(count) = objects.get_mut(usize::from(artifact.kind)) {
                *count += 1;
            }
            if artifact.kind == 3 {
                cache_reservation_bytes = cache_reservation_bytes.saturating_add(artifact.bound);
            }
        }
        let c = &self.live.counters;
        let active_downloads = self.live.active_downloads.load(Ordering::Relaxed);
        let waiting_on = if s.waiting_on == Some("capture") && active_downloads > 0 {
            Some("remote_replay")
        } else {
            s.waiting_on
        };
        let mut detail = serde_json::json!({
            "format": self.policy.format, "policy": "verified_remote_prefix",
            "disk_limit_bytes": limits.disk_bytes, "cache_limit_bytes": limits.cache_bytes,
            "cache_pack_limit": limits.cache_packs, "remote_limit_bytes": limits.remote_bytes,
            "core_memory_limit_bytes": limits.memory_bytes, "replay_worker_limit": limits.workers,
            "replay_queue_limit": limits.queued_requests,
            "remote_reserved": if o.poisoned { None } else { Some(o.checkpoint.remote_reserved) },
            "checkpoint_healthy": !o.poisoned,
            "checkpoint_busy": false,
            "metadata_snapshot_stale": false,
            "checkpoint_saves": o.checkpoint_saves,
            "checkpoint_deferred": o.checkpoint_deferred,
            "checkpoint_size_walks": o.checkpoint_size_walks,
            "restart_only": o.checkpoint.restart_only,
            "checkpoint_serialized_bytes": o.checkpoint_serialized_bytes,
            "checkpoint_serialize_us": o.checkpoint_serialize_us,
            "checkpoint_store_us": o.checkpoint_store_us,
            "retained_disk_bytes": usage.charged, "retained_disk_allocated_bytes": usage.allocated,
            "reserved_unwritten_bytes": usage.reserved_unwritten, "retained_disk_peak": usage.peak,
            "retained_objects": usage.objects, "retained_payload_objects": objects[1],
            "retained_pack_objects": objects[2], "cache_objects": objects[3],
            "cache_reservation_bytes": cache_reservation_bytes,
            "replay_headroom_bytes": limits.cache_bytes,
            "working_disk_limit_bytes": o.work_limit()?,
            "working_disk_reserved_bytes": o.work_reserved()?,
            "selected_files": self.files, "source_total_bytes": self.source_bytes,
            "completed_files": o.checkpoint.completed.len(),
            "durable_prefix_bytes": if o.checkpoint.restart_only { None } else {
                Some(o.checkpoint.tails.values().map(|(_, bytes)| *bytes).sum::<u64>())
            },
            "captured_prefix_bytes": o.checkpoint.tails.values().map(|(_, bytes)| *bytes).sum::<u64>(),
            "fresh_source_bytes": c.read_bytes.load(Ordering::Relaxed)
        });
        extend_details(
            &mut detail,
            serde_json::json!({
                "replay_remote_bytes": replay.replay_remote_bytes, "replay_local_bytes": replay.replay_local_bytes,
                "cache_hits": replay.cache_hits, "downloads": replay.downloads,
                "download_bytes": self.live.download_bytes.load(Ordering::Relaxed),
                "download_reservations": self.live.download_reservations.load(Ordering::Relaxed),
                "active_downloads": active_downloads,
                "active_readers": c.active_readers.load(Ordering::Relaxed), "reader_limit": s.reader_limit,
                "peak_readers": self.live.peak_readers.load(Ordering::Relaxed),
                "active_codecs": c.active_codecs.load(Ordering::Relaxed), "codec_limit": s.codec_limit,
                "compression_worker_us": c.compression_us.load(Ordering::Relaxed),
                "compression_bytes_saved": c.saved_bytes.load(Ordering::Relaxed),
                "verified_staging_read_bytes": c.verified_bytes.load(Ordering::Relaxed),
                "checkpoint_bytes_per_source_byte": (self.source_bytes > 0).then(|| o.checkpoint_serialized_bytes as f64 / self.source_bytes as f64),
                "inflight_uploads": s.inflight_uploads, "active_upload_bytes": s.active_upload_bytes,
                "upload_limit": s.upload_limit, "upload_byte_limit": s.upload_byte_limit,
                "pending_payload_bytes": s.pending_payload_bytes, "retained_payload_bytes": s.retained_payload_bytes,
                "queued_messages": s.queued_messages, "capture_queue_limit": s.capture_queue_limit,
                "peak_uploads": s.peak_uploads, "chunks_during_upload": s.chunks_during_upload,
                "pack_target_requested": self.policy.pack_target, "pack_target_admitted": s.pack_target_admitted,
                "capture_complete": s.capture_complete, "waiting_on": waiting_on,
                "resource_waiting": s.resource_waiting, "elapsed_ms": elapsed_ms(self.started)
            }),
        );
        *self
            .last_snapshot
            .lock()
            .map_err(|_| bad("diagnostic snapshot lock"))? = Some(detail.clone());
        Ok(detail)
    }
    pub fn emit(&self, agent: &StateAgent, operation: Uuid) -> Result<()> {
        let detail = self.snapshot()?;
        let complete = detail["capture_complete"].as_bool() == Some(true);
        let mut progress = agent
            .db
            .get_operation_progress(operation)?
            .unwrap_or_else(|| OperationProgress::new("capture_and_upload", 0));
        progress.phase = if complete {
            "committing"
        } else {
            "capture_and_upload"
        }
        .into();
        progress.unit = Some("files".into());
        progress.total_units = Some(self.files as u64);
        progress.completed_units = detail["completed_files"].as_u64().unwrap_or(0);
        progress.message = Some(
            if complete {
                "Verifying captured files before publication"
            } else {
                "Capturing, replaying, packing and uploading application files"
            }
            .into(),
        );
        progress.detail_json["retry_storage"] = detail;
        progress.updated_at = Utc::now();
        agent.db.set_operation_progress(operation, Some(&progress))
    }
    pub async fn during<T>(
        &self,
        agent: &StateAgent,
        operation: Uuid,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(work);
        loop {
            tokio::select! {
                result = &mut work => return result,
                _ = tick.tick() => {
                    if agent.operations.cancel_requested(operation) {
                        return Err(cancellation_error());
                    }
                    self.emit(agent, operation)?;
                },
            }
        }
    }
}

impl Runtime {
    pub(super) fn update_diagnostics(&self, update: impl FnOnce(&mut Schedule)) -> Result<()> {
        let mut s = self
            .live
            .schedule
            .lock()
            .map_err(|_| bad("diagnostic schedule lock"))?;
        s.pending_payload_bytes = self.pending_bytes;
        s.retained_payload_bytes = self
            .local_by_hash
            .values()
            .map(|local| local.object_bytes)
            .sum();
        s.peak_uploads = self.peak_uploads;
        s.chunks_during_upload = self.chunks_during_upload;
        s.pack_target_admitted = self.pack_target_admitted;
        update(&mut s);
        Ok(())
    }
}
