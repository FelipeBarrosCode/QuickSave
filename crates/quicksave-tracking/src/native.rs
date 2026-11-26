// SPDX-License-Identifier: GPL-3.0-only
//! notify callbacks do no filesystem/cloud I/O. A bounded channel carries hints.

use crate::{
    bundle,
    model::{self, ApprovedRoot, Snapshot, SnapshotAnalysis, TrackedSoftware},
    scan, sync_record, sync_record_fields, Runtime, Shared,
};
use anyhow::{anyhow, Context, Result};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc::{sync_channel, Receiver, RecvTimeoutError, TryRecvError},
        Arc, Condvar, Mutex,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

pub(crate) const QUEUE_CAPACITY: usize = 256;
const TICK: Duration = Duration::from_millis(250);
// Process-wide, including roots on the same volume. The permits also bound the
// number of retained previous/prepared snapshots, not just running threads.
const RECONCILE_WORKERS: usize = 2;
static RECONCILE_SLOTS: Mutex<usize> = Mutex::new(RECONCILE_WORKERS);
static RECONCILE_AVAILABLE: Condvar = Condvar::new();

struct ReconcileSlots(usize);

impl ReconcileSlots {
    fn acquire(shared: &Shared, count: usize) -> Option<Self> {
        let mut free = RECONCILE_SLOTS.lock().ok()?;
        while background_available(shared) {
            if *free >= count {
                *free -= count;
                return Some(Self(count));
            }
            // No Tracker lock or reserved app input is held while waiting.
            free = RECONCILE_AVAILABLE.wait_timeout(free, TICK).ok()?.0;
        }
        None
    }
}

impl Drop for ReconcileSlots {
    fn drop(&mut self) {
        if let Ok(mut free) = RECONCILE_SLOTS.lock() {
            *free += self.0;
            RECONCILE_AVAILABLE.notify_all();
        }
    }
}

fn background_available(shared: &Shared) -> bool {
    !shared.stop.load(Ordering::Acquire) && !shared.background.deferred()
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReconcilePhase {
    Preparing,
    Prepared,
    Finalized,
}

#[cfg(test)]
type ReconcileHook = Arc<dyn Fn(&str, ReconcilePhase) + Send + Sync>;

/// Nonblocking admission counter, not a lock. Existing operations may finish.
#[derive(Default)]
pub(crate) struct BackgroundAdmission {
    active: AtomicUsize,
    #[cfg(test)]
    reconcile_hook: Mutex<Option<ReconcileHook>>,
}

impl BackgroundAdmission {
    pub(crate) fn suspended() -> Self {
        Self {
            active: AtomicUsize::new(1),
            ..Self::default()
        }
    }

    pub(crate) fn release(&self, wake: &std::sync::mpsc::SyncSender<Hint>) {
        if self.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            // Full means the worker already has a wake; disconnected means shutdown.
            let _ = wake.try_send(Hint::Wake);
        }
    }

    pub(crate) fn defer<'a>(
        &'a self,
        wake: &'a std::sync::mpsc::SyncSender<Hint>,
    ) -> Result<MaterializationGuard<'a>> {
        let mut previous = self.active.load(Ordering::Acquire);
        loop {
            let next = previous
                .checked_add(1)
                .context("materialization admission exhausted")?;
            match self.active.compare_exchange_weak(
                previous,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(MaterializationGuard {
                        admission: self,
                        wake,
                    })
                }
                Err(actual) => previous = actual,
            }
        }
    }

    fn deferred(&self) -> bool {
        self.active.load(Ordering::Acquire) != 0
    }

    #[cfg(test)]
    fn on_reconcile(&self, id: &str, phase: ReconcilePhase) {
        let hook = self.reconcile_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(id, phase);
        }
    }
}

pub(crate) struct MaterializationGuard<'a> {
    admission: &'a BackgroundAdmission,
    wake: &'a std::sync::mpsc::SyncSender<Hint>,
}

impl Drop for MaterializationGuard<'_> {
    fn drop(&mut self) {
        self.admission.release(self.wake);
    }
}

struct AuditCadence {
    completed_at: u64,
}

impl AuditCadence {
    fn due(&self, now: u64, interval: u64) -> bool {
        now.saturating_sub(self.completed_at) >= interval
    }

    fn completed(&mut self, now: u64) {
        self.completed_at = now;
    }
}

#[derive(Default)]
struct PendingTick {
    hints: BTreeSet<String>,
    overflowed: bool,
    audit_due: bool,
}

impl PendingTick {
    fn hint(&mut self, id: String) {
        // Bound accumulation across arbitrarily long batches. Epochs remain the
        // authority for events; excess hints conservatively request a full pass.
        if self.hints.contains(&id) {
            return;
        }
        if self.hints.len() < model::MAX_SOFTWARE {
            self.hints.insert(id);
        } else {
            self.overflowed = true;
        }
    }
}

pub(crate) enum Hint {
    Software(String),
    Wake,
}

pub(crate) struct WatchRoute {
    software_id: String,
    root: ApprovedRoot,
    epoch: Arc<AtomicU64>,
}

impl WatchRoute {
    fn matches(&self, path: &Path) -> bool {
        if let Some(leaves) = &self.root.allowed_files {
            // Some native backends report a parent-directory modification only.
            if path == self.root.path {
                return true;
            }
            path.strip_prefix(&self.root.path)
                .ok()
                .and_then(|relative| relative.to_str())
                .is_some_and(|leaf| leaves.contains(leaf))
        } else {
            path.starts_with(&self.root.path)
        }
    }
}

pub(crate) fn start(shared: Arc<Shared>, receiver: Receiver<Hint>) -> Result<JoinHandle<()>> {
    let (started_tx, started_rx) = sync_channel(1);
    let worker = thread::Builder::new()
        .name("quicksave-tracking".into())
        .spawn(move || {
            let callback_shared = shared.clone();
            let watcher = notify::recommended_watcher(move |event: notify::Result<Event>| {
                deliver(&callback_shared, event);
            });
            let mut watcher = match watcher {
                Ok(watcher) => {
                    let _ = started_tx.send(Ok::<(), String>(()));
                    watcher
                }
                Err(_) => {
                    let _ =
                        started_tx.send(Err("native notify watcher initialization failed".into()));
                    return;
                }
            };
            let mut registered: BTreeMap<PathBuf, RecursiveMode> = BTreeMap::new();
            let mut audit = AuditCadence {
                completed_at: shared.now(),
            };
            let mut seen_uncertainty = shared.uncertainty_epoch.load(Ordering::Acquire);
            let mut pending = PendingTick::default();
            while !shared.stop.load(Ordering::Acquire) {
                match receiver.recv_timeout(TICK) {
                    Ok(Hint::Software(id)) => {
                        pending.hint(id);
                    }
                    Ok(Hint::Wake) | Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                }
                // A producer storm can never monopolize the worker indefinitely.
                for _ in 1..QUEUE_CAPACITY {
                    match receiver.try_recv() {
                        Ok(Hint::Software(id)) => {
                            pending.hint(id);
                        }
                        Ok(Hint::Wake) => {}
                        Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                    }
                }
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                let now = shared.now();
                let uncertainty = shared.uncertainty_epoch.load(Ordering::Acquire);
                pending.overflowed |= uncertainty != seen_uncertainty;
                seen_uncertainty = uncertainty;
                let audit_ms = shared
                    .policy
                    .audit_interval
                    .as_millis()
                    .min(u64::MAX as u128) as u64;
                let audit_due = audit.due(now, audit_ms);
                if audit_due && !pending.audit_due {
                    pending.audit_due = true;
                    // Also reestablish native watches after transient permission/
                    // mount failures. No OS service/relogin behavior is invented.
                    shared.reconfigure.store(true, Ordering::Release);
                }
                // Drain hints but retain work and epochs without contending for apps.
                if shared.background.deferred() {
                    continue;
                }
                if shared.reconfigure.swap(false, Ordering::AcqRel) {
                    match rebuild(&shared, &mut watcher, &mut registered) {
                        Ok(true) => {}
                        Ok(false) => {
                            shared.reconfigure.store(true, Ordering::Release);
                            continue;
                        }
                        Err(_) => shared.uncertain(true),
                    }
                }
                let auditing = pending.audit_due;
                let (requests, completed) = tick_pending(&shared, &mut pending);
                if completed && auditing {
                    // A slow audit must not make its successor immediately due.
                    audit.completed(shared.now());
                }
                for request in requests {
                    if shared.stop.load(Ordering::Acquire) {
                        break;
                    }
                    // Never call an external callback while holding tracker locks.
                    let work = request
                        .get("workId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned);
                    let generation = request
                        .get("generation")
                        .and_then(serde_json::Value::as_u64);
                    if (shared.enqueue)(request).is_err() {
                        if let (Some(work), Some(generation)) = (work, generation) {
                            let _ = shared.complete_upload(&work, generation, false);
                        }
                    }
                }
            }
            // Drop native notify resources before clearing route references/joining.
            drop(watcher);
            if let Ok(mut routes) = shared.routes.write() {
                routes.clear();
            }
        })
        .context("spawn owned native tracking worker")?;
    match started_rx.recv() {
        Ok(Ok(())) => Ok(worker),
        Ok(Err(message)) => {
            let _ = worker.join();
            Err(anyhow!(message))
        }
        Err(_) => {
            let _ = worker.join();
            Err(anyhow!(
                "native tracking worker stopped during initialization"
            ))
        }
    }
}

fn deliver(shared: &Shared, event: notify::Result<Event>) {
    let event = match event {
        Ok(event) => event,
        Err(_) => {
            shared.uncertain(true);
            shared.reconfigure.store(true, Ordering::Release);
            return;
        }
    };
    if matches!(event.kind, EventKind::Access(_)) {
        return;
    }
    if event.need_rescan() || event.paths.is_empty() {
        shared.uncertain(false);
        return;
    }
    let routes = match shared.routes.read() {
        Ok(routes) => routes,
        Err(_) => {
            shared.uncertain(true);
            return;
        }
    };
    // The OS event payload itself may contain many paths; we never retain it.
    // Bounded routes × bounded inspected paths, then global reconciliation.
    if event.paths.len() > 1024 {
        shared.uncertain(false);
        return;
    }
    let mut seen = BTreeSet::new();
    for route in routes.iter() {
        if event.paths.iter().any(|path| route.matches(path)) && seen.insert(&route.software_id) {
            // Increment before queueing. Completion sees mutations even if the
            // bounded hint has not yet been consumed (or the queue overflows).
            if crate::increment_epoch(&route.epoch).is_err() {
                shared.stop.store(true, Ordering::Release);
                shared.wake();
                return;
            }
            if shared
                .wake
                .try_send(Hint::Software(route.software_id.clone()))
                .is_err()
            {
                shared.uncertain(false);
            }
        }
    }
}

fn rebuild(
    shared: &Shared,
    watcher: &mut RecommendedWatcher,
    registered: &mut BTreeMap<PathBuf, RecursiveMode>,
) -> Result<bool> {
    if shared.background.deferred() {
        return Ok(false);
    }
    let mut apps = shared.apps()?;
    if shared.background.deferred() {
        return Ok(false);
    }
    let requested_reset = shared.watch_reset_requested.load(Ordering::Acquire);
    if requested_reset > shared.watch_reset_confirmed.load(Ordering::Acquire) {
        // A native watcher error is not evidence that old registrations remain
        // healthy. Keep the proof fence raised through all re-registrations.
        for path in registered.keys() {
            let _ = watcher.unwatch(path);
        }
        registered.clear();
    }
    let mut needs_reconcile = BTreeSet::new();
    let mut routes = Vec::new();
    let mut desired = BTreeMap::new();
    for app in apps.values_mut() {
        if shared.validate_tracking(app).is_err() {
            continue;
        }
        if app.scheduler.paused {
            continue;
        }
        if !app.watch_ok {
            needs_reconcile.insert(app.record.id.clone());
        }
        app.watch_ok = true;
        for root in &app.record.roots {
            if scan::PinnedRoot::open(root)
                .and_then(|pinned| pinned.check())
                .is_err()
            {
                app.watch_ok = false;
                app.scheduler.failed(shared.now());
                app.force_hash = true;
                app.record.error =
                    Some("Root watcher requires native source reconciliation.".into());
                continue;
            }
            let mode = if root.allowed_files.is_some() {
                RecursiveMode::NonRecursive
            } else {
                RecursiveMode::Recursive
            };
            desired
                .entry(root.path.clone())
                .and_modify(|previous| {
                    if mode == RecursiveMode::Recursive {
                        *previous = mode;
                    }
                })
                .or_insert(mode);
            routes.push(WatchRoute {
                software_id: app.record.id.clone(),
                root: root.clone(),
                epoch: app.event_epoch.clone(),
            });
        }
    }
    // Update only changed paths. Periodic audits must not drop healthy watches.
    let removed: Vec<_> = registered
        .iter()
        .filter(|(path, mode)| desired.get(*path) != Some(*mode))
        .map(|(path, _)| path.clone())
        .collect();
    if !removed.is_empty() {
        // Changing an existing native registration creates a real coverage gap,
        // unlike merely adding a disjoint application's first watch.
        shared.uncertain(false);
    }
    for path in removed {
        let _ = watcher.unwatch(&path);
        registered.remove(&path);
    }
    for (path, mode) in &desired {
        if registered.get(path) == Some(mode) {
            continue;
        }
        match watcher.watch(path, *mode) {
            Ok(()) => {
                registered.insert(path.clone(), *mode);
                needs_reconcile.extend(
                    routes
                        .iter()
                        .filter(|route| &route.root.path == path)
                        .map(|route| route.software_id.clone()),
                );
            }
            Err(_) => {
                for route in routes.iter().filter(|route| &route.root.path == path) {
                    if let Some(app) = apps.get_mut(&route.software_id) {
                        app.watch_ok = false;
                        app.scheduler.failed(shared.now());
                        app.force_hash = true;
                        app.record.error = Some(
                            "Native watcher unavailable; autosave is paused until reconciliation."
                                .into(),
                        );
                    }
                }
            }
        }
    }
    // Only new/restarted/unhealthy coverage requires a new observation. Merely
    // rebuilding unchanged registrations for another enrolled app is not a gap.
    // Periodic audits and global gap epochs independently require reconciliation.
    for app in apps.values_mut() {
        if !app.scheduler.paused && needs_reconcile.contains(&app.record.id) {
            app.scheduler.require_reconcile();
        }
    }
    *shared
        .routes
        .write()
        .map_err(|_| anyhow!("native watch routing lock poisoned"))? = routes;
    // A concurrent later error has a larger requested epoch and cannot be
    // erased by this rebuild's completion.
    shared
        .watch_reset_confirmed
        .fetch_max(requested_reset, Ordering::AcqRel);
    Ok(true)
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn tick(
    shared: &Shared,
    hints: BTreeSet<String>,
    overflowed: bool,
    audit_due: bool,
) -> Vec<serde_json::Value> {
    let mut pending = PendingTick {
        hints,
        overflowed,
        audit_due,
    };
    tick_pending(shared, &mut pending).0
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ReconcileFence {
    event: u64,
    uncertainty: u64,
    watch_requested: u64,
    watch_confirmed: u64,
}

impl ReconcileFence {
    fn read(shared: &Shared, event_epoch: &AtomicU64) -> Self {
        Self {
            event: event_epoch.load(Ordering::Acquire),
            uncertainty: shared.uncertainty_epoch.load(Ordering::Acquire),
            watch_requested: shared.watch_reset_requested.load(Ordering::Acquire),
            watch_confirmed: shared.watch_reset_confirmed.load(Ordering::Acquire),
        }
    }

    fn watch_confirmed(self) -> bool {
        self.watch_requested <= self.watch_confirmed
    }

    fn is_current(self, shared: &Shared, event_epoch: &AtomicU64) -> bool {
        self == Self::read(shared, event_epoch) && background_available(shared)
    }
}

struct ReconcileInput {
    record: TrackedSoftware,
    current: Option<Arc<Snapshot>>,
    baseline: Option<Arc<Snapshot>>,
    membership: Arc<AtomicU64>,
    fence: ReconcileFence,
    observations: (u64, u64),
    watch_ok: bool,
    force_hash: bool,
    policy_pending: bool,
    index_identity: Option<String>,
    scheduler: crate::Scheduler,
    pending: Option<(String, u64)>,
}

fn same_snapshot(left: &Option<Arc<Snapshot>>, right: &Option<Arc<Snapshot>>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        (None, None) => true,
        _ => false,
    }
}

impl ReconcileInput {
    fn reserve(shared: &Shared, id: &str, fence: ReconcileFence) -> Option<Self> {
        let mut apps = shared.apps().ok()?;
        let app = apps.get_mut(id)?;
        if app.authorization_paused
            || app.record.authorization_pending
            || !app.scheduler.can_reconcile(shared.now())
            || !fence.is_current(shared, &app.event_epoch)
        {
            return None;
        }
        // Projection reads also sync these derived fields. Normalize them so a
        // read alone cannot invalidate the reservation.
        sync_record(app);
        Some(Self {
            record: app.record.clone(),
            current: app.current.clone(),
            baseline: app.baseline.clone(),
            membership: app.event_epoch.clone(),
            fence,
            observations: (
                app.observation_event_epoch,
                app.observation_uncertainty_epoch,
            ),
            watch_ok: app.watch_ok,
            force_hash: app.force_hash,
            policy_pending: app.policy_pending,
            index_identity: app.index_identity.clone(),
            scheduler: app.scheduler.clone(),
            pending: app
                .pending
                .as_ref()
                .map(|p| (p.work_id.clone(), p.generation)),
        })
    }

    fn matches(&self, shared: &Shared, app: &Runtime, record: &serde_json::Value) -> Result<bool> {
        let scheduler = &app.scheduler;
        Ok(Arc::ptr_eq(&self.membership, &app.event_epoch)
            && self.fence.is_current(shared, &app.event_epoch)
            && !app.authorization_paused
            && !app.record.authorization_pending
            && scheduler.can_reconcile(shared.now())
            && scheduler.dirty_generation == self.scheduler.dirty_generation
            && scheduler.last_confirmed_uploaded_generation
                == self.scheduler.last_confirmed_uploaded_generation
            && scheduler.content_dirty == self.scheduler.content_dirty
            && scheduler.retry_at() == self.scheduler.retry_at()
            && scheduler.flight == self.scheduler.flight
            && app
                .pending
                .as_ref()
                .map(|p| (p.work_id.as_str(), p.generation))
                == self
                    .pending
                    .as_ref()
                    .map(|(id, generation)| (id.as_str(), *generation))
            && app.watch_ok == self.watch_ok
            && app.force_hash == self.force_hash
            && app.policy_pending == self.policy_pending
            && app.index_identity == self.index_identity
            && (
                app.observation_event_epoch,
                app.observation_uncertainty_epoch,
            ) == self.observations
            && same_snapshot(&app.current, &self.current)
            && same_snapshot(&app.baseline, &self.baseline)
            && serde_json::to_value(&app.record)? == *record)
    }

    fn prepare(&self, shared: &Shared) -> Result<PreparedReconcile> {
        #[cfg(test)]
        shared
            .background
            .on_reconcile(&self.record.id, ReconcilePhase::Preparing);
        let record = serde_json::to_value(&self.record)?;
        let mut durable = None;
        // No namespace work on a record whose current grant cannot be verified.
        let capture = if self.fence.is_current(shared, &self.membership)
            && shared.verify_tracking_record(&self.record).unwrap_or(false)
        {
            Some((|| {
                if !shared.store.supports_guarded_reconcile() {
                    return Err(anyhow!("guarded workspace reconciliation is unavailable"));
                }
                let expected = shared
                    .store
                    .read_record(&self.record.id)?
                    .context("durable tracking record disappeared")?;
                if !durable_matches_input(&expected, &record)?
                    || !self.fence.is_current(shared, &self.membership)
                {
                    return Err(anyhow!("durable tracking record or source fence changed"));
                }
                durable = Some(expected);
                self.prepare_index(shared)
            })())
        } else {
            None
        };
        #[cfg(test)]
        shared
            .background
            .on_reconcile(&self.record.id, ReconcilePhase::Prepared);
        Ok(PreparedReconcile {
            record,
            durable,
            capture,
        })
    }

    fn prepare_index(&self, shared: &Shared) -> Result<PreparedIndex> {
        if self.policy_pending {
            shared.check_reconcile_policy(&self.record)?;
        }
        let snapshot = shared.capture_reconcile(
            &self.record,
            self.current.as_deref(),
            self.watch_ok
                && self.fence.watch_confirmed()
                && !self.force_hash
                && self.fence.uncertainty == self.observations.1,
            scan::CaptureMode::Metadata(scan::MetadataCensus::Tracking),
        )?;
        let analysis = snapshot.analyze(&self.record.roots)?;
        let changed = self.current.as_deref() != Some(&snapshot);
        let dirty = self
            .record
            .auto_enrollment
            .as_ref()
            .is_some_and(bundle::AutoEnrollment::has_failed_roots)
            || !self.record.baseline_full_scope
            || !analysis.summary.content_verified
            || self.baseline.as_deref() != Some(&snapshot);
        // The current, already authenticated snapshot is byte-for-byte equal.
        // Also bind reuse to the scope and receipt as write_index does.
        let reuse_source = if let Some(source) = self
            .record
            .bundle_index_source
            .as_ref()
            .filter(|_| !changed)
        {
            source.snapshot_identity == analysis.identity
                && source.tracking_scope_hash == bundle::digest(&self.record.tracking_scope())?
                && source.capture_receipt_hash
                    == self
                        .record
                        .capture_receipt
                        .as_ref()
                        .map(bundle::digest)
                        .transpose()?
        } else {
            false
        };

        let previous_paths = self
            .current
            .as_deref()
            .map(Snapshot::path_bytes)
            .transpose()?
            .unwrap_or(0);
        Ok(PreparedIndex {
            snapshot: Arc::new(snapshot),
            index_identity: blake3::hash(
                format!("{}:{}", self.record.id, analysis.identity).as_bytes(),
            )
            .to_hex()
            .to_string(),
            analysis,
            previous_paths,
            changed,
            dirty,
            reuse_source,
        })
    }
}

struct PreparedReconcile {
    record: serde_json::Value,
    durable: Option<serde_json::Value>,
    capture: Option<Result<PreparedIndex>>,
}

struct PreparedIndex {
    snapshot: Arc<Snapshot>,
    index_identity: String,
    analysis: SnapshotAnalysis,
    previous_paths: usize,
    changed: bool,
    dirty: bool,
    reuse_source: bool,
}

fn background_failure(shared: &Shared, app: &mut Runtime, error: &anyhow::Error) {
    app.scheduler.failed(shared.now());
    app.force_hash = true;
    if error.is::<scan::AuthorityChanged>() {
        app.scheduler.revoke();
        app.watch_ok = false;
        shared.reconfigure.store(true, Ordering::Release);
    }
    app.record.error = Some(crate::diagnostics::bounded_message(format_args!(
        "Native reconciliation is pending. {}",
        crate::diagnostics::message(error)
    )));
    // An error from a prepared observation is not authority to write the whole
    // durable record or revoke a newer workspace grant with the same subject.
    sync_record(app);
}

fn durable_matches_input(durable: &serde_json::Value, input: &serde_json::Value) -> Result<bool> {
    model::bounded_serialized(durable, 3 * 1024 * 1024)?;
    let record: TrackedSoftware = serde_json::from_value(durable.clone())?;
    let mut observed = serde_json::to_value(record)?;
    // These fields can legitimately differ after local, not-yet-durable hints
    // or projections. The durable row itself is still checked in full by CAS.
    if observed["dirtyGeneration"].as_u64() > input["dirtyGeneration"].as_u64() {
        return Ok(false);
    }
    for key in ["dirty", "dirtyGeneration", "status", "error"] {
        observed[key] = input[key].clone();
    }
    Ok(observed == *input)
}

fn finalize_reconcile(
    shared: &Shared,
    input: &ReconcileInput,
    prepared: PreparedReconcile,
) -> Result<bool> {
    // Keep the owned capture buffers outside the app map guard life.
    let PreparedReconcile {
        record: expected_record,
        durable,
        capture,
    } = prepared;
    let mut apps = shared.apps()?;
    let Some(app) = apps.get_mut(&input.record.id) else {
        return Ok(false);
    };
    if !input.matches(shared, app, &expected_record)? {
        return Ok(false);
    }
    let events = app.event_epoch.clone();
    let is_current = || input.fence.is_current(shared, &events);
    let prepared = match capture {
        Some(Ok(ref prepared)) => prepared,
        Some(Err(error)) => {
            if is_current() {
                background_failure(shared, app, &error);
            }
            return Err(error);
        }
        None => {
            if is_current() {
                match shared.verify_tracking_record(&app.record) {
                    Ok(false) => {
                        app.scheduler.revoke();
                        app.watch_ok = false;
                        app.record.tracked = false;
                        app.record.autosave = false;
                        app.record.error =
                            Some("Tracking approval was revoked; approve the roots again.".into());
                        shared.reconfigure.store(true, Ordering::Release);
                        sync_record(app);
                    }
                    Err(error) if !error.is::<crate::TrackingProjectionChanged>() => {
                        app.authorization_paused = true;
                        app.scheduler.revoke();
                        app.watch_ok = false;
                        app.force_hash = true;
                        shared.reconfigure.store(true, Ordering::Release);
                        sync_record(app);
                    }
                    _ => {}
                }
            }
            return Ok(false);
        }
    };
    // Never call the legacy grant-then-save path after an optimistic capture.
    let expected = durable
        .as_ref()
        .context("missing durable reconcile reservation")?;
    if !is_current() || !shared.verify_tracking_record(&app.record)? {
        if is_current() {
            app.scheduler.failed(shared.now());
        }
        return Ok(false);
    }
    let entries = shared
        .index_entries
        .load(Ordering::Acquire)
        .checked_sub(app.current.as_ref().map_or(0, |s| s.nodes.len()))
        .and_then(|n| n.checked_add(prepared.snapshot.nodes.len()));
    let paths = shared
        .index_path_bytes
        .load(Ordering::Acquire)
        .checked_sub(prepared.previous_paths)
        .and_then(|n| n.checked_add(prepared.analysis.summary.path_bytes));
    let (Some(entries), Some(paths)) = (
        entries.filter(|n| *n <= model::MAX_FILES),
        paths.filter(|n| *n <= model::MAX_PATH_BYTES),
    ) else {
        background_failure(
            shared,
            app,
            &anyhow!("workspace file index exceeds the bounded limit"),
        );
        return Ok(false);
    };
    if !is_current() {
        return Ok(false);
    }
    let mut scheduler = app.scheduler.clone();
    scheduler.observed(prepared.dirty, prepared.changed)?;
    let mut record = app.record.clone();
    // Stage only immutable, unsigned index bytes before workspace admission.
    // The manifest embeds the index signature and is written under admission.
    let publish = (|| {
        let mut staged = if prepared.reuse_source {
            None
        } else {
            Some(bundle::stage_index_analyzed(
                &prepared.snapshot,
                &prepared.analysis,
                &record,
                &shared.policy,
            )?)
        };
        if !is_current() {
            return Ok(false);
        }
        record.file_count = Some(prepared.analysis.summary.file_count);
        record.logical_bytes = Some(prepared.analysis.summary.logical_bytes);
        record.error = record
            .auto_enrollment
            .as_ref()
            .and_then(bundle::AutoEnrollment::root_failure_message);
        sync_record_fields(&mut record, &scheduler, false, app.pending.is_some());
        shared
            .store
            .commit_reconcile(expected, &is_current, &mut |seal| {
                if let Some(staged) = staged.take() {
                    record.bundle_index_source = Some(staged.finish(&record, seal)?);
                }
                // Recheck approved root identities near durable admission; an
                // ancestor replacement might not reach a source watcher.
                for root in &record.roots {
                    scan::PinnedRoot::open(root)?.check()?;
                }
                record.previous_bundle_manifest = None;
                Ok(serde_json::json!({
                    "dirty": record.dirty, "dirtyGeneration": record.dirty_generation,
                    "status": record.status, "error": record.error,
                    "fileCount": record.file_count, "logicalBytes": record.logical_bytes,
                    "bundleIndexSource": record.bundle_index_source,
                }))
            })
    })();
    match publish {
        Ok(true) => {}
        Ok(false) => {
            if is_current() {
                app.scheduler.failed(shared.now());
            }
            return Ok(false);
        }
        Err(error) => {
            if is_current() {
                background_failure(shared, app, &error);
            }
            return Err(error);
        }
    }
    // A notification after durable admission belongs to the next observation.
    // Never compensate with an old full-record write: it could undo a newer
    // workspace revocation. Install only the actual accepted revision.
    if prepared.changed || app.current.is_none() {
        shared.index_entries.store(entries, Ordering::Release);
        shared.index_path_bytes.store(paths, Ordering::Release);
        app.current = Some(prepared.snapshot.clone());
    }
    app.index_identity = Some(prepared.index_identity.clone());
    app.record = record;
    app.scheduler = scheduler;
    app.policy_pending = false;
    app.observation_event_epoch = input.fence.event;
    app.observation_uncertainty_epoch = input.fence.uncertainty;
    if !is_current() {
        app.scheduler.require_reconcile();
        app.force_hash = true;
        sync_record(app);
        return Ok(false);
    }
    Ok(true)
}

fn tick_pending(shared: &Shared, pending: &mut PendingTick) -> (Vec<serde_json::Value>, bool) {
    let mut requests = Vec::new();
    if !background_available(shared) {
        return (requests, false);
    }
    let ids: Vec<_> = match shared.apps() {
        Ok(apps) => apps.keys().cloned().collect(),
        Err(_) => return (requests, false),
    };
    pending.hints.retain(|id| ids.binary_search(id).is_ok());
    let mut reconcile = Vec::new();
    let mut upload = BTreeSet::new();
    // First account for all hints, including overflow. Interruption after this
    // pass cannot drop work: the scheduler flags are sticky and epochs are never
    // consumed by a failed or skipped capture.
    for id in ids {
        if !background_available(shared) {
            return (requests, false);
        }
        let Ok(mut apps) = shared.apps() else {
            return (requests, false);
        };
        if !background_available(shared) {
            return (requests, false);
        }
        let Some(app) = apps.get_mut(&id) else {
            continue;
        };
        if app.authorization_paused || app.record.authorization_pending || app.scheduler.paused {
            pending.hints.remove(&id);
            continue;
        }
        let fence = ReconcileFence::read(shared, &app.event_epoch);
        let uncertainty = fence.uncertainty != app.observation_uncertainty_epoch;
        if pending.audit_due
            || pending.overflowed
            || uncertainty
            || fence.event != app.observation_event_epoch
        {
            app.scheduler.require_reconcile();
        }
        app.force_hash |= pending.overflowed || uncertainty;
        let now = shared.now();
        let hinted = pending.hints.remove(&id);
        if (pending.overflowed || hinted) && app.scheduler.hint(now).is_err() {
            app.scheduler.revoke();
        }
        if app.scheduler.can_reconcile(now) {
            reconcile.push((id, fence));
        } else if app
            .scheduler
            .ready(now, app.record.autosave && app.watch_ok)
        {
            upload.insert(id);
        }
    }
    pending.overflowed = false;
    // Stable ID order governs quota and durable writes, not thread completion
    // order. Only two immutable inputs/results can be live at once globally.
    for wave in reconcile.chunks(RECONCILE_WORKERS) {
        let Some(_slots) = ReconcileSlots::acquire(shared, wave.len()) else {
            return (requests, false);
        };
        let work: Vec<_> = wave
            .iter()
            .filter_map(|(id, fence)| ReconcileInput::reserve(shared, id, *fence))
            .collect();
        thread::scope(|scope| {
            let workers: Vec<_> = work
                .iter()
                .map(|input| {
                    thread::Builder::new()
                        .name("quicksave-reconcile".into())
                        .spawn_scoped(scope, || input.prepare(shared))
                })
                .collect();
            for (input, worker) in work.iter().zip(workers) {
                if let Ok(worker) = worker {
                    if let Ok(Ok(prepared)) = worker.join() {
                        if finalize_reconcile(shared, input, prepared).unwrap_or(false) {
                            upload.insert(input.record.id.clone());
                        }
                        #[cfg(test)]
                        shared
                            .background
                            .on_reconcile(&input.record.id, ReconcilePhase::Finalized);
                    }
                }
            }
        });
    }
    for id in upload {
        if !background_available(shared) {
            return (requests, false);
        }
        let Ok(mut apps) = shared.apps() else {
            return (requests, false);
        };
        if let Some(app) = apps.get_mut(&id) {
            if let Some(request) = admit_upload(shared, app) {
                requests.push(request);
            }
        }
    }
    if !background_available(shared) {
        return (requests, false);
    }
    pending.audit_due = false;
    (requests, true)
}

fn admit_upload(shared: &Shared, app: &mut Runtime) -> Option<serde_json::Value> {
    let fence = ReconcileFence::read(shared, &app.event_epoch);
    if !app
        .scheduler
        .ready(shared.now(), app.record.autosave && app.watch_ok)
        || !fence.watch_confirmed()
        || shared.validate_tracking(app).is_err()
    {
        return None;
    }
    let authorized = shared.validate_autosave(app).unwrap_or(false);
    if !app.scheduler.ready(shared.now(), authorized) || !fence.is_current(shared, &app.event_epoch)
    {
        return None;
    }
    let provider = app.record.provider_id.clone()?;
    let current = app.current.as_ref()?;
    // Every automatic generation is a whole approved-scope manifest.
    // Narrowing it to changed IDs would leave the latest complete head stale.
    if app.record.baseline_full_scope
        && current.content_verified()
        && app.baseline.as_deref() == Some(current.as_ref())
    {
        return None;
    }
    match shared.prepare_upload_mode(app, &provider, None, true, true) {
        Ok(request) => Some(request),
        Err(error) => {
            app.scheduler.failed(shared.now());
            app.record.error = Some(format!(
                "Autosave scope is pending: {}",
                error.to_string().chars().take(1024).collect::<String>()
            ));
            sync_record(app);
            None
        }
    }
}

#[cfg(test)]
#[path = "background_tests.rs"]
mod background_tests;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn inject_event(shared: &Shared, event: notify::Result<Event>) {
    deliver(shared, event);
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn install_test_routes(shared: &Shared) {
    let apps = shared.apps().unwrap();
    *shared.routes.write().unwrap() = apps
        .values()
        .flat_map(|app| {
            app.record.roots.iter().map(|root| WatchRoute {
                software_id: app.record.id.clone(),
                root: root.clone(),
                epoch: app.event_epoch.clone(),
            })
        })
        .collect();
}
