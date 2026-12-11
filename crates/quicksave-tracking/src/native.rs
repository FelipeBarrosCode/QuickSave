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

#[derive(Default)]
struct PendingTick {
    hints: BTreeSet<String>,
    overflowed: bool,
}

impl PendingTick {
    fn hint(&mut self, id: String) {
        // Bound accumulation across arbitrarily long batches. Excess hints
        // invalidate coverage, without granting an automatic all-app rescan.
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

/// Latest actual route for this app membership. A queued ID alone does not
/// show that the current epoch was routed after the latest known gap.
#[derive(Default)]
pub(crate) struct RoutedEvents(Mutex<Option<(u64, u64)>>);

impl RoutedEvents {
    fn record(&self, event: u64, uncertainty: u64) {
        if let Ok(mut latest) = self.0.lock() {
            if latest.is_none_or(|(previous, _)| event > previous) {
                *latest = Some((event, uncertainty));
            }
        }
    }

    fn matches(&self, fence: ReconcileFence) -> bool {
        self.0
            .lock()
            .is_ok_and(|latest| *latest == Some((fence.event, fence.uncertainty)))
    }
}

#[derive(Clone)]
pub(crate) struct WatchRoute {
    software_id: String,
    root: ApprovedRoot,
    epoch: Arc<AtomicU64>,
    routed_events: Arc<RoutedEvents>,
}

impl WatchRoute {
    fn new(app: &Runtime, root: &ApprovedRoot) -> Self {
        Self {
            software_id: app.record.id.clone(),
            root: root.clone(),
            epoch: app.event_epoch.clone(),
            routed_events: app.routed_events.clone(),
        }
    }

    fn note_change(&self, shared: &Shared, uncertainty: u64) -> bool {
        // Advance before queueing: publication fences must see source changes
        // even when the queue has not been drained or loses the hint.
        let Ok(previous) = crate::increment_epoch(&self.epoch) else {
            shared.stop.store(true, Ordering::Release);
            shared.wake();
            return false;
        };
        if shared.policy.defer_idle_rescans {
            self.routed_events.record(previous + 1, uncertainty);
        }
        true
    }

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
            let watcher = RecommendedWatcher::new(
                move |event: notify::Result<Event>| deliver(&callback_shared, event),
                notify::Config::default().with_follow_symlinks(false),
            );
            let mut watcher = watcher.ok();
            // Observation is optional for a full native read, not permission to
            // call an unobserved baseline clean or enable autosave.
            let _ = started_tx.send(Ok::<(), String>(()));
            let mut registered: BTreeMap<PathBuf, RecursiveMode> = BTreeMap::new();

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

                // Drain retained kernel sessions even while scan/publication
                // defers reconciliation. This never takes the apps lock.
                poll_sessions(&shared, &mut pending);
                if shared.background.deferred() {
                    continue;
                }
                if shared.io.sessions.changed.swap(false, Ordering::AcqRel) {
                    shared.reconfigure.store(true, Ordering::Release);
                }
                if watcher.is_none() {
                    let callback_shared = shared.clone();
                    watcher = RecommendedWatcher::new(
                        move |event| deliver(&callback_shared, event),
                        notify::Config::default().with_follow_symlinks(false),
                    )
                    .ok();
                    shared.reconfigure.store(true, Ordering::Release);
                }
                if shared.reconfigure.swap(false, Ordering::AcqRel) {
                    let rebuilt = match watcher.as_mut() {
                        Some(watcher) => rebuild(&shared, watcher, &mut registered),
                        None => rebuild_with(&shared, &mut registered, &mut |_, _| {
                            anyhow::bail!("native notify unavailable")
                        }),
                    };
                    match rebuilt {
                        Ok(true) => {}
                        Ok(false) => {
                            shared.reconfigure.store(true, Ordering::Release);
                            continue;
                        }
                        Err(_) => shared.uncertain(true),
                    }
                }

                let (requests, _) = tick_pending(&shared, &mut pending);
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
            shared.io.sessions.clear();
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

pub(crate) fn drain_sessions(shared: &Shared) {
    let mut pending = PendingTick::default();
    poll_sessions(shared, &mut pending);
    for id in pending.hints {
        if shared.wake.try_send(Hint::Software(id)).is_err() {
            shared.uncertain(false);
        }
    }
}

fn poll_sessions(shared: &Shared, pending: &mut PendingTick) {
    let _dispatch = match shared.io.sessions.dispatch.lock() {
        Ok(guard) => guard,
        Err(_) => {
            shared.uncertain(true);
            return;
        }
    };
    if shared.io.sessions.loss.swap(false, Ordering::AcqRel) {
        shared.uncertain(true);
    }
    let routes = match shared.routes.read() {
        Ok(routes) => routes.clone(),
        Err(_) => {
            shared.uncertain(true);
            return;
        }
    };
    let roots = routes
        .iter()
        .map(|route| route.root.clone())
        .collect::<Vec<_>>();
    let uncertainty = shared.uncertainty_epoch.load(Ordering::Acquire);
    let (changed, lost) = shared.io.sessions.poll(&roots);
    if lost {
        shared.uncertain(true);
    }
    let mut seen = BTreeSet::new();
    for route in &routes {
        if changed.contains(&route.root)
            && seen.insert(&route.software_id)
            && route.note_change(shared, uncertainty)
        {
            pending.hint(route.software_id.clone());
        }
    }
}

fn deliver(shared: &Shared, event: notify::Result<Event>) {
    deliver_with(shared, event, |id| {
        shared.wake.try_send(Hint::Software(id)).is_ok()
    });
}

fn deliver_with(
    shared: &Shared,
    event: notify::Result<Event>,
    mut send_hint: impl FnMut(String) -> bool,
) {
    let event = match event {
        Ok(event) => event,
        Err(_) => {
            shared.uncertain(true);
            shared.reconfigure.store(true, Ordering::Release);
            return;
        }
    };
    // A rescan flag wins over event kind, including backend access events.
    if event.need_rescan() || event.paths.is_empty() || event.paths.len() > 1024 {
        shared.uncertain(true);
        return;
    }
    if matches!(event.kind, EventKind::Access(kind)
        if kind != notify::event::AccessKind::Close(notify::event::AccessMode::Write))
    {
        return;
    }

    let routes = match shared.routes.read() {
        Ok(routes) => routes,
        Err(_) => {
            shared.uncertain(true);
            return;
        }
    };

    let mut seen = BTreeSet::new();
    let mut reset = false;
    let mut uncertainty = shared.uncertainty_epoch.load(Ordering::Acquire);
    for route in routes.iter() {
        if event.paths.iter().any(|path| route.matches(path)) && seen.insert(&route.software_id) {
            use notify::event::{CreateKind, ModifyKind, RemoveKind};
            // New/moved subtrees may have an installation gap. A sibling of an
            // exact selected leaf is not authority to reset another app.
            if !reset
                && matches!(
                    event.kind,
                    EventKind::Create(CreateKind::Folder | CreateKind::Any | CreateKind::Other)
                        | EventKind::Remove(
                            RemoveKind::Folder | RemoveKind::Any | RemoveKind::Other
                        )
                        | EventKind::Modify(ModifyKind::Name(_))
                )
            {
                shared.uncertain(true);
                uncertainty = shared.uncertainty_epoch.load(Ordering::Acquire);
                reset = true;
            }
            if !route.note_change(shared, uncertainty) {
                return;
            }
            if !send_hint(route.software_id.clone()) {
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
    rebuild_with(shared, registered, &mut |path, mode| {
        match mode {
            Some(mode) => watcher.watch(path, mode)?,
            None => watcher.unwatch(path)?,
        }
        Ok(())
    })
}

fn rebuild_with(
    shared: &Shared,
    registered: &mut BTreeMap<PathBuf, RecursiveMode>,
    configure: &mut impl FnMut(&Path, Option<RecursiveMode>) -> Result<()>,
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
            let _ = configure(path, None);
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
        let deferred = shared.defers_idle_rescans(app);
        if !app.watch_ok && !deferred {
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
            if !shared.io.sessions.contains(root) {
                // notify's Linux recursive inotify registration walks the tree.
                // For a deferred manual scope, keep root hints without that walk;
                // the next authorized census installs deeper watches in its visitor.
                let shallow_tree = cfg!(target_os = "linux")
                    && deferred
                    && !app.record.autosave
                    && root.allowed_files.is_none();
                app.watch_ok &= !shallow_tree;
                let mode = if shallow_tree || root.allowed_files.is_some() {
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
            }
            routes.push(WatchRoute::new(app, root));
        }
    }
    // Publish routes BEFORE registration. Backends may deliver callbacks from
    // watch() itself; publishing afterwards loses those initial mutations.
    let previous_routes = {
        let mut published = shared
            .routes
            .write()
            .map_err(|_| anyhow!("native watch routing lock poisoned"))?;
        std::mem::replace(&mut *published, routes.clone())
    };
    shared.io.sessions.prune(
        &routes
            .iter()
            .map(|route| route.root.clone())
            .collect::<Vec<_>>(),
    );
    // Update only changed paths. Periodic audits must not drop healthy watches.
    let removed: Vec<_> = registered
        .iter()
        .filter(|(path, mode)| desired.get(*path) != Some(*mode))
        .map(|(path, _)| path.clone())
        .collect();
    let coverage_gap = removed.iter().any(|path| {
        let previous: Vec<_> = previous_routes
            .iter()
            .filter(|route| &route.root.path == path)
            .collect();
        // Retiring a duplicate is an overlapping handoff, not a restart. Every
        // old route must still have its exact scope and an independent retained
        // session. Mode/scope changes or missing coverage keep the gap fence.
        desired.contains_key(path)
            || previous.is_empty()
            || previous.iter().any(|old| {
                !routes.iter().any(|new| {
                    new.software_id == old.software_id
                        && new.root == old.root
                        && Arc::ptr_eq(&new.epoch, &old.epoch)
                }) || !shared.io.sessions.contains(&old.root)
            })
            || routes
                .iter()
                .filter(|route| &route.root.path == path)
                .any(|route| !shared.io.sessions.contains(&route.root))
    });
    if coverage_gap {
        shared.uncertain(false);
    }
    for path in removed {
        let _ = configure(&path, None);
        registered.remove(&path);
    }
    for (path, mode) in &desired {
        if registered.get(path) == Some(mode) {
            continue;
        }
        if cfg!(target_os = "linux") && *mode == RecursiveMode::Recursive {
            shared.io.watch_walks.fetch_add(1, Ordering::Relaxed);
        }
        match configure(path, Some(*mode)) {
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
                shared.reconfigure.store(true, Ordering::Release);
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
    // A global gap still invalidates prior observations, even after reinstalling watches.
    for app in apps.values_mut() {
        if !app.scheduler.paused
            && !shared.defers_idle_rescans(app)
            && needs_reconcile.contains(&app.record.id)
        {
            app.scheduler.require_reconcile();
        }
    }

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
) -> Vec<serde_json::Value> {
    let mut pending = PendingTick { hints, overflowed };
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
        drain_sessions(shared);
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
        if shared.defers_idle_rescans(app)
            && (!fence.watch_confirmed()
                || !app.has_autosave_event(fence.event, fence.uncertainty)
                || !shared.validate_autosave(app).unwrap_or(false))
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
                && self.fence.uncertainty == self.observations.1
                && self.fence.event == self.observations.0,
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
    if std::mem::take(&mut pending.overflowed) {
        shared.uncertain(false);
    }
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
        let source_event = fence.event != app.observation_event_epoch;
        if uncertainty || source_event {
            app.scheduler.require_reconcile();
        }
        app.force_hash |= uncertainty;
        let now = shared.now();
        if pending.hints.remove(&id) && (!shared.policy.defer_idle_rescans || source_event) {
            if app.scheduler.hint(now).is_err() {
                app.scheduler.revoke();
            } else if shared.policy.defer_idle_rescans
                && app.record.autosave
                && app.routed_events.matches(fence)
            {
                app.scheduler.note_autosave_event(fence.event, fence.uncertainty);
            }
        }
        if shared.defers_idle_rescans(app) && !app.has_autosave_event(fence.event, fence.uncertainty) {
            continue;
        }
        // A watcher gap invalidates every old observation but identifies no
        // app to recheck. Only a routed change can admit its own app here.
        if uncertainty && !source_event {
            continue;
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
    (requests, true)
}

fn admit_upload(shared: &Shared, app: &mut Runtime) -> Option<serde_json::Value> {
    let fence = ReconcileFence::read(shared, &app.event_epoch);
    if (shared.policy.defer_idle_rescans && !app.has_autosave_event(fence.event, fence.uncertainty))
        || !app.scheduler.ready(shared.now(), app.record.autosave && app.watch_ok)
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
pub(crate) fn route_test_event(shared: &Shared, event: Event) -> BTreeSet<String> {
    // The deterministic restart fixture has no receive thread. Use the same
    // routing path with an in-memory sink, not a disconnected channel (loss).
    let mut hints = BTreeSet::new();
    deliver_with(shared, Ok(event), |id| {
        hints.insert(id);
        true
    });
    hints
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn test_watch_registration(shared: &Shared) -> BTreeMap<PathBuf, RecursiveMode> {
    let mut registered = BTreeMap::new();
    assert!(rebuild_with(shared, &mut registered, &mut |_, _| Ok(())).unwrap());
    registered
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
pub(crate) fn install_test_routes(shared: &Shared) {
    let apps = shared.apps().unwrap();
    *shared.routes.write().unwrap() = apps
        .values()
        .flat_map(|app| app.record.roots.iter().map(|root| WatchRoute::new(app, root)))
        .collect();
}
