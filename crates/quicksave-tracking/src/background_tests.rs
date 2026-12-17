// SPDX-License-Identifier: GPL-3.0-only
//! Worker scheduling fixtures: private temporary sources, no Tracker startup,
//! credential vault, live application, upload or durability bypass.
use super::*;
use crate::{
    metadata_index, trackingresume, Scheduler, Tracker, TrackingStore, UploadPreparationFailure,
};
use serde_json::{json, Value};
use std::sync::{atomic::AtomicBool, Mutex, RwLock};

#[derive(Debug, Default)]
struct Clock(AtomicU64);
impl model::TrackingClock for Clock {
    fn now_millis(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct Store {
    verifications: AtomicUsize,
    revoked: AtomicBool,
    records: Mutex<BTreeMap<String, Value>>,
    write_order: Mutex<Vec<String>>,
    fail_save: AtomicBool,
    before_admission: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    after_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    on_issue: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    writable: AtomicBool,
}
impl TrackingStore for Store {
    fn load_records(&self) -> Result<Vec<Value>> {
        Ok(self.records.lock().unwrap().values().cloned().collect())
    }
    fn save_record(&self, record: &Value) -> Result<()> {
        if self.fail_save.load(Ordering::Acquire) {
            return Err(anyhow!("isolated save failed"));
        }
        let id = record["id"].as_str().unwrap().to_owned();
        self.records
            .lock()
            .unwrap()
            .insert(id.clone(), record.clone());
        self.write_order.lock().unwrap().push(id);
        Ok(())
    }
    fn supports_guarded_reconcile(&self) -> bool {
        true
    }
    fn commit_reconcile(
        &self,
        expected: &Value,
        fence: &dyn Fn() -> bool,
        build: &mut crate::ReconcileRecordBuilder<'_>,
    ) -> Result<bool> {
        let mut records = self.records.lock().unwrap();
        let id = expected["id"].as_str().unwrap();
        if records.get(id) != Some(expected) || !fence() || self.revoked.load(Ordering::Acquire) {
            return Ok(false);
        }
        let change = build(&|_, _| Ok(json!("fixture")))?;
        if let Some(hook) = self.before_admission.lock().unwrap().take() {
            hook();
        }
        if !fence() || self.revoked.load(Ordering::Acquire) {
            return Ok(false);
        }
        if self.fail_save.load(Ordering::Acquire) {
            return Err(anyhow!("isolated save failed"));
        }
        let mut next = expected.clone();
        for (key, value) in change.as_object().unwrap() {
            next[key] = value.clone();
        }
        next.as_object_mut()
            .unwrap()
            .remove("previousBundleManifest");
        if next != *expected {
            records.insert(id.into(), next);
            self.write_order.lock().unwrap().push(id.into());
        }
        drop(records);
        if let Some(hook) = self.after_commit.lock().unwrap().take() {
            hook();
        }
        Ok(true)
    }
    fn issue_grant(&self, _: &str, _: &Value) -> Result<Value> {
        if let Some(hook) = self.on_issue.lock().unwrap().take() {
            hook();
        }
        Ok(json!("fixture"))
    }
    fn verify_grant(&self, _: &str, _: &Value, _: &Value) -> Result<bool> {
        self.verifications.fetch_add(1, Ordering::Relaxed);
        Ok(!self.revoked.load(Ordering::Acquire))
    }
    fn revoke_grant(&self, _: &str, _: &Value) -> Result<()> {
        Ok(())
    }
    fn provider_writable(&self, _: &str) -> Result<bool> {
        Ok(self.writable.load(Ordering::Acquire))
    }
}

#[test]
fn retained_scan_session_replaces_duplicate_notify_registration() {
    let (_temp, shared, _store, _clock, _receiver) = fixture();
    let roots = shared.apps().unwrap()["fixture-app"].record.roots.clone();
    let mut registrations = BTreeMap::new();
    rebuild_with(&shared, &mut registrations, &mut |_, _| Ok(())).unwrap();
    assert_eq!(registrations.len(), 1);
    scan::capture_index_mode(
        &roots,
        None,
        true,
        scan::CaptureMode::Metadata(scan::MetadataCensus::Tracking),
        &shared.policy,
        &shared.stop,
        &shared.io,
    )
    .unwrap();
    let epoch = shared.apps().unwrap()["fixture-app"].event_epoch.clone();
    let prepared_fence = ReconcileFence::read(&shared, &epoch);
    let mut removed = 0;
    rebuild_with(&shared, &mut registrations, &mut |_, mode| {
        assert!(
            mode.is_none(),
            "retained scope must not be registered twice"
        );
        removed += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(removed, 1);
    assert!(
        ReconcileFence::read(&shared, &epoch) == prepared_fence,
        "overlapping notify retirement must not invalidate a prepared capture receipt"
    );
    assert!(registrations.is_empty());
    assert!(shared.apps().unwrap()["fixture-app"].watch_ok);
    rebuild_with(&shared, &mut registrations, &mut |_, _| {
        panic!("healthy session reused")
    })
    .unwrap();
    let session = shared.io.sessions.acquire(&roots[0]).unwrap();
    let revision = session.test_revision().unwrap();
    std::fs::write(roots[0].path.join("data"), b"changed!").unwrap();
    session.wait_for_test_revision(revision).unwrap();
    let _deferred = shared.background.defer(&shared.wake).unwrap();
    let apps = shared.apps().unwrap();
    let before = apps["fixture-app"].event_epoch.load(Ordering::Acquire);
    let mut pending = PendingTick::default();
    poll_sessions(&shared, &mut pending);
    assert_eq!(
        apps["fixture-app"].event_epoch.load(Ordering::Acquire),
        before + 1
    );
    assert!(pending.hints.contains("fixture-app"));
    assert!(shared.io.sessions.contains(&roots[0]));
    assert_eq!(shared.io.watch_directories.load(Ordering::Acquire), 1);
}

#[test]
fn retained_events_before_reconciliation_are_not_replayed_after_capture_freeze() {
    let (_temp, shared, _store, _clock, _receiver) = fixture();
    let mut registrations = BTreeMap::new();
    rebuild_with(&shared, &mut registrations, &mut |_, _| Ok(())).unwrap();
    {
        let mut apps = shared.apps().unwrap();
        shared
            .reconcile(
                apps.get_mut("fixture-app").unwrap(),
                scan::CaptureMode::tracking(false),
            )
            .unwrap();
    }
    rebuild_with(&shared, &mut registrations, &mut |_, _| Ok(())).unwrap();
    let root = shared.apps().unwrap()["fixture-app"].record.roots[0].clone();
    let path = root.path.join("data");
    let session = shared.io.sessions.acquire(&root).unwrap();
    let revision = session.test_revision().unwrap();
    std::fs::write(&path, b"new bytes").unwrap();
    session.wait_for_test_revision(revision).unwrap();
    let mut apps = shared.apps().unwrap();
    let app = apps.get_mut("fixture-app").unwrap();
    shared
        .reconcile(app, scan::CaptureMode::tracking(false))
        .unwrap();
    let frozen = app.observation_event_epoch;
    assert!(frozen > 0);
    poll_sessions(&shared, &mut PendingTick::default());
    assert_eq!(
        app.event_epoch.load(Ordering::Acquire),
        frozen,
        "the worker must not redeliver a pre-scan revision after freezing capture"
    );
    let revision = session.test_revision().unwrap();
    std::fs::write(&path, b"later bytes").unwrap();
    session.wait_for_test_revision(revision).unwrap();
    poll_sessions(&shared, &mut PendingTick::default());
    assert!(
        app.event_epoch.load(Ordering::Acquire) > frozen,
        "a real post-freeze mutation must still invalidate receipt admission"
    );
}

#[test]
fn retained_handoff_with_replaced_scope_still_invalidates_capture_fence() {
    let (_temp, shared, _store, _clock, _receiver) = fixture();
    let mut registrations = BTreeMap::new();
    rebuild_with(&shared, &mut registrations, &mut |_, _| Ok(())).unwrap();
    let epoch = shared.apps().unwrap()["fixture-app"].event_epoch.clone();
    let prepared_fence = ReconcileFence::read(&shared, &epoch);
    let roots = {
        let mut apps = shared.apps().unwrap();
        let app = apps.get_mut("fixture-app").unwrap();
        app.record.roots[0].allowed_files = Some(["data".into()].into());
        app.record.roots.clone()
    };
    scan::capture_index_mode(
        &roots,
        None,
        true,
        scan::CaptureMode::Metadata(scan::MetadataCensus::Tracking),
        &shared.policy,
        &shared.stop,
        &shared.io,
    )
    .unwrap();
    rebuild_with(&shared, &mut registrations, &mut |_, _| Ok(())).unwrap();
    assert!(registrations.is_empty());
    assert!(
        ReconcileFence::read(&shared, &epoch) != prepared_fence,
        "a retained replacement scope is not continuity for an old capture"
    );
}

#[test]
fn registration_callbacks_are_routed_before_the_first_scan() {
    let (_temp, shared, _store, _clock, _receiver) = fixture();
    let epoch = shared.apps().unwrap()["fixture-app"].event_epoch.clone();
    let mut registrations = BTreeMap::new();
    let before = epoch.load(Ordering::Acquire);
    rebuild_with(&shared, &mut registrations, &mut |path, mode| {
        if mode.is_some() {
            deliver(
                &shared,
                Ok(
                    Event::new(EventKind::Modify(notify::event::ModifyKind::Any))
                        .add_path(path.join("data")),
                ),
            );
        }
        Ok(())
    })
    .unwrap();
    assert!(epoch.load(Ordering::Acquire) > before);
    assert_eq!(registrations.len(), 1);
}

#[test]
fn rescan_on_access_and_subtree_moves_request_a_real_watch_restart() {
    let (_temp, shared, _store, _clock, _receiver) = fixture();
    rebuild_with(&shared, &mut BTreeMap::new(), &mut |_, _| Ok(())).unwrap();
    let event = Event::new(EventKind::Access(notify::event::AccessKind::Any))
        .set_flag(notify::event::Flag::Rescan);
    deliver(&shared, Ok(event));
    let first = shared.watch_reset_requested.load(Ordering::Acquire);
    assert!(first > shared.watch_reset_confirmed.load(Ordering::Acquire));
    assert!(shared.reconfigure.load(Ordering::Acquire));
    let root = shared.apps().unwrap()["fixture-app"].record.roots[0]
        .path
        .clone();
    deliver(
        &shared,
        Ok(
            Event::new(EventKind::Create(notify::event::CreateKind::Folder))
                .add_path(root.join("new-subtree")),
        ),
    );
    assert!(shared.watch_reset_requested.load(Ordering::Acquire) > first);
}

#[test]
fn failed_registration_is_not_coverage_and_is_retried() {
    let (_temp, shared, _store, _clock, _receiver) = fixture();
    shared.reconfigure.store(false, Ordering::Release);
    rebuild_with(&shared, &mut BTreeMap::new(), &mut |_, _| {
        Err(anyhow!("fixture watch limit"))
    })
    .unwrap();
    let apps = shared.apps().unwrap();
    assert!(!apps["fixture-app"].watch_ok);
    assert!(apps["fixture-app"].force_hash);
    assert!(shared.reconfigure.load(Ordering::Acquire));
}

#[test]
fn close_write_is_a_mutation_but_read_only_handle_events_are_not() {
    let (_temp, shared, _store, _clock, _receiver) = fixture();
    rebuild_with(&shared, &mut BTreeMap::new(), &mut |_, _| Ok(())).unwrap();
    let (path, epoch) = {
        let apps = shared.apps().unwrap();
        let app = &apps["fixture-app"];
        (
            app.record.roots[0].path.join("data"),
            app.event_epoch.clone(),
        )
    };
    let before = epoch.load(Ordering::Acquire);
    for mode in [
        notify::event::AccessMode::Read,
        notify::event::AccessMode::Write,
    ] {
        deliver(
            &shared,
            Ok(
                Event::new(EventKind::Access(notify::event::AccessKind::Close(mode)))
                    .add_path(path.clone()),
            ),
        );
        assert_eq!(
            epoch.load(Ordering::Acquire),
            before + u64::from(mode == notify::event::AccessMode::Write)
        );
    }
}

fn fixture() -> (
    tempfile::TempDir,
    Arc<Shared>,
    Arc<Store>,
    Arc<Clock>,
    Receiver<Hint>,
) {
    let temp = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(temp.path()).unwrap();
    let path = home.join("source");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("data"), b"isolated").unwrap();
    let identity = quicksave_platform::SafeRoot::open(&path)
        .unwrap()
        .identity()
        .unwrap();
    let root = ApprovedRoot {
        id: "fixture-root".into(),
        path,
        role: "save".into(),
        allowed_files: None,
        source: None,
        identity: model::RootIdentity {
            device: identity.device,
            file_id: identity.file_id,
        },
    };
    let record = model::TrackedSoftware {
        id: "fixture-app".into(),
        app_id: None,
        source_identity: None,
        name: "Fixture".into(),
        tracked: true,
        provider_id: None,
        autosave: false,
        authorization_pending: false,
        dirty: true,
        status: "needs_backup".into(),
        last_saved_at: None,
        file_count: None,
        logical_bytes: None,
        error: None,
        roots: vec![root],
        dirty_generation: 1,
        unknown_generation: 0,
        last_confirmed_uploaded_generation: 0,
        tracking_grant: json!("fixture"),
        autosave_grant: None,
        baseline: None,
        baseline_full_scope: false,
        bundle_index_source: None,
        previous_bundle_manifest: None,
        auto_enrollment: None,
        app_running: None,
        capture_receipt: None,
        pending_work: None,
        backup_destinations: Default::default(),
    };
    let runtime = Runtime {
        authorization_paused: false,
        record,
        scheduler: Scheduler::new(1, 0, 0).unwrap(),
        baseline: None,
        current: None,
        pending: None,
        event_epoch: Arc::new(AtomicU64::new(0)),
        routed_events: Arc::default(),
        force_hash: true,
        watch_ok: false,
        index_identity: None,
        observation_event_epoch: 0,
        observation_uncertainty_epoch: 0,
        policy_pending: false,
    };
    let store = Arc::new(Store::default());
    store.records.lock().unwrap().insert(
        "fixture-app".into(),
        serde_json::to_value(&runtime.record).unwrap(),
    );
    let clock = Arc::new(Clock::default());
    let (wake, receiver) = sync_channel(QUEUE_CAPACITY);
    let shared = Arc::new(Shared {
        store: store.clone(),
        enqueue: Arc::new(|_| panic!("no uploads")),
        policy: model::TrackingPolicy::new(home.join("state")).with_clock(clock.clone()),
        apps: Mutex::new(BTreeMap::from([("fixture-app".into(), runtime)])),
        routes: RwLock::new(vec![]),
        wake,
        stop: AtomicBool::new(false),
        reconfigure: AtomicBool::new(true),
        background: BackgroundAdmission::default(),
        preparation: crate::bundle::PreparationAdmission::default(),
        materialization_prepare_hook: Mutex::new(None),
        uncertainty_epoch: AtomicU64::new(0),
        index_entries: AtomicUsize::new(0),
        baseline_entries: AtomicUsize::new(0),
        index_path_bytes: AtomicUsize::new(0),
        baseline_path_bytes: AtomicUsize::new(0),
        frozen_indices: Mutex::new(metadata_index::FrozenIndices::default()),
        frozen_frames: Mutex::new(trackingresume::FrameQuota::default()),
        io: scan::IoCounters::default(),
        instance_nonce: "isolated".into(),
        watch_reset_requested: AtomicU64::new(0),
        watch_reset_confirmed: AtomicU64::new(0),
        origin: std::time::Instant::now(),
    });
    (temp, shared, store, clock, receiver)
}

#[test]
fn batch_defers_ticks_without_apps_lock_and_preserves_events_until_resume() {
    let (_temp, shared, store, clock, _receiver) = fixture();
    let mut watcher = notify::recommended_watcher(|_| {}).unwrap();
    let mut registered = BTreeMap::new();
    assert!(rebuild(&shared, &mut watcher, &mut registered).unwrap());
    let before = store.verifications.load(Ordering::Relaxed);
    let guard = shared.background.defer(&shared.wake).unwrap();
    let second = shared.background.defer(&shared.wake).unwrap();
    let held_apps = shared.apps().unwrap();
    // A worker must return while another thread owns apps; no lock inversion.
    let worker_shared = shared.clone();
    let pending = std::thread::spawn(move || {
        let mut pending = PendingTick::default();
        for _ in 0..78 {
            deliver(
                &worker_shared,
                Ok(Event::new(EventKind::Any).add_path(
                    worker_shared.routes.read().unwrap()[0]
                        .root
                        .path
                        .join("data"),
                )),
            );
            pending.hint("fixture-app".into());
            assert!(!tick_pending(&worker_shared, &mut pending).1);
        }
        worker_shared.uncertain(true);
        pending.overflowed = true;
        pending
    })
    .join()
    .unwrap();
    assert_eq!(
        held_apps["fixture-app"].event_epoch.load(Ordering::Acquire),
        78
    );
    assert_eq!(held_apps["fixture-app"].observation_event_epoch, 0);
    drop(held_apps);
    assert_eq!(shared.io.value()["fsWalks"], 0);
    assert_eq!(store.verifications.load(Ordering::Relaxed), before);
    let mut pending = pending;
    drop(guard);
    assert!(!tick_pending(&shared, &mut pending).1);
    assert!(!rebuild(&shared, &mut watcher, &mut registered).unwrap());
    drop(second);
    assert!(pending.overflowed);
    assert_eq!(pending.hints.len(), 1);
    clock.0.store(10_000, Ordering::Release);
    // Deterministic failure after the single native inventory, before persistence.
    // No elevated Windows volume flush is needed or bypassed by this fixture.
    let root = shared.apps().unwrap()["fixture-app"].record.roots[0]
        .path
        .clone();
    shared
        .policy
        .faults
        .deny(&root, "read_required_metadata", Some("data"), 5);
    assert!(tick_pending(&shared, &mut pending).1); // consume hint, start quiet period
    clock.0.store(11_500, Ordering::Release);
    assert!(tick_pending(&shared, &mut pending).1);
    assert_eq!(shared.io.value()["fsWalks"], 1);
    assert!(store.verifications.load(Ordering::Relaxed) > before);
    let apps = shared.apps().unwrap();
    let app = &apps["fixture-app"];
    assert!(app.scheduler.needs_reconcile && app.scheduler.content_dirty && app.force_hash);
    assert_eq!(app.observation_event_epoch, 0);
    assert_eq!(app.observation_uncertainty_epoch, 0);
    assert_eq!(app.scheduler.last_confirmed_uploaded_generation, 0);
    drop(apps);
    for _ in 0..100 {
        assert!(tick_pending(&shared, &mut pending).1);
    }
    assert_eq!(
        shared.io.value()["fsWalks"],
        1,
        "retry backoff must survive epoch mismatch"
    );
}

#[test]
fn unchanged_watch_rebuild_does_not_redirty_existing_apps_but_reset_does() {
    let (_temp, shared, _, _, _receiver) = fixture();
    let mut watcher = notify::recommended_watcher(|_| {}).unwrap();
    let mut registered = BTreeMap::new();
    rebuild(&shared, &mut watcher, &mut registered).unwrap();
    shared
        .apps()
        .unwrap()
        .get_mut("fixture-app")
        .unwrap()
        .scheduler
        .observed(true, false)
        .unwrap();
    for _ in 0..78 {
        assert!(rebuild(&shared, &mut watcher, &mut registered).unwrap());
    }
    assert!(
        !shared.apps().unwrap()["fixture-app"]
            .scheduler
            .needs_reconcile
    );
    shared.uncertain(true);
    rebuild(&shared, &mut watcher, &mut registered).unwrap();
    assert!(
        shared.apps().unwrap()["fixture-app"]
            .scheduler
            .needs_reconcile
    );
}

#[test]
fn guard_releases_on_batch_error_unwind_and_only_last_exit_wakes() {
    let (_temp, shared, _, _, _receiver) = fixture();
    let tracker = Tracker {
        shared: shared.clone(),
        worker: Mutex::new(None),
    };
    assert!(tracker.materialize_bundles(&[], &Value::Null).is_err());
    assert!(!shared.background.deferred());
    let admission = BackgroundAdmission::default();
    let (wake, receiver) = sync_channel(1);
    let first = admission.defer(&wake).unwrap();
    let second = admission.defer(&wake).unwrap();
    drop(first);
    assert!(receiver.try_recv().is_err());
    drop(second);
    assert!(matches!(receiver.try_recv(), Ok(Hint::Wake)));
    let _ = std::panic::catch_unwind(|| {
        let _guard = admission.defer(&wake).unwrap();
        panic!("fixture callback unwind");
    });
    assert!(!admission.deferred());
    // Full/disconnected wake channels cannot block final release or shutdown.
    let guard = admission.defer(&wake).unwrap();
    drop(guard);
    drop(receiver);
    drop(admission.defer(&wake).unwrap());
}

#[test]
fn pending_hints_are_bounded() {
    let mut pending = PendingTick::default();
    for index in 0..10_000 {
        pending.hint(format!("app-{index}"));
    }
    assert_eq!(pending.hints.len(), model::MAX_SOFTWARE);
    assert!(pending.overflowed);
}

fn add_fixture_app(shared: &Shared, store: &Store, id: &str) {
    let mut apps = shared.apps().unwrap();
    let original = &apps["fixture-app"];
    let mut record = original.record.clone();
    record.id = id.into();
    let root = &mut record.roots[0];
    root.path = root.path.with_file_name(id);
    std::fs::create_dir(&root.path).unwrap();
    std::fs::write(root.path.join("data"), b"isolated").unwrap();
    let identity = quicksave_platform::SafeRoot::open(&root.path)
        .unwrap()
        .identity()
        .unwrap();
    assert_eq!(
        identity.device, root.identity.device,
        "ordinary single-volume workload"
    );
    root.identity.file_id = identity.file_id;
    store
        .records
        .lock()
        .unwrap()
        .insert(id.into(), serde_json::to_value(&record).unwrap());
    apps.insert(
        id.into(),
        Runtime {
            authorization_paused: false,
            record,
            scheduler: Scheduler::new(1, 0, 0).unwrap(),
            baseline: None,
            current: None,
            pending: None,
            event_epoch: Arc::new(AtomicU64::new(0)),
            routed_events: Arc::default(),
            force_hash: true,
            watch_ok: true,
            index_identity: None,
            observation_event_epoch: 0,
            observation_uncertainty_epoch: 0,
            policy_pending: false,
        },
    );
}

#[test]
fn startup_checks_once_then_only_routed_events_or_explicit_refresh_walk_sources() {
    // Windows revalidates the namespace in a second metadata pass.
    let walks = if cfg!(windows) { 2 } else { 1 };
    let (_temp, shared, store, clock, receiver) = fixture();
    add_fixture_app(&shared, &store, "second-app");
    let mut watcher = notify::recommended_watcher(|_| {}).unwrap();
    let mut registered = BTreeMap::new();
    assert!(rebuild(&shared, &mut watcher, &mut registered).unwrap());
    let tracker = Tracker {
        shared: shared.clone(),
        worker: Mutex::new(None),
    };
    let mut pending = PendingTick::default();
    clock.0.store(10_000, Ordering::Release);
    assert!(tick_pending(&shared, &mut pending).1);
    assert_eq!(shared.io.value()["fsWalks"], 2 * walks);
    assert!(shared
        .apps()
        .unwrap()
        .values()
        .all(|app| !app.scheduler.needs_reconcile));
    let idle_verifications = store.verifications.load(Ordering::Relaxed);
    for elapsed in [70_000, 130_000, 3_600_000] {
        clock.0.store(elapsed, Ordering::Release);
        assert!(tick_pending(&shared, &mut pending).1);
    }
    assert_eq!(shared.io.value()["fsWalks"], 2 * walks);
    assert_eq!(
        store.verifications.load(Ordering::Relaxed),
        idle_verifications
    );

    shared.uncertain(false);
    assert!(tick_pending(&shared, &mut pending).1);
    assert_eq!(
        shared.io.value()["fsWalks"],
        2 * walks,
        "unknown gap must not start a scan"
    );
    assert!(shared
        .apps()
        .unwrap()
        .values()
        .all(|app| app.scheduler.needs_reconcile && app.force_hash));
    let rows = tracker.software().unwrap();
    assert!(rows
        .iter()
        .all(|row| row["status"] == "error" && row["dirty"] == true));

    let source = shared.apps().unwrap()["fixture-app"].record.roots[0]
        .path
        .join("data");
    deliver(&shared, Ok(Event::new(EventKind::Any).add_path(source)));
    for hint in receiver.try_iter() {
        if let Hint::Software(id) = hint {
            pending.hint(id);
        }
    }
    assert!(tick_pending(&shared, &mut pending).1);
    clock.0.store(3_602_000, Ordering::Release);
    assert!(tick_pending(&shared, &mut pending).1);
    assert_eq!(
        shared.io.value()["fsWalks"],
        3 * walks,
        "reconcile only the app with a routed event"
    );
    assert!(
        !shared.apps().unwrap()["fixture-app"]
            .scheduler
            .needs_reconcile
    );
    assert!(
        shared.apps().unwrap()["second-app"]
            .scheduler
            .needs_reconcile
    );
    tracker.scan_metadata("second-app").unwrap();
    assert!(
        !shared.apps().unwrap()["second-app"]
            .scheduler
            .needs_reconcile
    );
    assert_eq!(shared.io.value()["fsWalks"], 4 * walks);
}

#[test]
fn same_volume_preparation_and_cached_reads_continue_behind_an_independent_blocker() {
    let walks = if cfg!(windows) { 2 } else { 1 };
    let (_temp, shared, store, clock, _receiver) = fixture();
    add_fixture_app(&shared, &store, "second-app");
    add_fixture_app(&shared, &store, "third-app");
    let tracker = Tracker {
        shared: shared.clone(),
        worker: Mutex::new(None),
    };
    for app in shared.apps().unwrap().values() {
        // Exercise real two-pass native capture in each worker, then finish via
        // the ordinary error path without needing an elevated volume flush.
        shared.policy.faults.deny(
            &app.record.roots[0].path,
            "verify_required_metadata",
            Some("data"),
            5,
        );
    }
    let limit = Duration::from_secs(15);
    let (started_tx, started_rx) = sync_channel(8);
    let (release_tx, release_rx) = sync_channel(1);
    let release_rx = Mutex::new(release_rx);
    let third_started = Arc::new(AtomicBool::new(false));
    let third_seen = third_started.clone();
    let merge_order = Arc::new(Mutex::new(Vec::new()));
    let finalized = merge_order.clone();
    *shared.background.reconcile_hook.lock().unwrap() = Some(Arc::new(move |id, phase| {
        if id == "fixture-app" && phase == ReconcilePhase::Preparing {
            started_tx.send("first blocked").unwrap();
            release_rx.lock().unwrap().recv_timeout(limit).unwrap();
        } else if id == "second-app" && phase == ReconcilePhase::Prepared {
            started_tx.send("second prepared").unwrap();
        } else if id == "third-app" && phase == ReconcilePhase::Preparing {
            third_seen.store(true, Ordering::Release);
        }
        if phase == ReconcilePhase::Finalized {
            finalized.lock().unwrap().push(id.to_owned());
        }
    }));
    clock.0.store(10_000, Ordering::Release);
    thread::scope(|scope| {
        let tick = scope.spawn(|| tick_pending(&shared, &mut PendingTick::default()));
        let signals = [
            started_rx.recv_timeout(limit),
            started_rx.recv_timeout(limit),
        ];
        let counted = shared.io.value()["fsWalks"].clone();
        let cached = tracker.try_software().unwrap();
        let saw_third = third_started.load(Ordering::Acquire);
        let ordered_while_blocked = store.write_order.lock().unwrap().clone();
        let _ = release_tx.send(());
        assert!(tick.join().unwrap().1);
        assert!(signals.contains(&Ok("first blocked")) && signals.contains(&Ok("second prepared")));
        assert_eq!(
            counted, walks,
            "B completed a real native capture while A was blocked"
        );
        assert_eq!(
            cached.unwrap().len(),
            3,
            "cached reads never waited for the capture lock"
        );
        assert!(
            !saw_third,
            "no third per-app preparation while two slots are occupied"
        );
        assert!(ordered_while_blocked.is_empty());
    });
    assert_eq!(shared.io.value()["fsWalks"], 3 * walks);
    assert_eq!(
        *merge_order.lock().unwrap(),
        ["fixture-app", "second-app", "third-app"]
    );
}

fn prepared_fixture(shared: &Shared, clock: &Clock) -> (ReconcileInput, PreparedReconcile) {
    clock.0.store(10_000, Ordering::Release);
    let fence = ReconcileFence::read(shared, &shared.apps().unwrap()["fixture-app"].event_epoch);
    let input = ReconcileInput::reserve(shared, "fixture-app", fence).unwrap();
    let prepared = input.prepare(shared).unwrap();
    assert!(
        matches!(prepared.capture, Some(Ok(_))),
        "expected stable metadata capture"
    );
    (input, prepared)
}

#[test]
fn compare_and_swap_rejects_changed_record_watch_epochs_revocation_and_stop() {
    for change in [
        "record",
        "membership",
        "scheduler",
        "event",
        "overflow",
        "watch health",
        "watch reset",
        "revocation",
        "stop",
        "defer",
    ] {
        let (_temp, shared, store, clock, receiver) = fixture();
        let _slots = ReconcileSlots::acquire(&shared, 1).unwrap();
        let (input, prepared) = prepared_fixture(&shared, &clock);
        let mut defer = None;
        match change {
            "record" => {
                shared
                    .apps()
                    .unwrap()
                    .get_mut("fixture-app")
                    .unwrap()
                    .record
                    .name = "New name".into()
            }
            "membership" => {
                shared
                    .apps()
                    .unwrap()
                    .get_mut("fixture-app")
                    .unwrap()
                    .event_epoch = Arc::new(AtomicU64::new(0));
            }
            "scheduler" => {
                shared
                    .apps()
                    .unwrap()
                    .get_mut("fixture-app")
                    .unwrap()
                    .scheduler
                    .failed(shared.now());
            }
            "event" | "overflow" => {
                let app = &shared.apps().unwrap()["fixture-app"];
                *shared.routes.write().unwrap() = vec![WatchRoute::new(app, &app.record.roots[0])];
                if change == "overflow" {
                    for _ in 0..QUEUE_CAPACITY {
                        shared.wake.try_send(Hint::Wake).unwrap();
                    }
                }
                let path = app.record.roots[0].path.join("data");
                deliver(&shared, Ok(Event::new(EventKind::Any).add_path(path)));
            }
            "watch health" => {
                shared
                    .apps()
                    .unwrap()
                    .get_mut("fixture-app")
                    .unwrap()
                    .watch_ok = true
            }
            "watch reset" => {
                shared.watch_reset_requested.store(1, Ordering::Release);
                shared.watch_reset_confirmed.store(1, Ordering::Release);
            }
            "revocation" => store.revoked.store(true, Ordering::Release),
            "stop" => shared.stop.store(true, Ordering::Release),
            "defer" => defer = Some(shared.background.defer(&shared.wake).unwrap()),
            _ => unreachable!(),
        }
        assert!(
            !finalize_reconcile(&shared, &input, prepared).unwrap(),
            "{change}"
        );
        assert!(
            !shared.policy.bundle_dir().exists(),
            "{change} must not even stage sidecars"
        );
        assert!(store.write_order.lock().unwrap().is_empty(), "{change}");
        assert_eq!(shared.index_entries.load(Ordering::Acquire), 0, "{change}");
        {
            let apps = shared.apps().unwrap();
            let app = &apps["fixture-app"];
            assert!(
                app.current.is_none() && app.scheduler.needs_reconcile,
                "{change}"
            );
            assert_eq!(app.observation_event_epoch, 0, "{change}");
            assert_eq!(app.observation_uncertainty_epoch, 0, "{change}");
            if change == "revocation" {
                assert!(app.scheduler.needs_reconcile);
            }
        }
        drop(defer);
        drop(_slots);
        if matches!(change, "event" | "overflow") {
            let mut pending = PendingTick {
                overflowed: shared.uncertainty_epoch.load(Ordering::Acquire) != 0,
                ..Default::default()
            };
            for hint in receiver.try_iter() {
                if let Hint::Software(id) = hint {
                    pending.hint(id);
                }
            }
            assert_eq!(pending.overflowed, change == "overflow");
            assert!(pending.overflowed || pending.hints.contains("fixture-app"));
            assert!(tick_pending(&shared, &mut pending).1);
            let apps = shared.apps().unwrap();
            assert_eq!(apps["fixture-app"].scheduler.dirty_generation, 2);
            assert!(!apps["fixture-app"].scheduler.can_reconcile(shared.now()));
        }
    }
}

#[test]
fn quota_and_sidecar_failure_never_publish_a_prepared_index() {
    for failure in ["entries", "paths", "sidecars"] {
        let (temp, shared, store, clock, _receiver) = fixture();
        let _slots = ReconcileSlots::acquire(&shared, 1).unwrap();
        let (input, prepared) = prepared_fixture(&shared, &clock);
        match failure {
            "entries" => shared
                .index_entries
                .store(model::MAX_FILES, Ordering::Release),
            "paths" => shared
                .index_path_bytes
                .store(model::MAX_PATH_BYTES, Ordering::Release),
            "sidecars" => std::fs::write(temp.path().join("state"), b"not a directory").unwrap(),
            _ => unreachable!(),
        }
        let counts = (
            shared.index_entries.load(Ordering::Acquire),
            shared.index_path_bytes.load(Ordering::Acquire),
        );
        assert!(
            !finalize_reconcile(&shared, &input, prepared).unwrap_or(false),
            "{failure}"
        );
        let apps = shared.apps().unwrap();
        let app = &apps["fixture-app"];
        assert!(app.current.is_none() && app.index_identity.is_none());
        assert!(app.scheduler.needs_reconcile && app.scheduler.content_dirty && app.force_hash);
        assert_eq!(
            (
                shared.index_entries.load(Ordering::Acquire),
                shared.index_path_bytes.load(Ordering::Acquire)
            ),
            counts
        );
        let durable = store.records.lock().unwrap();
        assert!(durable["fixture-app"]["bundleIndexSource"].is_null());
        assert_eq!(durable["fixture-app"]["dirty"], true);
    }
}

// Reuse a simulated workspace pointer to a real captured snapshot. Durable
// sidecar/nonce behavior is separately tested at the state boundary.
fn seed_existing_index(shared: &Shared, store: &Store, clock: &Clock) {
    let (_, prepared) = prepared_fixture(shared, clock);
    let index = prepared.capture.unwrap().unwrap();
    let mut apps = shared.apps().unwrap();
    let app = apps.get_mut("fixture-app").unwrap();
    app.record.bundle_index_source = Some(
        serde_json::from_value(json!({
            "version": 1, "revisionId": "fixture-revision", "indexedAt": "fixture",
            "snapshotIdentity": index.snapshot.identity().unwrap(), "contentState": "metadata_indexed",
            "trackingScopeHash": bundle::digest(&app.record.tracking_scope()).unwrap(),
            "fileCount": 1, "logicalBytes": 8, "directoryCount": 0, "symlinkCount": 0,
            "roots": [], "coverage": "partial",
            "index": {"name":"fixture-index.json","hash":"00".repeat(32),"grant":"fixture"},
            "manifest": {"name":"fixture-manifest.json","hash":"00".repeat(32),"grant":"fixture"}
        }))
        .unwrap(),
    );
    shared.replace_current(app, index.snapshot).unwrap();
    store.records.lock().unwrap().insert(
        app.record.id.clone(),
        serde_json::to_value(&app.record).unwrap(),
    );
}

#[test]
fn guarded_merge_rejects_late_event_and_newer_durable_record_without_rollback() {
    for race in ["event", "record", "revocation", "storage"] {
        let (_temporary, shared, store, clock, receiver) = fixture();
        let _slots = ReconcileSlots::acquire(&shared, 1).unwrap();
        seed_existing_index(&shared, &store, &clock);
        let (input, prepared) = prepared_fixture(&shared, &clock);
        assert!(
            prepared
                .capture
                .as_ref()
                .unwrap()
                .as_ref()
                .unwrap()
                .reuse_source
        );
        let mut watcher = None;
        match race {
            "event" => {
                let apps = shared.apps().unwrap();
                let app = &apps["fixture-app"];
                *shared.routes.write().unwrap() = vec![WatchRoute::new(app, &app.record.roots[0])];
                let path = app.record.roots[0].path.join("data");
                let callback = shared.clone();
                let events = app.event_epoch.clone();
                let (notified, delivered) = sync_channel(1);
                let mut native_watcher = notify::recommended_watcher(move |event| {
                    deliver(&callback, event);
                    if events.load(Ordering::Acquire) != 0 {
                        let _ = notified.try_send(());
                    }
                })
                .unwrap();
                native_watcher
                    .watch(&app.record.roots[0].path, RecursiveMode::Recursive)
                    .unwrap();
                watcher = Some(native_watcher);
                *store.before_admission.lock().unwrap() = Some(Box::new(move || {
                    std::fs::write(path, b"changed after guarded builder").unwrap();
                    delivered.recv_timeout(Duration::from_secs(10)).unwrap();
                }));
            }
            "record" => {
                store
                    .records
                    .lock()
                    .unwrap()
                    .get_mut("fixture-app")
                    .unwrap()["authorizationPending"] = json!(true)
            }
            "revocation" => store.revoked.store(true, Ordering::Release),
            "storage" => store.fail_save.store(true, Ordering::Release),
            _ => unreachable!(),
        }
        let expected = store.read_record("fixture-app").unwrap().unwrap();
        assert!(
            !finalize_reconcile(&shared, &input, prepared).unwrap_or(false),
            "{race}"
        );
        drop(watcher);
        assert_eq!(
            store.read_record("fixture-app").unwrap().unwrap(),
            expected,
            "{race}"
        );
        assert!(store.write_order.lock().unwrap().is_empty(), "{race}");
        let apps = shared.apps().unwrap();
        let app = &apps["fixture-app"];
        assert!(same_snapshot(&app.current, &input.current));
        assert!(app.scheduler.needs_reconcile);
        assert_eq!(app.observation_event_epoch, 0);
        if race == "event" {
            assert!(app.event_epoch.load(Ordering::Acquire) > 0);
            assert!(matches!(receiver.try_recv(), Ok(Hint::Software(_))));
        }
    }
}

#[test]
fn event_after_commit_does_not_roll_back_a_newer_revocation() {
    let (_temporary, shared, store, clock, _receiver) = fixture();
    let _slots = ReconcileSlots::acquire(&shared, 1).unwrap();
    seed_existing_index(&shared, &store, &clock);
    let (input, prepared) = prepared_fixture(&shared, &clock);
    let competing = store.clone();
    let events = input.membership.clone();
    *store.after_commit.lock().unwrap() = Some(Box::new(move || {
        competing.revoked.store(true, Ordering::Release);
        competing
            .records
            .lock()
            .unwrap()
            .get_mut("fixture-app")
            .unwrap()["authorizationPending"] = json!(true);
        crate::increment_epoch(&events).unwrap();
    }));
    assert!(
        !finalize_reconcile(&shared, &input, prepared).unwrap(),
        "a newer event prohibits autosave"
    );
    let row = store.read_record("fixture-app").unwrap().unwrap();
    assert_eq!(row["authorizationPending"], true);
    assert_eq!(row["fileCount"], 1);
    assert_eq!(*store.write_order.lock().unwrap(), ["fixture-app"]);
    let apps = shared.apps().unwrap();
    assert!(apps["fixture-app"].scheduler.needs_reconcile);
    assert_eq!(apps["fixture-app"].observation_event_epoch, 0);
}

#[test]
fn guarded_identical_audit_keeps_the_arc_and_avoids_a_rewrite() {
    let (_temporary, shared, store, clock, _receiver) = fixture();
    let _slots = ReconcileSlots::acquire(&shared, 1).unwrap();
    seed_existing_index(&shared, &store, &clock);
    let (input, prepared) = prepared_fixture(&shared, &clock);
    assert!(finalize_reconcile(&shared, &input, prepared).unwrap());
    assert_eq!(store.write_order.lock().unwrap().len(), 1);
    shared
        .apps()
        .unwrap()
        .get_mut("fixture-app")
        .unwrap()
        .scheduler
        .require_reconcile();
    let (next, prepared) = prepared_fixture(&shared, &clock);
    assert!(finalize_reconcile(&shared, &next, prepared).unwrap());
    assert_eq!(store.write_order.lock().unwrap().len(), 1);
    assert!(same_snapshot(
        &shared.apps().unwrap()["fixture-app"].current,
        &input.current
    ));
}

#[test]
fn upload_reconcile_reuses_the_measured_index_identity() {
    let (_temporary, shared, _store, _clock, _receiver) = fixture();
    let mut apps = shared.apps().unwrap();
    let app = apps.get_mut("fixture-app").unwrap();
    shared
        .reconcile(app, scan::CaptureMode::tracking(false))
        .unwrap();
    let original = app.index_identity.clone();
    model::SNAPSHOT_IDENTITY_PASSES.set(0);
    bundle::INDEX_EMISSION_CALLS.set(0);
    shared
        .reconcile(app, scan::CaptureMode::tracking(false))
        .unwrap();
    assert_eq!(app.index_identity, original);
    assert_eq!(
        model::SNAPSHOT_IDENTITY_PASSES.get(),
        0,
        "an unchanged inventory reuses the signed index without reserializing it"
    );
    assert_eq!(bundle::INDEX_EMISSION_CALLS.get(), 0);
}

#[test]
fn upload_scope_cannot_label_an_older_snapshot_with_a_new_event_epoch() {
    let (_temporary, shared, store, clock, _receiver) = fixture();
    let _slots = ReconcileSlots::acquire(&shared, 1).unwrap();
    seed_existing_index(&shared, &store, &clock);
    store.writable.store(true, Ordering::Release);
    let mut apps = shared.apps().unwrap();
    let app = apps.get_mut("fixture-app").unwrap();
    app.record.provider_id = Some("synthetic-provider".into());
    app.scheduler.observed(true, false).unwrap();
    let events = app.event_epoch.clone();
    *store.on_issue.lock().unwrap() = Some(Box::new(move || {
        crate::increment_epoch(&events).unwrap();
    }));
    let error = shared
        .prepare_upload_mode(app, "synthetic-provider", None, false, true, None)
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<UploadPreparationFailure>(),
        Some(UploadPreparationFailure::SourceChanged)
    ));
    assert!(app.pending.is_none() && app.scheduler.flight.is_none());
    assert_eq!(app.observation_event_epoch, 0);
    assert_eq!(app.event_epoch.load(Ordering::Acquire), 1);
    assert!(store.write_order.lock().unwrap().is_empty());
}
