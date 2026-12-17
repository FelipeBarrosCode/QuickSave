// SPDX-License-Identifier: GPL-3.0-only
//! Native, explicitly authorized, read-only source tracking.
//!
//! Original QuickSave code. Watcher events are hints, never confirmation of a
//! cloud upload. The injected service owns all cloud writes and native consent.
#![forbid(unsafe_code)]

mod approval;
mod attribution;
mod bundle;
mod diagnostics;
mod metadata_index;
mod model;
mod native;
mod receipt;
mod scan;
mod scan_watch;
pub mod scheduler;
mod sidecar;
mod trackingresume;

pub use bundle::BundleMaterializationProgress;
pub use diagnostics::UploadPreparationFailure;
#[cfg(windows)]
pub use metadata_index::FreshWindowsMetadataIndex;
pub use metadata_index::{
    MetadataAdmissionView, MetadataIndexPreflight, MetadataIndexRevisionChanged,
    NativeMetadataIndex, NativeMetadataNode, NativeMetadataNodeKind, NativeMetadataNodePage,
    NativeNodeMetadata,
};
pub use model::{
    capture_storage_key, file_id, is_unassigned_source, ApprovedRoot, RootIdentity,
    TrackedSoftware, TrackingClock, TrackingPolicy,
};
use model::{
    validate_id, validate_name, ApprovedRoot as Root, Snapshot, MAX_FILES, MAX_PAGE, MAX_ROOTS,
    MAX_SELECTION, MAX_SOFTWARE,
};
pub use receipt::NativeCaptureReceipt;
use scheduler::Scheduler;
pub use trackingresume::NativeFrozenWork;

use anyhow::{anyhow, bail, ensure, Context, Result};

/// Denial-only marker supplied by a native store, not renderer input. A spent
/// explicit refresh can renew a pristine metadata-only enrollment after fully
/// revalidating its unchanged roots under the current native policy.
#[derive(Debug)]
pub struct DeferredLegacyAuthority;
impl std::fmt::Display for DeferredLegacyAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The prior local approval is deferred. Explicit credential import is required unless an unchanged, never-captured metadata scope can be reapproved.")
    }
}
impl std::error::Error for DeferredLegacyAuthority {}
/// A synchronous metadata projection raced a workspace write. Not a denial,
/// grant, or worker/publication retry; the caller must discard the whole DTO.
#[derive(Debug)]
pub struct TrackingProjectionChanged;
impl std::fmt::Display for TrackingProjectionChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("tracking metadata projection changed; discard this read")
    }
}
impl std::error::Error for TrackingProjectionChanged {}

/// Preserve Rust 1.89 support without the subsequently deprecated fetch_update.
/// Returns the previous value and never wraps an authority/uncertainty epoch.
fn increment_epoch(epoch: &AtomicU64) -> std::result::Result<u64, u64> {
    let mut previous = epoch.load(Ordering::Acquire);
    loop {
        let next = previous.checked_add(1).ok_or(previous)?;
        match epoch.compare_exchange_weak(previous, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(previous) => return Ok(previous),
            Err(current) => previous = current,
        }
    }
}
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{sync_channel, SyncSender},
        Arc, Mutex, MutexGuard, RwLock,
    },
    thread::JoinHandle,
    time::Instant,
};

fn check_native_manual_selection(record: &TrackedSoftware, files: Option<&[String]>) -> Result<()> {
    // A whole approved directory has an independent native storage namespace.
    // A leaf allowlist must never widen into a whole-directory snapshot.
    ensure!(
        files.is_some() || !record.full_scope_capture_blocked(),
        "This source requires an explicit file selection; its whole-root scope is not approved"
    );
    Ok(())
}

fn check_backup_available(
    app: &Runtime,
    provider: &str,
    full_scope: bool,
    replace_failed: Option<&str>,
) -> Result<()> {
    ensure!(app.pending.is_none(), UploadPreparationFailure::WorkPending);
    ensure!(
        app.record.pending_for(provider).is_none_or(|reference| {
            reference["scope"]["workId"].as_str() == replace_failed && replace_failed.is_some()
        }),
        UploadPreparationFailure::RetainedWork
    );
    ensure!(
        !full_scope
            || !app
                .record
                .auto_enrollment
                .as_ref()
                .is_some_and(bundle::AutoEnrollment::has_failed_roots),
        UploadPreparationFailure::UnresolvedRoots
    );
    Ok(())
}

struct HydrationRecord {
    ordinal: usize,
    value: Value,
    parsed: Result<TrackedSoftware>,
    tracking: Option<Result<bool>>,
    roots: Vec<Result<scan::PinnedRoot>>,
}

impl HydrationRecord {
    fn parse(ordinal: usize, value: Value) -> Self {
        let parsed = (|| -> Result<TrackedSoftware> {
            model::bounded_json(&value, 3 * 1024 * 1024)?;
            let record = <TrackedSoftware as serde::Deserialize>::deserialize(&value)?;
            record.validate()?;
            Ok(record)
        })();
        Self {
            ordinal,
            value,
            parsed,
            tracking: None,
            roots: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn policy_roots(&self) -> &[Root] {
        match (&self.parsed, &self.tracking) {
            (Ok(record), Some(Ok(true))) if !record.authorization_pending => &record.roots,
            _ => &[],
        }
    }
}

#[cfg(windows)]
const STARTUP_HYDRATION_WINDOW: usize = 8;

#[cfg(windows)]
fn batch_saved_tracking_grants(records: &mut [HydrationRecord], store: &dyn TrackingStore) {
    if !(2..=STARTUP_HYDRATION_WINDOW).contains(&records.len()) {
        return;
    }
    let scopes: Vec<_> = records
        .iter()
        .map(|item| {
            item.parsed
                .as_ref()
                .ok()
                .map(TrackedSoftware::tracking_scope)
        })
        .collect();
    let mut checks = Vec::with_capacity(3 * records.len());
    let mut spans = Vec::with_capacity(records.len());
    for (i, (item, scope)) in records.iter().zip(&scopes).enumerate() {
        let (Ok(record), Some(scope)) = (&item.parsed, scope) else {
            continue;
        };
        let enrollment = record
            .auto_enrollment
            .as_ref()
            .map(bundle::AutoEnrollment::grant_checks)
            .transpose();
        let Ok(enrollment) = enrollment else {
            // A local input error still needs the original ordered denial path.
            continue;
        };
        let start = checks.len();
        checks.push(tracking_grant_check(record, scope));
        checks.extend(enrollment.into_iter().flatten());
        spans.push((i, start..checks.len()));
    }
    if spans.len() < 2 {
        return;
    }
    let Ok(verified) = store.verify_grant_batch(&checks) else {
        return;
    };
    if verified.len() != checks.len() {
        return;
    }
    for (i, span) in spans {
        let item = &mut records[i];
        let record = item.parsed.as_ref().expect("batched record was parsed");
        item.tracking = Some(match (&record.auto_enrollment, &verified[span]) {
            (None, &[valid]) => Ok(valid),
            (Some(enrollment), &[valid, policy, discovery]) => {
                finish_enrolled_tracking_grants(record, enrollment, [valid, policy, discovery])
            }
            _ => unreachable!("each app supplies one or three grant checks"),
        });
    }
}

#[cfg(windows)]
fn preflight_saved_windows_records(
    records: &mut [HydrationRecord],
    shared: &Shared,
    timings: &diagnostics::StartupHydrationTimings,
    progress: &mut diagnostics::StartupHydrationProgress,
    total: usize,
) {
    use diagnostics::HydrationPhase;
    let first = records[0].ordinal + 1;
    let _hydration = timings.record_hydration.start();
    {
        let _timing = timings.grant.start();
        if let Some(item) = records.iter().find(|item| item.parsed.is_ok()) {
            progress.phase(HydrationPhase::TrackingGrants, item.ordinal + 1, total);
        }
        // Keep the point-in-time result confined to this tracking preflight.
        // Sidecar authority remains checked next to each app's file reads.
        batch_saved_tracking_grants(records, shared.store.as_ref());
        for item in &mut *records {
            if let (None, Ok(record)) = (&item.tracking, &item.parsed) {
                progress.phase(HydrationPhase::TrackingGrants, item.ordinal + 1, total);
                // A group error has no per-app attribution. Start with fresh
                // app-local verification, including its original typed errors.
                item.tracking = Some(shared.verify_tracking_record(record));
            }
        }
    }
    let roots: Vec<_> = records
        .iter()
        .flat_map(HydrationRecord::policy_roots)
        .collect();
    if roots.is_empty() {
        return;
    }
    progress.phase(HydrationPhase::RootPolicy, first, total);
    let _timing = timings.root_policy.start();
    let mut checked = scan::check_startup_root_policies(&roots, &shared.policy).into_iter();
    for item in records {
        let count = item.policy_roots().len();
        item.roots.extend(checked.by_ref().take(count));
    }
}

/// Authenticated persistence adapter. Implement with WorkspaceStore's native
/// vault HMAC device key and persistent revocation, NEVER a JSON boolean.
///
/// Mutation entry points on Tracker are backend-only, already-native-consented.
/// `issue_grant` must not be made available directly to an untrusted webview.
pub trait TrackingStore: Send + Sync + 'static {
    fn load_records(&self) -> Result<Vec<Value>>;
    fn save_record(&self, record: &Value) -> Result<()>;
    /// Return the committed native work row. The desktop transaction already
    /// produces this value while applying its destination merge.
    fn save_work_record(&self, record: &Value) -> Result<Value> {
        self.save_record(record)?;
        self.read_record(record["id"].as_str().context("missing work owner")?)?
            .context("native work record readback is missing")
    }
    /// Native boundary readback, never called per node/chunk. Stores can
    /// override this with one bounded state view instead of a whole list read.
    fn read_record(&self, software_id: &str) -> Result<Option<Value>> {
        let records = self.load_records()?;
        model::bounded_serialized(&records, 128 * 1024 * 1024)?;
        ensure!(
            records.len() <= MAX_SOFTWARE,
            "too many native tracking records"
        );
        Ok(records
            .into_iter()
            .find(|record| record["id"].as_str() == Some(software_id)))
    }
    /// Opt in only when the store can compare the durable record and check
    /// workspace authority under the lock that publishes the update.
    fn supports_guarded_reconcile(&self) -> bool {
        false
    }
    /// The builder may write already-staged immutable sidecars and request
    /// exact sidecar signatures through the supplied non-rotating signer. It
    /// must not reenter the store. `is_current` is a lock-free source fence to
    /// sample under the state lock before building and at durable admission.
    /// False means no record was published. No compensating write is allowed.
    fn commit_reconcile(
        &self,
        _expected: &Value,
        _is_current: &dyn Fn() -> bool,
        _build: &mut ReconcileRecordBuilder<'_>,
    ) -> Result<bool> {
        Ok(false)
    }
    /// Optional atomic issuance for a previously unenrolled software ID. `None`
    /// means unsupported without invoking the builder; an error is never a
    /// signal to rotate or reissue any live grant.
    #[cfg(windows)]
    fn issue_new_tracking_bundle_grants(
        &self,
        _tracking: &Value,
        _build: &mut ReconcileRecordBuilder<'_>,
    ) -> Result<Option<NewTrackingBundleGrants>> {
        Ok(None)
    }
    /// Guarded publication of an explicitly renewed metadata enrollment:
    /// Windows root reapproval/projection or macOS/Linux installation/runtime additions
    /// under a superseding policy. Recheck the old raw tracking grant and fresh
    /// enrollment authority under the publication lock. A declined admission
    /// must not revoke or rotate prior authority, or trigger fallback issuance.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn commit_metadata_reenrollment(
        &self,
        _expected: &Value,
        _replacement: &Value,
        _is_current: &dyn Fn() -> bool,
        _build: &mut ReconcileRecordBuilder<'_>,
    ) -> Result<Option<NewTrackingBundleGrants>> {
        Ok(None)
    }
    fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value>;
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool>;
    /// Verify up to 256 exact grants in order, returning one result per check.
    /// Errors discard the batch. Stores may override to share a fresh workspace
    /// read; these results are not a guard for subsequent publication.
    fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
        ensure!(checks.len() <= 256, "tracking grant batch exceeds limit");
        checks
            .iter()
            .map(|&(kind, scope, grant)| self.verify_grant(kind, scope, grant))
            .collect()
    }
    fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()>;
    fn provider_writable(&self, provider_id: &str) -> Result<bool>;
    /// Override with a metadata-only existence check to allow selecting an
    /// imported read-only/disconnected provider without granting writes.
    fn provider_known(&self, provider_id: &str) -> Result<bool> {
        self.provider_writable(provider_id)
    }
}

fn verify_exact_grant_batch<const N: usize>(
    store: &dyn TrackingStore,
    checks: [(&str, &Value, &Value); N],
) -> Result<[bool; N]> {
    store
        .verify_grant_batch(&checks)?
        .try_into()
        .map_err(|_| anyhow!("tracking store returned the wrong number of grant results"))
}

fn tracking_grant_check<'a>(
    record: &'a TrackedSoftware,
    scope: &'a Value,
) -> (&'static str, &'a Value, &'a Value) {
    ("tracking", scope, &record.tracking_grant)
}

fn finish_enrolled_tracking_grants(
    record: &TrackedSoftware,
    enrollment: &bundle::AutoEnrollment,
    [valid, policy_valid, discovery_valid]: [bool; 3],
) -> Result<bool> {
    if valid {
        enrollment.verify_record_bindings(record, [policy_valid, discovery_valid])?;
    }
    Ok(valid)
}

fn preserve_grant_batch_denial(
    error: anyhow::Error,
    verify_in_order: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    if error.is::<TrackingProjectionChanged>() {
        return Err(error);
    }
    // A batch error can hide an earlier refusal. Preserve ordered denials
    // (especially revocation before a deferred grant), never authorize on retry.
    if !verify_in_order()? {
        return Ok(false);
    }
    ensure!(
        !error.is::<DeferredLegacyAuthority>(),
        "deferred tracking authority could not be confirmed"
    );
    Err(error)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub struct NewTrackingBundleGrants {
    pub tracking_grant: Value,
    pub bundle_index_source: Value,
}

pub type ReconcileSidecarSigner<'a> = dyn Fn(&str, &Value) -> Result<Value> + 'a;
pub type ReconcileRecordBuilder<'a> = dyn FnMut(&ReconcileSidecarSigner<'_>) -> Result<Value> + 'a;
pub type Enqueue = Arc<dyn Fn(Value) -> Result<()> + Send + Sync>;
/// The native worker is owned by Tracker, not detached or tied to UI visibility.
pub type NativeTracker = Tracker;

pub struct Tracker {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

pub(crate) struct Shared {
    store: Arc<dyn TrackingStore>,
    enqueue: Enqueue,
    policy: TrackingPolicy,
    apps: Mutex<BTreeMap<String, Runtime>>,
    routes: RwLock<Vec<native::WatchRoute>>,
    wake: SyncSender<native::Hint>,
    stop: AtomicBool,
    reconfigure: AtomicBool,
    background: native::BackgroundAdmission,
    preparation: bundle::PreparationAdmission,
    #[cfg(test)]
    materialization_prepare_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    uncertainty_epoch: AtomicU64,
    index_entries: AtomicUsize,
    baseline_entries: AtomicUsize,
    index_path_bytes: AtomicUsize,
    baseline_path_bytes: AtomicUsize,
    frozen_indices: Mutex<metadata_index::FrozenIndices>,
    frozen_frames: Mutex<trackingresume::FrameQuota>,
    io: scan::IoCounters,
    instance_nonce: String,
    watch_reset_requested: AtomicU64,
    watch_reset_confirmed: AtomicU64,
    origin: Instant,
}

struct Runtime {
    // Runtime uncertainty is not consent revocation. Only an explicit scan may
    // clear it after checking current authority; polling must never resume work.
    authorization_paused: bool,
    record: TrackedSoftware,
    scheduler: Scheduler,
    baseline: Option<Arc<Snapshot>>,
    current: Option<Arc<Snapshot>>,
    pending: Option<Pending>,
    event_epoch: Arc<AtomicU64>,
    routed_events: Arc<native::RoutedEvents>,
    force_hash: bool,
    watch_ok: bool,
    index_identity: Option<String>,
    observation_event_epoch: u64,
    observation_uncertainty_epoch: u64,
    policy_pending: bool,
}

fn index_cursor(record: &TrackedSoftware, identity: &str) -> String {
    blake3::hash(format!("{}:{identity}", record.id).as_bytes())
        .to_hex()
        .to_string()
}

impl Runtime {
    fn indexed_identity(&self) -> Option<&str> {
        let source = self.record.bundle_index_source.as_ref()?;
        let identity = index_cursor(&self.record, &source.snapshot_identity);
        (self.index_identity.as_deref() == Some(identity.as_str()))
            .then_some(source.snapshot_identity.as_str())
    }

    fn has_autosave_event(&self, event: u64, uncertainty: u64) -> bool {
        self.record.autosave
            && self.watch_ok
            && self.scheduler.has_autosave_event(event, uncertainty)
    }
}

struct Pending {
    work_id: String,
    generation: u64,
    captured: Arc<Snapshot>,
    selected: BTreeSet<String>,
    full_scope: bool,
    event_epoch: u64,
    uncertainty_epoch: u64,
    scope: Value,
    receipt: Option<Arc<dyn NativeCaptureReceipt>>,
    receipt_evidence: Option<Value>,
    source_expected_manifest_auth: Option<Value>,
    awaiting_receipt: bool,
    frozen_metadata_identity: String,
    full_scope_proof: Option<Value>,
    source_pins: Vec<scan::PinnedRoot>,
    automatic: bool,
    deleted: Vec<String>,
    immutable_prepared_capture: bool,
    frozen_authorization: Value,
    frozen_baseline: Option<Arc<Snapshot>>,
    frozen_baseline_reference: Option<model::BaselineReference>,
    frozen_baseline_scope: Option<Value>,
    frozen_baseline_full_scope: bool,
    unknown_generation: u64,
    original_frame: Option<Arc<trackingresume::FrozenFrame>>,
    recovered: bool,
}

impl Pending {
    fn check_source_pins(&self, roots: &[model::ApprovedRoot]) -> Result<()> {
        ensure!(
            self.source_pins.len() == roots.len(),
            scan::AuthorityChanged
        );
        for (pin, root) in self.source_pins.iter().zip(roots) {
            pin.check_approved(root)?;
        }
        Ok(())
    }

    fn provider(&self) -> &str {
        self.scope["providerId"]
            .as_str()
            .expect("frozen destination")
    }

    fn matches_source(&self, record: &TrackedSoftware) -> bool {
        if self.automatic {
            self.scope == record.autosave_scope()
        } else {
            self.scope == record.backup_scope(Some(self.provider()))
        }
    }
}

/// Keeps the Watcher worker from reconciling or admitting autosave before a
/// startup metadata import has settled. Hints are still received and retained.
pub struct StartupAdmission(Arc<Shared>);

/// Display-only outcome of loading one previously approved local index.
pub enum RestoredIndex {
    Verified(Value),
    Unavailable { name: String, reason: &'static str },
}

impl Drop for StartupAdmission {
    fn drop(&mut self) {
        self.0.background.release(&self.0.wake);
    }
}

impl Tracker {
    pub fn open(
        store: Arc<dyn TrackingStore>,
        enqueue: Enqueue,
        policy: TrackingPolicy,
    ) -> Result<Self> {
        Self::open_impl(store, enqueue, policy, true)
    }

    pub fn open_suspended_with_verification_progress(
        store: Arc<dyn TrackingStore>,
        enqueue: Enqueue,
        policy: TrackingPolicy,
        progress: &dyn Fn(usize, usize),
        on_index: &mut dyn FnMut(&Arc<Self>, &str, RestoredIndex),
    ) -> Result<(Arc<Self>, StartupAdmission)> {
        let tracker = Self::open_hydrated(store, enqueue, policy, true, true, progress, on_index)?;
        let guard = StartupAdmission(tracker.shared.clone());
        Ok((tracker, guard))
    }

    fn open_impl(
        store: Arc<dyn TrackingStore>,
        enqueue: Enqueue,
        policy: TrackingPolicy,
        start_worker: bool,
    ) -> Result<Self> {
        let tracker = Self::open_hydrated(
            store,
            enqueue,
            policy,
            start_worker,
            false,
            &|_, _| {},
            &mut |_, _, _| {},
        )?;
        Arc::into_inner(tracker).context("unexpected escaped Tracker during initialization")
    }

    fn open_hydrated(
        store: Arc<dyn TrackingStore>,
        enqueue: Enqueue,
        policy: TrackingPolicy,
        start_worker: bool,
        suspend_worker: bool,
        progress: &dyn Fn(usize, usize),
        on_index: &mut dyn FnMut(&Arc<Self>, &str, RestoredIndex),
    ) -> Result<Arc<Self>> {
        ensure!(
            cfg!(any(target_os = "macos", target_os = "linux", windows)),
            "automatic tracking needs an implemented native root-anchor/required-metadata adapter for this platform"
        );
        #[cfg(windows)]
        let mut startup_progress = suspend_worker.then(diagnostics::StartupHydrationProgress::new);
        #[cfg(windows)]
        if let Some(progress) = &mut startup_progress {
            progress.phase(diagnostics::HydrationPhase::RecordLoad, 0, 0);
        }
        policy.validate()?;
        quicksave_platform::ensure_private_directory(&policy.data_dir)?;
        quicksave_platform::ensure_private_directory(&policy.baseline_dir())?;
        quicksave_platform::ensure_private_directory(&policy.bundle_dir())?;
        #[cfg(windows)]
        let startup_timings = suspend_worker.then(diagnostics::StartupHydrationTimings::default);
        #[cfg(windows)]
        let load_timing = startup_timings.as_ref().map(|t| t.record_load.start());
        let records = store.load_records()?;
        model::bounded_serialized(&records, 128 * 1024 * 1024)?;
        ensure!(
            records.len() <= MAX_SOFTWARE,
            "too many tracked software records"
        );
        #[cfg(windows)]
        drop(load_timing);
        let (wake, receiver) = sync_channel(native::QUEUE_CAPACITY);
        let shared = Arc::new(Shared {
            store: store.clone(),
            enqueue,
            policy: policy.clone(),
            apps: Mutex::new(BTreeMap::new()),
            routes: RwLock::new(Vec::new()),
            wake,
            stop: AtomicBool::new(false),
            reconfigure: AtomicBool::new(true),
            background: if suspend_worker {
                native::BackgroundAdmission::suspended()
            } else {
                native::BackgroundAdmission::default()
            },
            preparation: bundle::PreparationAdmission::default(),
            #[cfg(test)]
            materialization_prepare_hook: Mutex::new(None),
            uncertainty_epoch: AtomicU64::new(0),
            index_entries: AtomicUsize::new(0),
            baseline_entries: AtomicUsize::new(0),
            index_path_bytes: AtomicUsize::new(0),
            baseline_path_bytes: AtomicUsize::new(0),
            frozen_indices: Mutex::new(metadata_index::FrozenIndices::default()),
            frozen_frames: Mutex::new(trackingresume::FrameQuota::default()),
            io: scan::IoCounters::default(),
            instance_nonce: uuid::Uuid::new_v4().to_string(),
            watch_reset_requested: AtomicU64::new(0),
            watch_reset_confirmed: AtomicU64::new(0),
            origin: Instant::now(),
        });
        let tracker = Arc::new(Self {
            shared: shared.clone(),
            worker: Mutex::new(None),
        });
        let hydrated: Result<()> = (|| {
            let mut baseline_entries = 0_usize;
            let mut index_entries = 0_usize;
            let mut baseline_path_bytes = 0_usize;
            let mut index_path_bytes = 0_usize;
            let mut frame_quota = trackingresume::FrameQuota::default();
            let total = records.len();
            progress(0, total);
            let mut records = records.into_iter().enumerate();
            let mut prepared = VecDeque::new();
            loop {
                if prepared.is_empty() {
                    let Some((ordinal, value)) = records.next() else {
                        break;
                    };
                    prepared.push_back(HydrationRecord::parse(ordinal, value));
                    #[cfg(windows)]
                    if let (Some(timings), Some(progress)) =
                        (&startup_timings, &mut startup_progress)
                    {
                        // Deliver the first app without waiting for another. Later
                        // groups share tracking reads and protected-directory proofs.
                        if ordinal != 0 {
                            prepared.extend(
                                records
                                    .by_ref()
                                    .take(STARTUP_HYDRATION_WINDOW - 1)
                                    .map(|(i, value)| HydrationRecord::parse(i, value)),
                            );
                        }
                        preflight_saved_windows_records(
                            prepared.make_contiguous(),
                            &shared,
                            timings,
                            progress,
                            total,
                        );
                    }
                }
                let HydrationRecord {
                    ordinal: i,
                    value,
                    parsed,
                    tracking,
                    roots,
                } = prepared.pop_front().expect("hydration record is prepared");
                let mut root_checks = roots.into_iter();
                #[cfg(windows)]
                let record_timing = startup_timings.as_ref().map(|t| t.record_hydration.start());
                // Timings include grants, root checks, and signed sidecar loading,
                // but not the optional source registration handoff.
                let restore_timing =
                    diagnostics::StageTimer::new("tracking_saved_index_restore", 0, 0);
                let mut record = match parsed {
                    Ok(record) => record,
                    Err(_) if suspend_worker => {
                        let id = value["id"].as_str().unwrap_or_default();
                        let name = value["name"]
                            .as_str()
                            .filter(|name| model::validate_name(name).is_ok())
                            .unwrap_or("Stored application")
                            .to_owned();
                        drop(restore_timing);
                        #[cfg(windows)]
                        drop(record_timing);
                        progress(i + 1, total);
                        on_index(
                            &tracker,
                            id,
                            RestoredIndex::Unavailable {
                                name,
                                reason:
                                    "The saved application record is invalid and was not opened.",
                            },
                        );
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                for reference in record.pending_references() {
                    if trackingresume::verify_reference(store.as_ref(), reference).is_ok() {
                        frame_quota.install(&record.id, reference)?;
                    }
                }
                let mut scheduler = Scheduler::new(
                    record.dirty_generation,
                    record.last_confirmed_uploaded_generation,
                    0,
                )?;
                let root_count = record.roots.len();
                let tracking_grant_timing =
                    diagnostics::StageTimer::new("tracking_saved_tracking_grant", root_count, 0);
                #[cfg(windows)]
                let grant_timing = startup_timings.as_ref().map(|t| t.grant.start());
                let tracking_check =
                    tracking.unwrap_or_else(|| shared.verify_tracking_record(&record));
                #[cfg(windows)]
                drop(grant_timing);
                let (grant_outcome, grant_issue) = match &tracking_check {
                    Ok(true) => ("verified", None),
                    Ok(false) => ("tracking_denied", Some("Tracking approval is invalid or revoked; approve these roots again.")),
                    Err(error) if error.is::<bundle::EnrollmentGrantDenied>() => (
                        "enrollment_denied",
                        Some("The saved discovery or tracking policy approval is no longer valid. Refresh app tracking with native approval."),
                    ),
                    Err(error) if error.is::<DeferredLegacyAuthority>() => (
                        "legacy_authority_deferred",
                        Some("Saved tracking authority needs explicit verification before it can be reused."),
                    ),
                    Err(_) => ("verifier_error", Some("Tracking approval could not be verified. Existing records are retained.")),
                };
                tracking_grant_timing.outcome(grant_outcome);
                drop(tracking_grant_timing);
                let mut saved_issue = grant_issue;
                let was_authorization_pending = record.authorization_pending;
                if was_authorization_pending {
                    restore_timing.outcome("authorization_already_paused");
                    saved_issue = Some("Saved tracking authorization was already paused. Refresh app tracking with native approval to reconcile it.");
                }
                let mut authorization_paused =
                    record.authorization_pending || tracking_check.is_err();
                let tracking_valid = matches!(tracking_check, Ok(true));
                // A paused startup skips the root audit. Run it on the
                // approved reconciliation before reading the live tree.
                let mut policy_pending = authorization_paused;
                if record.pending_references().next().is_some() {
                    record.unknown_generation = record
                        .unknown_generation
                        .checked_add(1)
                        .context("native restart unknown generation exhausted")?;
                    scheduler.hint(0)?;
                }
                let baseline = if tracking_valid && !authorization_paused {
                    let root_timing = diagnostics::StageTimer::new(
                        "tracking_saved_index_root_proof",
                        root_count,
                        0,
                    );
                    #[cfg(windows)]
                    let policy_timing = startup_timings.as_ref().map(|t| t.root_policy.start());
                    for root in &record.roots {
                        let check = match root_checks.next() {
                            Some(checked) => checked.and_then(|pinned| pinned.check()),
                            None => scan::PinnedRoot::open(root).and_then(|pinned| {
                                scan::check_policy(
                                    &root.path,
                                    &policy,
                                    root.allowed_files.is_some(),
                                )?;
                                pinned.check()
                            }),
                        };
                        if let Err(error) = check {
                            policy_pending = true;
                            scheduler.failed(0);
                            if error.downcast_ref::<scan::AuthorityChanged>().is_some() {
                                scheduler.revoke();
                                record.autosave = false;
                                record.error = Some(
                                    "Approved root identity changed; approve the roots again."
                                        .into(),
                                );
                            } else {
                                record.error = Some("An approved root is unavailable or excluded; reconciliation will retry.".into());
                            }
                        }
                    }
                    #[cfg(windows)]
                    drop(policy_timing);
                    drop(root_timing);
                    #[cfg(windows)]
                    let _baseline_timing = startup_timings.as_ref().map(|t| t.baseline.start());
                    #[cfg(windows)]
                    if let (Some(progress), true) =
                        (&mut startup_progress, record.baseline.is_some())
                    {
                        progress.phase(diagnostics::HydrationPhase::Baseline, i + 1, total);
                    }
                    match scan::load_baseline(&record, store.as_ref(), &policy) {
                        Ok(baseline) => baseline.map(Arc::new),
                        Err(_) => {
                            // Fail closed: missing/corrupt baseline is not a clean source.
                            restore_timing.outcome("baseline_verification_failed");
                            saved_issue = Some("The confirmed baseline could not be verified. Explicit reconciliation is required.");
                            authorization_paused = true;
                            scheduler.revoke();
                            record.error = Some(
                                "Confirmed baseline is unavailable; reconciliation is required."
                                    .into(),
                            );
                            None
                        }
                    }
                } else {
                    scheduler.revoke();
                    if authorization_paused {
                        record.error = Some("Native approval is temporarily unavailable; explicit verification and reconciliation are required.".into());
                    } else {
                        record.autosave = false;
                        record.error = Some(
                            "Tracking approval is invalid or revoked; approve these roots again."
                                .into(),
                        );
                    }
                    None
                };
                if record.autosave {
                    let timing = diagnostics::StageTimer::new(
                        "tracking_saved_autosave_grant",
                        root_count,
                        0,
                    );
                    #[cfg(windows)]
                    let grant_timing = startup_timings.as_ref().map(|t| t.grant.start());
                    let check = record.autosave_grant.as_ref().map_or(Ok(false), |grant| {
                        store.verify_grant("autosave", &record.autosave_scope(), grant)
                    });
                    #[cfg(windows)]
                    drop(grant_timing);
                    drop(timing);
                    match check {
                        Ok(true) => {}
                        Ok(false) => {
                            record.autosave = false;
                            record.autosave_grant = None;
                            record.error = Some("Autosave approval is invalid or revoked.".into());
                        }
                        Err(_) => {
                            restore_timing.outcome("autosave_verifier_error");
                            saved_issue.get_or_insert("An existing Autosave approval could not be verified. Explicit reconciliation is required.");
                            authorization_paused = true;
                            scheduler.revoke();
                            record.error = Some("Native approval is temporarily unavailable; explicit verification and reconciliation are required.".into());
                        }
                    }
                }
                record.dirty = true;
                record.status = if scheduler.paused {
                    "error"
                } else {
                    "checking"
                }
                .into();
                baseline_entries = baseline_entries
                    .checked_add(baseline.as_ref().map_or(0, |s| s.nodes.len()))
                    .context("baseline entry count overflow")?;
                ensure!(
                    baseline_entries <= MAX_FILES,
                    "workspace baselines exceed the global entry bound"
                );
                baseline_path_bytes = baseline_path_bytes
                    .checked_add(
                        baseline
                            .as_ref()
                            .map(|s| s.path_bytes())
                            .transpose()?
                            .unwrap_or(0),
                    )
                    .context("workspace baseline path count overflow")?;
                ensure!(
                    baseline_path_bytes <= model::MAX_PATH_BYTES,
                    "workspace baseline path memory exceeds bounded limit"
                );
                // An unavailable historical proof quarantines the entire current
                // index, even if the tracking grant itself is presently valid.
                // Only explicit recovery may reload retained private references.
                let current = if tracking_valid && !authorization_paused {
                    #[cfg(windows)]
                    let _sidecar_timing = startup_timings.as_ref().map(|t| t.sidecar.start());
                    #[cfg(windows)]
                    if let (Some(progress), true) =
                        (&mut startup_progress, record.bundle_index_source.is_some())
                    {
                        progress.phase(diagnostics::HydrationPhase::SavedIndex, i + 1, total);
                    }
                    match bundle::load_index(&record, store.as_ref(), &policy, baseline.as_ref()) {
                        Ok(snapshot) => snapshot,
                        Err(_) => {
                            restore_timing.outcome("sidecar_verification_failed");
                            saved_issue = Some("The saved bundle index could not be verified. Explicit reconciliation is required.");
                            authorization_paused = true;
                            scheduler.revoke();
                            record.error = Some("Authenticated bundle index is unavailable; native reconciliation is required.".into());
                            None
                        }
                    }
                } else {
                    None
                };
                if current.is_none() && !authorization_paused {
                    record.tracked = false;
                }
                if let Some(source) = current.as_ref().and(record.bundle_index_source.as_ref()) {
                    record.file_count = Some(source.file_count);
                    record.logical_bytes = Some(source.logical_bytes);
                }
                index_entries = index_entries
                    .checked_add(current.as_ref().map_or(0, |s| s.nodes.len()))
                    .context("workspace bundle index count overflow")?;
                ensure!(
                    index_entries <= MAX_FILES,
                    "workspace indexes exceed the global entry bound"
                );
                index_path_bytes = index_path_bytes
                    .checked_add(
                        current
                            .as_ref()
                            .map(|s| s.path_bytes())
                            .transpose()?
                            .unwrap_or(0),
                    )
                    .context("workspace index path count overflow")?;
                ensure!(
                    index_path_bytes <= model::MAX_PATH_BYTES,
                    "workspace index path memory exceeds bounded limit"
                );
                // load_index has already compared the actual snapshot identity to this reference.
                let index_identity = current
                    .as_ref()
                    .and(record.bundle_index_source.as_ref())
                    .map(|source| {
                        blake3::hash(
                            format!("{}:{}", record.id, source.snapshot_identity).as_bytes(),
                        )
                        .to_hex()
                        .to_string()
                    });
                let id = record.id.clone();
                if authorization_paused && !record.authorization_pending {
                    record.unknown_generation = record
                        .unknown_generation
                        .checked_add(1)
                        .context("native authorization gap generation exhausted")?;
                }
                record.authorization_pending = authorization_paused;
                if authorization_paused {
                    scheduler.revoke();
                    // Failure to persist cannot unpause this running instance.
                    // Source operations remain denied; a later explicit retry
                    // must durably clear the denial latch before work can proceed.
                    if (!was_authorization_pending || record.pending_references().next().is_some())
                        && store.save_record(&serde_json::to_value(&record)?).is_err()
                    {
                        restore_timing.outcome("authorization_pause_not_persisted");
                    }
                }
                if record.pending_references().next().is_some() && tracking_valid {
                    // A restart cannot reuse the original zero-valued event/unknown
                    // partition. Persist the checked unknown transition before any
                    // native source recovery admission/readback.
                    record.dirty_generation = scheduler.dirty_generation;
                    store.save_record(&serde_json::to_value(&record)?)?;
                }
                let runtime = Runtime {
                    authorization_paused,
                    record,
                    scheduler,
                    baseline,
                    current,
                    pending: None,
                    event_epoch: Arc::new(AtomicU64::new(0)),
                    routed_events: Arc::default(),
                    force_hash: true,
                    watch_ok: false,
                    index_identity,
                    observation_event_epoch: 0,
                    observation_uncertainty_epoch: 0,
                    policy_pending,
                };
                let eligible = !runtime.authorization_paused
                    && !runtime.policy_pending
                    && !runtime.scheduler.paused
                    && runtime.record.tracked
                    && runtime.current.is_some();
                let outcome = suspend_worker.then(|| {
                    if eligible {
                        let mut row = runtime.record.sanitized();
                        shared.project_refresh_recommendation(&runtime, &mut row);
                        RestoredIndex::Verified(row)
                    } else {
                        let reason = if runtime.policy_pending && grant_issue.is_none() {
                            "An approved application root is unavailable, changed, or excluded."
                        } else {
                            saved_issue.unwrap_or("No authenticated local index was available.")
                        };
                        RestoredIndex::Unavailable {
                            name: runtime.record.name.clone(),
                            reason,
                        }
                    }
                });
                {
                    let mut apps = shared.apps()?;
                    ensure!(!apps.contains_key(&id), "duplicate tracked software ID");
                    apps.insert(id.clone(), runtime);
                }
                shared.index_entries.store(index_entries, Ordering::Release);
                shared
                    .baseline_entries
                    .store(baseline_entries, Ordering::Release);
                shared
                    .index_path_bytes
                    .store(index_path_bytes, Ordering::Release);
                shared
                    .baseline_path_bytes
                    .store(baseline_path_bytes, Ordering::Release);
                drop(restore_timing);
                #[cfg(windows)]
                drop(record_timing);
                progress(i + 1, total);
                if let Some(outcome) = outcome {
                    on_index(&tracker, &id, outcome);
                }
            }
            *shared
                .frozen_frames
                .lock()
                .map_err(|_| anyhow!("Tracker frame quota lock failed"))? = frame_quota;
            if start_worker {
                *tracker
                    .worker
                    .lock()
                    .map_err(|_| anyhow!("Tracker worker lock failed"))? =
                    Some(native::start(shared.clone(), receiver)?);
            }
            Ok(())
        })();
        if hydrated.is_err() {
            // A source owner may retain this Tracker after an early metadata
            // commit. Never expose a partially initialized tracker as live.
            shared.stop.store(true, Ordering::Release);
        }
        hydrated?;
        Ok(tracker)
    }

    pub fn software(&self) -> Result<Vec<Value>> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        self.project_software(&mut apps)
    }

    /// A dashboard read can fall back to explicitly unverified display rows
    /// instead of waiting for the background worker to release the app map.
    pub fn try_software(&self) -> Result<Option<Vec<Value>>> {
        self.shared.check_running()?;
        let mut apps = match self.shared.apps.try_lock() {
            Ok(apps) => apps,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => bail!("Native app ownership lock failed"),
        };
        self.project_software(&mut apps).map(Some)
    }

    fn project_software(&self, apps: &mut BTreeMap<String, Runtime>) -> Result<Vec<Value>> {
        let mut values = Vec::with_capacity(apps.len());
        for app in apps.values_mut() {
            if self.shared.validate_tracking_for_projection(app).is_ok() {
                let _ = self.shared.validate_autosave(app);
            }
            sync_record(app);
            let mut value = app.record.sanitized();
            self.shared.project_refresh_recommendation(app, &mut value);
            if value["status"] == "checking"
                && self.shared.uncertainty_epoch.load(Ordering::Acquire)
                    != app.observation_uncertainty_epoch
                && app.event_epoch.load(Ordering::Acquire) == app.observation_event_epoch
            {
                value["status"] = json!("error");
                value["error"] = json!(
                    "File watcher coverage was interrupted; explicit reconciliation is required."
                );
            }
            if app.record.tracked
                && !app.authorization_paused
                && !app.scheduler.paused
                && !app.policy_pending
                && app.current.is_some()
                && app.record.bundle_index_source.is_some()
            {
                value["localIndexReady"] = json!(true);
                value["manualUploadReady"] = json!(app.pending.is_none());
                value["attribution"] = json!(if app.record.source_identity.is_some() {
                    "software"
                } else {
                    "unassigned"
                });
            }
            value["metadataStale"] = json!(app.authorization_paused || app.scheduler.paused);
            value["authorizationPending"] = json!(app.authorization_paused);
            if app.authorization_paused || (cfg!(windows) && app.policy_pending) {
                // Retain display-only inventory provenance while withholding
                // all current filesystem and upload authority.
                value["verificationPending"] = json!(true);
                value["previouslyIndexed"] =
                    json!(app.current.is_some() || app.record.bundle_index_source.is_some());
                value["tracked"] = json!(false);
                value["fileCount"] = Value::Null;
                value["logicalBytes"] = Value::Null;
                value["roots"] = json!([]);
                value["bundle"] = Value::Null;
            }
            values.push(value);
        }
        Ok(values)
    }

    /// Caller must have obtained native confirmation for these exact paths.
    pub fn approve_software(&self, input: &Value) -> Result<Value> {
        self.approve_software_impl(input, None, None)
    }

    fn approve_software_impl(
        &self,
        input: &Value,
        expected_previous_scope: Option<&Value>,
        prepared: Option<&approval::PreparedPaths>,
    ) -> Result<Value> {
        self.shared.check_running()?;
        model::bounded_json(input, 16 * 1024 * 1024)?;
        let owned_prepared = if prepared.is_none() {
            approval::PreparedPaths::from_input(input)?
        } else {
            None
        };
        let prepared = prepared.or(owned_prepared.as_ref());
        let name = input
            .get("name")
            .and_then(Value::as_str)
            .context("software name is required")?;
        validate_name(name)?;
        let app_id = optional_string(input, "appId")?;
        let provider_id = optional_string(input, "providerId")?;
        if let Some(provider) = &provider_id {
            validate_id(provider)?;
            ensure!(
                self.shared.store.provider_known(provider)?,
                "provider is unknown or unavailable for selection"
            );
        }
        if let Some(app_id) = &app_id {
            validate_id(app_id)?;
        }
        let roots_input = input
            .get("roots")
            .and_then(Value::as_array)
            .context("approved roots are required")?;
        ensure!(
            !roots_input.is_empty() && roots_input.len() <= MAX_ROOTS,
            "invalid root count"
        );
        let supplied_id = input
            .get("softwareId")
            .or_else(|| input.get("id"))
            .and_then(Value::as_str);
        if let Some(id) = supplied_id {
            validate_id(id)?;
        }
        let id = supplied_id
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let mut apps = self.shared.apps()?;
        if let Some(expected) = expected_previous_scope {
            ensure!(
                apps.get(&id)
                    .is_some_and(|old| &old.record.autosave_scope() == expected),
                "software authority changed while approving selected files"
            );
        }
        ensure!(
            apps.contains_key(&id) || apps.len() < MAX_SOFTWARE,
            "software limit reached"
        );
        if let Some(old) = apps.get(&id) {
            ensure!(
                old.pending.is_none(),
                "finish/cancel the active upload before changing roots"
            );
        }
        let old_roots = apps
            .get(&id)
            .map(|old| old.record.roots.as_slice())
            .unwrap_or(&[]);
        let retained_roots = if let Some(old) = apps.get(&id) {
            if self.shared.store.verify_grant(
                "tracking",
                &old.record.tracking_scope(),
                &old.record.tracking_grant,
            )? {
                old_roots
            } else {
                &[]
            }
        } else {
            &[]
        };
        let mut roots = Vec::with_capacity(roots_input.len());
        let mut identities = BTreeSet::new();
        for value in roots_input {
            let path = value
                .get("path")
                .and_then(Value::as_str)
                .context("root path is required")?;
            let path = PathBuf::from(path);
            let identity = scan::approve_root_identity(
                &path,
                &self.shared.policy,
                value.get("allowedFiles").is_some(),
            )?;
            ensure!(
                identities.insert((identity.device, identity.file_id)),
                "duplicate/aliased approved roots"
            );
            let role = value
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("manual")
                .to_owned();
            // add_files supplies an internal validated allowlist; this API also
            // accepts it for exact native-consented parent-directory scopes.
            let allowed_files = if let Some(leaves) = value.get("allowedFiles") {
                let leaves = leaves.as_array().context("allowedFiles must be an array")?;
                ensure!(
                    !leaves.is_empty() && leaves.len() <= 4096,
                    "invalid leaf count"
                );
                let mut set = BTreeSet::new();
                for leaf in leaves {
                    let leaf = leaf.as_str().context("invalid manual file leaf")?;
                    ensure!(set.insert(leaf.to_owned()), "duplicate manual file leaf");
                }
                Some(set)
            } else {
                None
            };
            let same = old_roots
                .iter()
                .find(|r| r.path == path && r.identity == identity);
            let root_id = if let Some(requested) = value.get("id").and_then(Value::as_str) {
                validate_id(requested)?;
                ensure!(
                    same.is_some_and(|root| root.id == requested),
                    "an existing root ID cannot be rebound to another native root"
                );
                requested.to_owned()
            } else {
                same.map(|r| r.id.clone())
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
            };
            let root = Root {
                id: root_id,
                path,
                role,
                identity,
                allowed_files,
                source: value.get("source").cloned(),
            };
            root.validate()?;
            if let Some(leaves) = &root.allowed_files {
                let pinned = scan::PinnedRoot::open(&root)?;
                for leaf in leaves {
                    // Approval of an individual file cannot silently become
                    // approval of a nonexistent name or a directory.
                    pinned.safe.file_metadata(leaf)?;
                }
                pinned.check()?;
            }
            roots.push(root);
        }
        if let Some(prepared) = prepared {
            // Compare our freshly pinned native IDs/file stamps to the handles
            // the parent pinned AFTER consent, before any grant/state mutation.
            prepared.roots(&roots, retained_roots)?;
            prepared.verify()?;
        }
        let old = apps.get(&id);
        let dirty_generation = old
            .map(|r| r.scheduler.dirty_generation)
            .unwrap_or(0)
            .checked_add(1)
            .context("generation exhausted")?;
        let confirmed = old
            .map(|r| r.scheduler.last_confirmed_uploaded_generation)
            .unwrap_or(0);
        let mut record = TrackedSoftware {
            authorization_pending: false,
            id: id.clone(),
            app_id,
            source_identity: input
                .get("sourceIdentity")
                .filter(|value| !value.is_null())
                .cloned(),
            name: name.to_owned(),
            tracked: false,
            provider_id,
            autosave: false,
            dirty: true,
            status: "checking".into(),
            last_saved_at: None,
            file_count: None,
            logical_bytes: None,
            error: None,
            roots,
            dirty_generation,
            unknown_generation: old.map_or(0, |old| old.record.unknown_generation),
            last_confirmed_uploaded_generation: confirmed,
            tracking_grant: Value::Null,
            autosave_grant: None,
            baseline: None,
            baseline_full_scope: false,
            bundle_index_source: None,
            previous_bundle_manifest: old.and_then(|old| {
                old.record
                    .bundle_index_source
                    .as_ref()
                    .map(|source| source.certificate(&old.record))
            }),
            auto_enrollment: None,
            app_running: old.and_then(|old| old.record.app_running),
            capture_receipt: None,
            pending_work: None,
            backup_destinations: old
                .map(|old| old.record.backup_destinations.clone())
                .unwrap_or_default(),
        };
        record.validate()?;
        if let Some(old) = old {
            if old.record.autosave_grant.is_some() {
                self.shared
                    .store
                    .revoke_grant("autosave", &old.record.autosave_scope())?;
            }
            self.shared
                .store
                .revoke_grant("tracking", &old.record.tracking_scope())?;
        }
        if let Some(prepared) = prepared {
            prepared.verify()?;
        }
        record.tracking_grant = self
            .shared
            .store
            .issue_grant("tracking", &record.tracking_scope())?;
        ensure!(
            self.shared.store.verify_grant(
                "tracking",
                &record.tracking_scope(),
                &record.tracking_grant
            )?,
            "store did not issue a verifiable native tracking grant"
        );
        if let Some(prepared) = prepared {
            prepared.verify()?;
        }
        self.shared
            .store
            .save_record(&serde_json::to_value(&record)?)?;
        let result = record.sanitized();
        let runtime = Runtime {
            authorization_paused: false,
            scheduler: Scheduler::new(dirty_generation, confirmed, self.shared.now())?,
            record,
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
        if let Some(previous) = apps.insert(id, runtime) {
            self.shared.index_path_bytes.fetch_sub(
                previous
                    .current
                    .as_ref()
                    .map(|s| s.path_bytes())
                    .transpose()?
                    .unwrap_or(0),
                Ordering::AcqRel,
            );
            self.shared.baseline_path_bytes.fetch_sub(
                previous
                    .baseline
                    .as_ref()
                    .map(|s| s.path_bytes())
                    .transpose()?
                    .unwrap_or(0),
                Ordering::AcqRel,
            );
            self.shared.index_entries.fetch_sub(
                previous.current.as_ref().map_or(0, |s| s.nodes.len()),
                Ordering::AcqRel,
            );
            self.shared.baseline_entries.fetch_sub(
                previous.baseline.as_ref().map_or(0, |s| s.nodes.len()),
                Ordering::AcqRel,
            );
        }
        self.shared.reconfigure.store(true, Ordering::Release);
        self.shared.wake();
        Ok(result)
    }

    /// Pin parent directories but never grant their other children.
    pub fn add_files(&self, input: &Value) -> Result<Value> {
        self.shared.check_running()?;
        model::bounded_json(input, 16 * 1024 * 1024)?;
        let prepared = approval::PreparedPaths::from_input(input)?;
        let paths = input
            .get("paths")
            .and_then(Value::as_array)
            .context("file paths are required")?;
        ensure!(
            !paths.is_empty() && paths.len() <= 4096,
            "invalid manual file count"
        );
        let mut grouped: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
        let mut requested = BTreeSet::new();
        for path in paths {
            let path = Path::new(path.as_str().context("invalid manual file path")?);
            model::validate_absolute(path)?;
            ensure!(
                requested.insert(path.to_owned()),
                "duplicate selected file path"
            );
            let parent = path.parent().context("file has no parent")?;
            let leaf = path
                .file_name()
                .and_then(|s| s.to_str())
                .context("file leaf is not UTF-8")?;
            model::validate_relative(leaf)?;
            ensure!(
                !model::is_secret_component(leaf),
                "key material is excluded"
            );
            ensure!(
                grouped
                    .entry(parent.to_owned())
                    .or_default()
                    .insert(leaf.to_owned()),
                "duplicate manual file"
            );
        }
        ensure!(
            grouped.len() <= MAX_ROOTS,
            "too many manual parent directories"
        );
        // An existing software's non-manual roots and manual selections are
        // preserved exactly; new siblings are included only by this consent.
        let mut roots = Vec::new();
        let software_id = input
            .get("softwareId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let mut app_id = json!(format!(
            "quicksave.manual.{}",
            blake3::hash(software_id.as_bytes()).to_hex(),
        ));
        let mut expected_previous_scope = None;
        let mut source_identity = Value::Null;
        let mut name = input
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Selected files")
            .to_owned();
        let mut provider = input.get("providerId").cloned().unwrap_or(Value::Null);
        if let Some(id) = input.get("softwareId").and_then(Value::as_str) {
            let mut apps = self.shared.apps()?;
            let old = apps.get_mut(id).context("unknown tracked software")?;
            self.shared.validate_tracking(old)?;
            ensure!(
                !old.scheduler.paused,
                "previous tracking approval is invalid or revoked"
            );
            expected_previous_scope = Some(old.record.autosave_scope());
            source_identity = json!(old.record.source_identity);
            if old.record.app_id.is_some() {
                app_id = json!(old.record.app_id);
            }
            if let Some(prepared) = &prepared {
                prepared.files(&requested, &old.record.roots)?;
            }
            name = input
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&old.record.name)
                .to_owned();
            if provider.is_null() {
                provider = json!(old.record.provider_id);
            }
            for old_root in &old.record.roots {
                if let Some(leaves) = &old_root.allowed_files {
                    grouped
                        .entry(old_root.path.clone())
                        .or_default()
                        .extend(leaves.iter().cloned());
                } else {
                    roots.push(json!({
                        "id": old_root.id, "path": old_root.path, "role": old_root.role,
                        "source": old_root.source
                    }));
                }
            }
        } else if let Some(prepared) = &prepared {
            prepared.files(&requested, &[])?;
        }
        for (path, leaves) in grouped {
            roots.push(json!({"path": path, "role": "manual", "allowedFiles": leaves}));
        }
        let mut request = json!({
            "softwareId": software_id, "name": name,
            "providerId": provider, "roots": roots, "appId": app_id,
            "sourceIdentity": source_identity,
        });
        if let Some(proofs) = input.get("_approvedPaths") {
            // Preserve the original parent proofs through the internal root
            // approval; never manufacture directory consent from a file pick.
            request["_approvedPaths"] = proofs.clone();
        }
        self.approve_software_impl(
            &request,
            expected_previous_scope.as_ref(),
            prepared.as_ref(),
        )
    }

    /// Changing the default revokes its autosave grant, but retains each destination's backup history.
    pub fn set_provider(&self, software_id: &str, provider_id: Option<&str>) -> Result<Value> {
        self.shared.check_running()?;
        if let Some(id) = provider_id {
            validate_id(id)?;
            ensure!(
                self.shared.store.provider_known(id)?,
                "provider is unknown or unavailable for selection"
            );
        }
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        self.shared.validate_tracking(app)?;
        ensure!(!app.scheduler.paused, "tracking approval must be renewed");
        if app.record.provider_id.as_deref() == provider_id {
            return Ok(app.record.sanitized());
        }
        ensure!(
            app.pending.is_none(),
            "finish the active backup before changing its default destination"
        );
        let mut record = app.record.clone();
        record.change_default_destination(provider_id)?;
        record.validate()?;
        let baseline =
            scan::load_baseline(&record, self.shared.store.as_ref(), &self.shared.policy)?;
        let empty = Snapshot::default();
        let (nodes, paths) =
            self.shared
                .backup_baseline_totals(app, baseline.as_ref().unwrap_or(&empty), true)?;
        ensure!(
            nodes <= MAX_FILES && paths <= model::MAX_PATH_BYTES,
            "destination baseline exceeds the workspace metadata bound"
        );
        self.shared.revoke_autosave(app)?;
        record.autosave = false;
        record.autosave_grant = None;
        app.scheduler.last_confirmed_uploaded_generation =
            record.last_confirmed_uploaded_generation;
        app.record = record;
        app.baseline = baseline.map(Arc::new);
        self.shared.baseline_entries.store(nodes, Ordering::Release);
        self.shared
            .baseline_path_bytes
            .store(paths, Ordering::Release);
        app.scheduler.hint(self.shared.now())?;
        app.scheduler.content_dirty = true;
        app.force_hash = true;
        self.shared.persist(app)?;
        self.shared.wake();
        Ok(app.record.sanitized())
    }

    /// Commit the provider's durable revocation while holding the app map so a
    /// Tracker worker cannot persist obsolete autosave fields over it. The lock
    /// order is Tracker -> workspace. `commit` must not reenter Tracker.
    pub fn disconnect_provider<R>(
        &self,
        provider_id: &str,
        commit: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        validate_id(provider_id)?;
        let mut apps = self.shared.apps()?;
        let result = commit()?;
        for app in apps
            .values_mut()
            .filter(|app| app.record.provider_id.as_deref() == Some(provider_id))
        {
            if app.record.autosave || app.record.autosave_grant.is_some() {
                self.shared.clear_autosave_event(app);
                app.record.autosave = false;
                app.record.autosave_grant = None;
                sync_record(app);
            }
        }
        Ok(result)
    }

    /// Backend-only: `enabled` is a request, NEVER the source of write authority.
    pub fn configure_autosave(
        &self,
        software_id: &str,
        provider_id: &str,
        enabled: bool,
    ) -> Result<Value> {
        self.shared.check_running()?;
        validate_id(provider_id)?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        self.shared.validate_tracking(app)?;
        ensure!(!app.scheduler.paused, "tracking approval must be renewed");
        ensure!(
            app.record.provider_id.as_deref() == Some(provider_id),
            "provider selection changed; select and approve the provider first"
        );
        ensure!(
            !enabled || !app.record.full_scope_capture_blocked(),
            "Sources without whole-root approval require a manual file selection; Autosave is unavailable."
        );
        ensure!(
            !enabled || app.record.auto_enrollment.as_ref().is_none_or(|enrollment| !enrollment.has_installation_projection()),
            "A partial Windows installation requires explicit file selection; Autosave is unavailable."
        );
        self.shared.revoke_autosave(app)?;
        if enabled {
            ensure!(
                self.shared.store.provider_writable(provider_id)?,
                "provider is disconnected or read-only"
            );
            for root in &app.record.roots {
                scan::PinnedRoot::open(root)?.check()?;
            }
            let scope = app.record.autosave_scope();
            let grant = self.shared.store.issue_grant("autosave", &scope)?;
            ensure!(
                self.shared.store.verify_grant("autosave", &scope, &grant)?,
                "store did not issue a verifiable native autosave grant"
            );
            app.record.autosave_grant = Some(grant);
            app.record.autosave = true;
            if self.shared.policy.defer_idle_rescans {
                app.scheduler
                    .reset_autosave_event(app.event_epoch.load(Ordering::Acquire));
                self.shared.reconfigure.store(true, Ordering::Release);
            }
            app.scheduler.resume(self.shared.now());
            app.force_hash = true;
        }
        app.record.error = None;
        self.shared.persist(app)?;
        self.shared.wake();
        Ok(app.record.sanitized())
    }

    /// Explicit scan, not an upload confirmation. Uses a bounded streaming hash.
    pub fn scan(&self, software_id: &str) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        self.shared.verify_paused_authority(app)?;
        let result = self.shared.reconcile(app, scan::CaptureMode::Content);
        if result.is_err() && app.record.authorization_pending {
            let _ = self.shared.pause_authorization(app);
        }
        result?;
        Ok(json!({
            "software": app.record.sanitized(),
            "captureSource": self.shared.capture_source(app)?
        }))
    }

    /// A bounded explicit metadata refresh, never a content scan for UI polling.
    pub fn scan_metadata(&self, software_id: &str) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        self.shared.verify_paused_authority(app)?;
        let result = self
            .shared
            .reconcile(app, scan::CaptureMode::tracking(false));
        if result.is_err() && app.record.authorization_pending {
            let _ = self.shared.pause_authorization(app);
        }
        result?;
        Ok(json!({"software": app.record.sanitized(),
            "captureSource": self.shared.capture_source(app)?}))
    }

    pub fn performance_counters(&self) -> Value {
        self.shared.io.value()
    }

    /// Native recovery only: the caller compares its signed frozen authority
    /// revision first and drains its source owner. Root availability is NOT an
    /// authorization requirement for making a genuine signed scope less clean.
    /// No source handle, listing, capture, hash, or grant mutation occurs here.
    pub fn mark_unknown_dirty(&self, software_id: &str) -> Result<Value> {
        self.shared.check_running()?;
        validate_id(software_id)?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        app.record.validate()?;
        let scope = app.record.tracking_scope();
        // A missing/replaced native root must not prevent a safe dirty transition.
        ensure!(
            self.shared
                .verify_tracking_record_with_scope(&app.record, &scope)?,
            "unknown-state recovery requires genuine signed tracking authority"
        );
        let dirty = app
            .scheduler
            .dirty_generation
            .checked_add(1)
            .context("native dirty generation exhausted")?;
        let unknown = app
            .record
            .unknown_generation
            .checked_add(1)
            .context("native unknown generation exhausted")?;
        let scope_hash = bundle::digest(&scope)?;
        let grant_hash = bundle::digest(&app.record.tracking_grant)?;
        let previous_event = increment_epoch(&app.event_epoch)
            .map_err(|_| anyhow::anyhow!("native source event epoch exhausted"))?;
        app.scheduler.reset_autosave_event(previous_event + 1);
        app.scheduler.hint(self.shared.now())?;
        ensure!(
            app.scheduler.dirty_generation == dirty,
            "native dirty counter changed unexpectedly"
        );
        app.scheduler.require_reconcile();
        app.scheduler.content_dirty = true;
        app.record.unknown_generation = unknown;
        app.force_hash = true;
        self.shared.persist(app)?;
        let value = json!({
            "softwareId": app.record.id, "dirty": app.record.dirty,
            "dirtyGeneration": app.record.dirty_generation, "unknownGeneration": unknown,
            "lastConfirmedUploadedGeneration": app.record.last_confirmed_uploaded_generation,
            "reconciliationRequired": true, "status": app.record.status,
            "trackingScopeHash": scope_hash, "trackingGrantHash": grant_hash,
            "pendingWorkId": app.pending.as_ref().map(|pending| &pending.work_id),
            "authorityUnchanged": true, "keepsVersionHistory": true,
        });
        model::bounded_json(&value, 16 * 1024)?;
        self.shared.wake();
        Ok(value)
    }

    /// Native-service-only exact root authority, never a webview DTO.
    pub fn root_authority(&self, software_id: &str) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        self.shared.validate_tracking(app)?;
        ensure!(
            !app.scheduler.paused,
            "tracking approval is invalid or revoked"
        );
        if let Some(pending) = &app.pending {
            pending.check_source_pins(&app.record.roots)?;
        } else {
            for root in &app.record.roots {
                scan::PinnedRoot::open(root)?;
            }
        }
        if let Some(enrollment) = &app.record.auto_enrollment {
            enrollment.check_authenticated_native_bases(&self.shared.policy)?;
        }
        Ok(json!({
            "id": app.record.id, "softwareId": app.record.id, "appId": app.record.app_id,
            "sourceIdentity": app.record.source_identity,
            "name": app.record.name, "providerId": app.record.provider_id,
            "roots": app.record.roots.iter().map(scan::root_request).collect::<Vec<_>>(),
            "scope": app.record.tracking_scope(), "grant": app.record.tracking_grant
        }))
    }

    /// Snapshot-bound, bounded, lazy UI page. Stale cursors fail rather than
    /// duplicate/drop entries or accidentally select another software's files.
    pub fn file_listing(
        &self,
        software_id: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Value> {
        self.shared.check_running()?;
        ensure!(
            limit > 0 && limit <= MAX_PAGE,
            "file page limit must be 1..=500"
        );
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        self.shared.validate_tracking_for_projection(app)?;
        ensure!(!app.scheduler.paused, "tracking root approval is revoked");
        #[cfg(windows)]
        ensure!(
            !app.policy_pending,
            "Approved roots are awaiting policy verification"
        );
        let app = &apps[software_id];
        let current = app
            .current
            .as_ref()
            .context("file scan is pending; request scan and retry")?;
        let identity = app
            .index_identity
            .as_deref()
            .context("file index is unavailable")?;
        let offset = if let Some(cursor) = cursor {
            ensure!(cursor.len() <= 1024, "oversized file cursor");
            let (prefix, offset) = cursor.rsplit_once(':').context("invalid file cursor")?;
            ensure!(
                prefix == identity,
                "file listing changed; restart pagination"
            );
            offset
                .parse::<usize>()
                .context("invalid file page offset")?
        } else {
            0
        };
        let mut page = Vec::with_capacity(limit);
        let empty = Snapshot::default();
        let baseline = app.baseline.as_deref().unwrap_or(&empty);
        // Merge current and baseline iterators without constructing a second
        // 186k-item UI tree. Missing baseline items are stable-ID tombstones.
        let mut left = current.nodes.iter().peekable();
        let mut right = baseline.nodes.iter().peekable();
        let mut index = 0_usize;
        let mut has_more = false;
        loop {
            let item = match (left.peek(), right.peek()) {
                (None, None) => break,
                (Some((l, _)), Some((r, _))) if l == r => {
                    let (id, node) = left.next().unwrap();
                    right.next();
                    (
                        node,
                        if baseline.nodes.get(id) == Some(node) {
                            "saved"
                        } else {
                            "changed"
                        },
                    )
                }
                (Some((l, _)), Some((r, _))) if l > r => (right.next().unwrap().1, "deleted"),
                (Some(_), _) => (left.next().unwrap().1, "new"),
                (_, Some(_)) => (right.next().unwrap().1, "deleted"),
            };
            if index >= offset {
                if page.len() == limit {
                    has_more = true;
                    break;
                }
                page.push(item);
            }
            index = index.checked_add(1).context("file index overflow")?;
        }
        ensure!(offset <= index, "file cursor exceeds this snapshot");
        let files = attribution::project_page(&self.shared, &apps, app, &page);
        Ok(json!({
            "files": files,
            "nextCursor": if has_more { Some(format!("{identity}:{}", offset + limit)) } else { None }
        }))
    }

    /// Register a manually authorized upload, preserving one-flight-per-app.
    pub fn begin_upload(
        &self,
        software_id: &str,
        provider_id: &str,
        file_ids: Option<&[String]>,
    ) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        ensure!(
            app.pending.is_none(),
            "an upload is already in flight for this software"
        );
        self.shared.reconcile(app, scan::CaptureMode::Content)?;
        self.shared
            .prepare_upload(app, provider_id, file_ids, false)
    }

    /// Freeze native IDs/stamps without reading file contents. The actual
    /// source engine must return a NativeCaptureReceipt before publication.
    pub fn prepare_upload_scope(
        &self,
        software_id: &str,
        provider_id: &str,
        file_ids: Option<&[String]>,
    ) -> Result<Value> {
        self.prepare_upload_scope_replacing_failed(software_id, provider_id, file_ids, None)
    }

    /// Only the trusted native service may supply a replacement work ID,
    /// after proving that exact operation failed and its worker drained.
    pub fn prepare_upload_scope_replacing_failed(
        &self,
        software_id: &str,
        provider_id: &str,
        file_ids: Option<&[String]>,
        replace_failed: Option<&str>,
    ) -> Result<Value> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown tracked software")?;
        if let Some(old_work) = replace_failed {
            let reference = app
                .record
                .pending_for(provider_id)
                .filter(|reference| reference["scope"]["workId"].as_str() == Some(old_work))
                .context(UploadPreparationFailure::RetainedWork)?;
            trackingresume::verify_reference(self.shared.store.as_ref(), reference)?;
            if let Some(pending) = &app.pending {
                ensure!(
                    pending.work_id == old_work && pending.provider() == provider_id,
                    UploadPreparationFailure::WorkPending
                );
                // The native service proved this exact worker has drained.
                // Keep its durable frame until the new frame is saved.
                self.shared
                    .release_failed_flight(app, old_work, pending.generation)?;
            }
        }
        check_backup_available(app, provider_id, file_ids.is_none(), replace_failed)?;
        check_native_manual_selection(&app.record, file_ids)?;
        self.shared
            .reconcile(app, scan::CaptureMode::tracking(false))
            .map_err(|error| {
                if error.is::<scan::AuthorityChanged>() {
                    error.context(UploadPreparationFailure::TrackingApproval)
                } else {
                    error.context(UploadPreparationFailure::LocalIndex)
                }
            })?;
        self.shared
            .prepare_upload_mode(app, provider_id, file_ids, false, true, replace_failed)
    }

    /// Service calls this only for durable success of this exact authenticated
    /// work and generation. Failed/partial engine operations pass false.
    pub fn complete_upload(&self, work_id: &str, generation: u64, success: bool) -> Result<Value> {
        self.shared.check_running()?;
        self.shared.complete_upload(work_id, generation, success)
    }

    /// Release the in-memory flight after the native worker reports a drained
    /// failure. Keep the durable frame eligible for an optional exact retry.
    pub fn release_failed_upload(&self, work_id: &str, generation: u64) -> Result<()> {
        let mut apps = self.shared.apps()?;
        if let Some(app) = apps.values_mut().find(|app| {
            app.pending
                .as_ref()
                .is_some_and(|pending| pending.work_id == work_id)
        }) {
            self.shared
                .release_failed_flight(app, work_id, generation)?;
            self.shared.persist(app)?;
            self.shared.wake();
        }
        Ok(())
    }

    /// Recheck a queued autosave request immediately before service admission.
    /// No credentials are read and no new authority is issued.
    pub fn verify_autosave_work(&self, request: &Value) -> Result<Value> {
        self.shared.check_running()?;
        let software = request
            .get("softwareId")
            .and_then(Value::as_str)
            .context("autosave software ID is missing")?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software)
            .context("unknown autosave software")?;
        self.shared.validate_tracking(app)?;
        ensure!(
            !app.scheduler.paused,
            "tracking approval is invalid or revoked"
        );
        ensure!(
            self.shared.validate_autosave(app)?,
            "autosave grant is invalid or revoked"
        );
        let pending = app
            .pending
            .as_ref()
            .context("autosave work is no longer pending")?;
        ensure!(
            pending.immutable_prepared_capture || app.watch_ok,
            "native autosave watchers require reconciliation"
        );
        ensure!(
            pending.automatic
                && request.get("workId").and_then(Value::as_str) == Some(pending.work_id.as_str())
                && request.get("generation").and_then(Value::as_u64) == Some(pending.generation)
                && request.get("automatic").and_then(Value::as_bool) == Some(true),
            "queued autosave does not match its original work/generation"
        );
        ensure!(
            pending.scope == app.record.autosave_scope(),
            "queued autosave scope changed"
        );
        ensure!(
            request["providerId"] == json!(app.record.provider_id)
                && request["roots"]
                    == json!(app
                        .record
                        .roots
                        .iter()
                        .map(scan::root_request)
                        .collect::<Vec<_>>()),
            "queued autosave root/provider selection changed"
        );
        if request["captureSource"]["stage"] == "awaiting_native_capture_receipt" {
            receipt::validate_metadata_work(request, pending)?;
        } else {
            validate_work_files(request, &pending.selected, &pending.captured)?;
        }
        ensure!(
            request["captureSource"]["snapshotIdentity"] == json!(pending.frozen_metadata_identity),
            "queued capture proof changed"
        );
        ensure!(
            request["captureSource"]["changedDirty"] == true
                && request["captureSource"]["dirtyGeneration"] == pending.generation
                && request["captureSource"]["keepsLocalCopy"] == true
                && request["captureSource"]["consistency"]
                    == "validated_stable_files_not_application_atomic",
            "queued source capture policy changed"
        );
        let deleted = request["deletedFileIds"]
            .as_array()
            .context("queued omission IDs are missing")?;
        ensure!(
            deleted.len() == pending.deleted.len()
                && deleted
                    .iter()
                    .zip(&pending.deleted)
                    .all(|(given, expected)| given.as_str() == Some(expected.as_str())),
            "queued tombstone selection changed"
        );
        ensure!(
            pending.immutable_prepared_capture
                || (app.event_epoch.load(Ordering::Acquire) == pending.event_epoch
                    && app.record.unknown_generation == pending.unknown_generation
                    && self.shared.uncertainty_epoch.load(Ordering::Acquire)
                        == pending.uncertainty_epoch),
            "source events require a new stable capture before this autosave"
        );
        let provider = app
            .record
            .provider_id
            .as_deref()
            .context("autosave provider is missing")?;
        ensure!(
            self.shared.store.provider_writable(provider)?,
            "autosave provider is not writable"
        );
        for root in &app.record.roots {
            scan::PinnedRoot::open(root)?.check()?;
        }
        ensure!(
            request["captureSource"]["expectedFullScope"] == json!(pending.full_scope_proof),
            "queued full/partial snapshot scope proof changed"
        );
        if let Some(proof) = &pending.full_scope_proof {
            ensure!(
                self.shared.store.verify_grant(
                    "tracking_full_capture",
                    &proof["scope"],
                    &proof["grant"]
                )?,
                "queued full-scope capture authority is invalid or revoked"
            );
        }
        self.shared.check_running()?;
        ensure!(
            pending.immutable_prepared_capture
                || (app.event_epoch.load(Ordering::Acquire) == pending.event_epoch
                    && self.shared.uncertainty_epoch.load(Ordering::Acquire)
                        == pending.uncertainty_epoch
                    && self.shared.watch_reset_requested.load(Ordering::Acquire)
                        <= self.shared.watch_reset_confirmed.load(Ordering::Acquire)),
            "source events require a new stable capture before this autosave"
        );
        Ok(json!({"verified": true, "workId": pending.work_id, "generation": pending.generation}))
    }

    /// Signals stop, releases native notify handles, then joins the owned worker.
    pub fn shutdown(&self) -> Result<()> {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake();
        let mut slot = self
            .worker
            .lock()
            .map_err(|_| anyhow::anyhow!("worker owner lock poisoned"))?;
        if let Some(worker) = slot.take() {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("native tracking worker panicked"))?;
        }
        Ok(())
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        // There is no detached thread on normal destruction. A poisoned lock is
        // recovered only to release/join owned native resources, not trust state.
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake();
        let slot = self
            .worker
            .get_mut()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(worker) = slot.take() {
            let _ = worker.join();
        }
    }
}

impl Shared {
    fn now(&self) -> u64 {
        self.policy.clock.as_ref().map_or_else(
            || self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64,
            |clock| clock.now_millis(),
        )
    }

    fn check_running(&self) -> Result<()> {
        ensure!(
            !self.stop.load(Ordering::Acquire),
            "native tracker is shut down"
        );
        Ok(())
    }

    fn apps(&self) -> Result<MutexGuard<'_, BTreeMap<String, Runtime>>> {
        self.apps
            .lock()
            .map_err(|_| anyhow::anyhow!("tracking state lock poisoned"))
    }

    fn wake(&self) {
        let _ = self.wake.try_send(native::Hint::Wake);
    }

    fn uncertain(&self, reset_watch: bool) {
        match increment_epoch(&self.uncertainty_epoch) {
            Ok(previous) => {
                if reset_watch {
                    self.watch_reset_requested
                        .fetch_max(previous + 1, Ordering::AcqRel);
                    self.reconfigure.store(true, Ordering::Release);
                }
            }
            Err(_) => self.stop.store(true, Ordering::Release),
        }
        self.wake();
    }

    fn defers_idle_rescans(&self, app: &Runtime) -> bool {
        self.policy.defer_idle_rescans && app.current.is_some()
    }

    fn project_refresh_recommendation(&self, app: &Runtime, row: &mut Value) {
        if !self.defers_idle_rescans(app)
            || !app.record.tracked
            || app.record.bundle_index_source.is_none()
            || app.authorization_paused
            || app.scheduler.paused
            || app.policy_pending
            || !app.scheduler.needs_reconcile
        {
            return;
        }
        let uncertainty = self.uncertainty_epoch.load(Ordering::Acquire);
        let event = app.event_epoch.load(Ordering::Acquire);
        let unrouted_gap = uncertainty != app.observation_uncertainty_epoch
            && event == app.observation_event_epoch;
        if !app.has_autosave_event(event, uncertainty) || unrouted_gap {
            row["refreshRecommended"] = json!(true);
            if row["status"] == "checking" {
                row["status"] = json!("needs_backup");
            }
        }
    }

    fn validate_tracking(&self, app: &mut Runtime) -> Result<()> {
        self.validate_tracking_with(app, |record| self.verify_tracking_record(record))
    }

    fn validate_tracking_for_projection(&self, app: &mut Runtime) -> Result<()> {
        // The service can share one request-wide document across browse reads
        // via single checks; a fresh batch deliberately bypasses that frame.
        self.validate_tracking_with(app, |record| {
            self.verify_tracking_record_in_order(record, &record.tracking_scope())
        })
    }

    fn validate_tracking_with(
        &self,
        app: &mut Runtime,
        verify: impl FnOnce(&TrackedSoftware) -> Result<bool>,
    ) -> Result<()> {
        // Polling cached DTOs does not scan sources, but known hint/gap epochs
        // must immediately prevent a stale "clean" UI before the worker drains
        // its bounded queue.
        if app.event_epoch.load(Ordering::Acquire) != app.observation_event_epoch
            || self.uncertainty_epoch.load(Ordering::Acquire) != app.observation_uncertainty_epoch
        {
            app.scheduler.require_reconcile();
        }
        if self.uncertainty_epoch.load(Ordering::Acquire) != app.observation_uncertainty_epoch {
            app.force_hash = true;
        }
        let valid = match verify(&app.record) {
            Ok(valid) => valid,
            Err(error) => {
                if error.is::<TrackingProjectionChanged>() {
                    return Err(error);
                }
                self.pause_authorization(app)?;
                if error.is::<DeferredLegacyAuthority>()
                    || error.is::<bundle::EnrollmentGrantDenied>()
                {
                    return Err(error);
                }
                bail!(
                    "native tracking authority is unavailable; explicit verification is required"
                );
            }
        };
        if !valid {
            let had_watch = !app.scheduler.paused || app.watch_ok;
            app.scheduler.revoke();
            app.record.autosave = false;
            app.record.tracked = false;
            app.record.autosave_grant = None;
            app.watch_ok = false;
            app.record.error =
                Some("Tracking approval was revoked; approve the roots again.".into());
            if had_watch {
                self.reconfigure.store(true, Ordering::Release);
            }
            sync_record(app);
        }
        ensure!(
            !app.authorization_paused,
            "native tracking authority requires explicit verification"
        );
        Ok(())
    }

    fn verify_tracking_record(&self, record: &TrackedSoftware) -> Result<bool> {
        self.verify_tracking_record_with_scope(record, &record.tracking_scope())
    }

    fn verify_tracking_record_with_scope(
        &self,
        record: &TrackedSoftware,
        scope: &Value,
    ) -> Result<bool> {
        let tracking = tracking_grant_check(record, scope);
        let Some(enrollment) = &record.auto_enrollment else {
            return self.store.verify_grant(tracking.0, tracking.1, tracking.2);
        };
        let batch = enrollment.grant_checks().and_then(|[policy, discovery]| {
            verify_exact_grant_batch(self.store.as_ref(), [tracking, policy, discovery])
        });
        match batch {
            Ok(results) => finish_enrolled_tracking_grants(record, enrollment, results),
            Err(error) => preserve_grant_batch_denial(error, || {
                self.verify_tracking_record_in_order(record, scope)
            }),
        }
    }

    fn verify_tracking_record_in_order(
        &self,
        record: &TrackedSoftware,
        scope: &Value,
    ) -> Result<bool> {
        let valid = self
            .store
            .verify_grant("tracking", scope, &record.tracking_grant)?;
        if valid {
            if let Some(enrollment) = &record.auto_enrollment {
                enrollment.verify_record_in_order(record, self.store.as_ref())?;
            }
        }
        Ok(valid)
    }

    fn pause_authorization(&self, app: &mut Runtime) -> Result<()> {
        if app.authorization_paused {
            sync_record(app);
            return Ok(());
        }
        app.authorization_paused = true;
        app.record.authorization_pending = true;
        app.scheduler.revoke();
        app.force_hash = true;
        app.watch_ok = false;
        app.record.error = Some("Native approval is temporarily unavailable; explicit verification and reconciliation are required.".into());
        self.reconfigure.store(true, Ordering::Release);
        sync_record(app);
        // Exhaustion must leave the denial latch raised, not an authorized DTO.
        app.record.unknown_generation = app
            .record
            .unknown_generation
            .checked_add(1)
            .context("native authorization gap generation exhausted")?;
        self.store.save_record(&serde_json::to_value(&app.record)?)
    }

    fn verify_paused_authority(&self, app: &mut Runtime) -> Result<()> {
        if !app.authorization_paused {
            return Ok(());
        }
        // Keep the latch set on every error, including errors in autosave proof.
        ensure!(
            self.verify_tracking_record(&app.record)?,
            "tracking approval is revoked"
        );
        if app.record.autosave {
            let grant = app
                .record
                .autosave_grant
                .as_ref()
                .context("autosave approval is missing")?;
            ensure!(
                self.store
                    .verify_grant("autosave", &app.record.autosave_scope(), grant)?,
                "autosave approval is revoked"
            );
        }
        // Startup during a vault outage deliberately did not load these. Restore
        // them under the original bounds before any scan may compare/delete.
        if app.baseline.is_none() && app.record.baseline.is_some() {
            let baseline = scan::load_baseline(&app.record, self.store.as_ref(), &self.policy)?
                .context("confirmed baseline is unavailable")?;
            let entries = self
                .baseline_entries
                .load(Ordering::Acquire)
                .checked_add(baseline.nodes.len())
                .context("baseline entry count overflow")?;
            let paths = self
                .baseline_path_bytes
                .load(Ordering::Acquire)
                .checked_add(baseline.path_bytes()?)
                .context("baseline path count overflow")?;
            ensure!(
                entries <= MAX_FILES && paths <= model::MAX_PATH_BYTES,
                "workspace baseline exceeds bounded limits"
            );
            self.baseline_entries.store(entries, Ordering::Release);
            self.baseline_path_bytes.store(paths, Ordering::Release);
            app.baseline = Some(Arc::new(baseline));
        }
        if let Some(source) = app
            .record
            .bundle_index_source
            .as_ref()
            .filter(|_| app.current.is_none())
        {
            // A fresh inventory replaces the display index. Do not depend on
            // the very file that failed hydration, or reuse its counts/bytes.
            // Retained work and confirmed backup evidence remain independent.
            if app.pending.is_some() || app.record.pending_references().next().is_some() {
                let current = bundle::load_index(
                    &app.record,
                    self.store.as_ref(),
                    &self.policy,
                    app.baseline.as_ref(),
                )?
                .context("authenticated bundle index is unavailable")?;
                self.replace_current(app, current)?;
            } else if app.record.capture_receipt.is_some() || source.capture_receipt_hash.is_some()
            {
                bundle::verify_index_manifest(
                    &app.record,
                    source,
                    self.store.as_ref(),
                    &self.policy,
                )?;
            } else {
                source
                    .verify_reference_grants(&app.record.tracking_scope(), self.store.as_ref())?;
            }
        }
        // The persistent denial latch remains raised until the explicit
        // reconciliation has completed and its new index is ready to persist.
        app.authorization_paused = false;
        app.scheduler.resume(self.now());
        app.force_hash = true;
        app.record.error = None;
        self.reconfigure.store(true, Ordering::Release);
        Ok(())
    }

    fn validate_autosave(&self, app: &mut Runtime) -> Result<bool> {
        ensure!(
            !app.authorization_paused,
            "native approval requires explicit verification"
        );
        if !app.record.autosave {
            return Ok(false);
        }
        let verification = app
            .record
            .autosave_grant
            .as_ref()
            .map_or(Ok(false), |grant| {
                self.store
                    .verify_grant("autosave", &app.record.autosave_scope(), grant)
            });
        let valid = match verification {
            Ok(valid) => valid,
            Err(_) => {
                self.pause_authorization(app)?;
                bail!(
                    "native autosave authority is unavailable; explicit verification is required"
                );
            }
        };
        if !valid {
            self.clear_autosave_event(app);
            app.record.autosave = false;
            app.record.autosave_grant = None;
            app.record.error =
                Some("Autosave approval was revoked; enable it again with native consent.".into());
            self.persist(app)?;
        }
        Ok(valid)
    }

    fn revoke_autosave(&self, app: &mut Runtime) -> Result<()> {
        // Revocation happens before the unsigned settings mutation.
        if app.record.autosave_grant.is_some() {
            self.store
                .revoke_grant("autosave", &app.record.autosave_scope())?;
        }
        self.clear_autosave_event(app);
        app.record.autosave = false;
        app.record.autosave_grant = None;
        Ok(())
    }

    fn clear_autosave_event(&self, app: &mut Runtime) {
        app.scheduler
            .reset_autosave_event(app.event_epoch.load(Ordering::Acquire));
        if self.policy.defer_idle_rescans && app.record.autosave {
            self.reconfigure.store(true, Ordering::Release);
            self.wake();
        }
    }

    fn persist(&self, app: &mut Runtime) -> Result<()> {
        sync_record(app);
        self.save_runtime_record(app, None, false)
    }

    fn save_runtime_record(
        &self,
        app: &mut Runtime,
        replacement: Option<&TrackedSoftware>,
        work: bool,
    ) -> Result<()> {
        let record = replacement.unwrap_or(&app.record);
        let result = if work {
            trackingresume::save_work_record(self.store.as_ref(), record)
        } else {
            self.store.save_record(&serde_json::to_value(record)?)
        };
        if let Err(error) = result {
            app.scheduler.revoke();
            app.record.autosave = false;
            app.record.error =
                Some("Tracking state could not be persisted; automatic writes are paused.".into());
            app.record.tracked = false;
            sync_record(app);
            return Err(error).context("persist native tracking record");
        }
        Ok(())
    }

    fn reconcile(&self, app: &mut Runtime, mode: scan::CaptureMode) -> Result<()> {
        let hash_content = matches!(mode, scan::CaptureMode::Content);
        self.validate_tracking(app)?;
        ensure!(
            !app.scheduler.paused,
            "tracking approval is paused or revoked"
        );
        // Deliver retained events which precede this scan before freezing its
        // observation epoch; they must not arrive later as new capture changes.
        native::drain_sessions(self);
        let event_before = app.event_epoch.load(Ordering::Acquire);
        let uncertainty_before = self.uncertainty_epoch.load(Ordering::Acquire);
        let capture = (|| {
            if app.policy_pending {
                self.check_reconcile_policy(&app.record)?;
                app.policy_pending = false;
            }
            self.capture_reconcile(&app.record, app.current.as_deref(), mode)
        })();
        match capture {
            Ok(snapshot) => {
                let indexed = native::PreparedIndex::new(
                    snapshot,
                    &app.record,
                    app.current.as_ref(),
                    app.baseline.as_ref(),
                    app.index_identity.as_deref(),
                )
                .and_then(|prepared| {
                    let totals = self.reconcile_totals(app, &prepared)?;
                    let source = match prepared.stage(&app.record, &self.policy)? {
                        Some(staged) => {
                            staged.finish_with_store(&app.record, self.store.as_ref())?
                        }
                        None => app.record.bundle_index_source.clone().unwrap(),
                    };
                    Ok((prepared, source, totals))
                });
                let (prepared, source, totals) = match indexed {
                    Ok(source) => source,
                    Err(error) => {
                        app.scheduler.failed(self.now());
                        app.force_hash = true;
                        app.record.error = Some("Real native index could not be persisted within its resource/authority bounds; reconciliation is pending.".into());
                        self.persist(app)?;
                        return Err(error);
                    }
                };
                self.install_current(app, prepared.snapshot, &source.snapshot_identity, totals);
                app.scheduler.observed(prepared.dirty, prepared.changed)?;
                app.observation_event_epoch = event_before;
                app.observation_uncertainty_epoch = uncertainty_before;
                if hash_content {
                    app.force_hash = false;
                }
                app.record.file_count = Some(source.file_count);
                app.record.logical_bytes = Some(source.logical_bytes);
                app.record.bundle_index_source = Some(source);
                app.record.previous_bundle_manifest = None;
                app.record.tracked = true;
                app.record.error = app
                    .record
                    .auto_enrollment
                    .as_ref()
                    .and_then(bundle::AutoEnrollment::root_failure_message);
                if app.event_epoch.load(Ordering::Acquire) != event_before
                    || self.uncertainty_epoch.load(Ordering::Acquire) != uncertainty_before
                {
                    app.scheduler.hint(self.now())?;
                    app.force_hash = true;
                }
                if app.record.authorization_pending {
                    app.record.authorization_pending = false;
                    sync_record(app);
                    if let Err(error) = self.store.save_record(&serde_json::to_value(&app.record)?)
                    {
                        app.record.authorization_pending = true;
                        let _ = self.pause_authorization(app);
                        return Err(error).context("persist explicitly reconciled authority");
                    }
                } else {
                    self.persist(app)?;
                }
                Ok(())
            }
            Err(error) => self.reconcile_failed(app, error),
        }
    }

    fn check_reconcile_policy(&self, record: &TrackedSoftware) -> Result<()> {
        for root in &record.roots {
            let pinned = scan::PinnedRoot::open(root)?;
            bundle::audit_materialization_root(root, &pinned, &self.policy)?;
        }
        Ok(())
    }

    fn capture_reconcile(
        &self,
        record: &TrackedSoftware,
        previous: Option<&Snapshot>,
        mode: scan::CaptureMode,
    ) -> Result<(Snapshot, model::SnapshotSummary)> {
        if let Some(enrollment) = &record.auto_enrollment {
            enrollment.revalidate_native(self.store.as_ref(), &self.policy)?;
        }
        // As in native_capture::prove_reuse, notification coverage cannot
        // exclude mapped writes. Only a receipt may reuse captured bytes.
        let (snapshot, _, summary) = scan::capture_inventory(
            &record.roots,
            previous,
            true,
            mode,
            &self.policy,
            &self.stop,
            &self.io,
            None,
            |snapshot| snapshot.summarize(&record.roots),
        )?;
        ensure!(
            !snapshot.nodes.is_empty()
                || !snapshot.root_metadata.is_empty()
                || record.bundle_index_source.is_some(),
            "selected files disappeared before a real initial index was materialized"
        );
        Ok((snapshot, summary))
    }

    fn reconcile_failed(&self, app: &mut Runtime, error: anyhow::Error) -> Result<()> {
        app.scheduler.failed(self.now());
        app.force_hash = true;
        if error.downcast_ref::<scan::AuthorityChanged>().is_some() {
            let _ = self.revoke_autosave(app);
            app.scheduler.revoke();
            app.watch_ok = false;
            self.reconfigure.store(true, Ordering::Release);
            app.record.error =
                Some("Approved root identity changed; native approval is required.".into());
        } else {
            app.record.error = Some(diagnostics::bounded_message(format_args!(
                "Source is unavailable, unsafe, or changing; reconciliation will retry. {}",
                diagnostics::message(&error)
            )));
        }
        self.persist(app)?;
        Err(error)
    }

    fn capture_source(&self, app: &Runtime) -> Result<Value> {
        if let Some(identity) = app.indexed_identity() {
            return Ok(self.capture_source_with_identity(app, Some(identity)));
        }
        let identity = app.current.as_ref().map(|s| s.identity()).transpose()?;
        Ok(self.capture_source_with_identity(app, identity.as_deref()))
    }

    fn capture_source_with_identity(&self, app: &Runtime, identity: Option<&str>) -> Value {
        json!({
            "changedDirty": app.scheduler.content_dirty || app.scheduler.needs_reconcile,
            "dirtyGeneration": app.scheduler.dirty_generation,
            "unknownGeneration": app.record.unknown_generation,
            "lastConfirmedUploadedGeneration": app.scheduler.last_confirmed_uploaded_generation,
            "baselineKind": if app.baseline.is_none() { "none" }
                else if app.record.baseline_full_scope { "full" } else { "partial" },
            "snapshotIdentity": identity,
            "consistency": "validated_stable_files_not_application_atomic",
            "keepsLocalCopy": true
            ,"contentState": if app.current.as_ref().is_some_and(|s| s.content_verified()) {
                "content_verified"
            } else { "metadata_indexed_unknown_content" },
            "payloadReadability": "not_established",
            "fullScopeCaptureBlocked": app.record.full_scope_capture_blocked()
        })
    }

    fn replace_current(&self, app: &mut Runtime, snapshot: Arc<Snapshot>) -> Result<()> {
        let identity = snapshot.identity()?;
        let totals = self.index_totals_after(app, &snapshot)?;
        self.install_current(app, snapshot, &identity, totals);
        Ok(())
    }

    fn install_current(
        &self,
        app: &mut Runtime,
        snapshot: Arc<Snapshot>,
        identity: &str,
        (total, paths): (usize, usize),
    ) {
        // Scope/software binds a page cursor even for identical trees.
        app.index_identity = Some(index_cursor(&app.record, identity));
        self.index_entries.store(total, Ordering::Release);
        self.index_path_bytes.store(paths, Ordering::Release);
        app.current = Some(snapshot);
    }

    fn index_totals_after(&self, app: &Runtime, snapshot: &Snapshot) -> Result<(usize, usize)> {
        let previous = app
            .current
            .as_ref()
            .map(|s| s.path_bytes())
            .transpose()?
            .unwrap_or(0);
        self.index_totals(
            Some(app),
            snapshot.nodes.len(),
            previous,
            snapshot.path_bytes()?,
        )
    }

    fn reconcile_totals(
        &self,
        app: &Runtime,
        prepared: &native::PreparedIndex,
    ) -> Result<(usize, usize)> {
        self.index_totals(
            Some(app),
            prepared.snapshot.nodes.len(),
            prepared.previous_paths,
            prepared.summary.path_bytes,
        )
    }

    fn index_totals(
        &self,
        app: Option<&Runtime>,
        nodes: usize,
        previous_paths: usize,
        new_paths: usize,
    ) -> Result<(usize, usize)> {
        let previous = app
            .and_then(|app| app.current.as_ref())
            .map_or(0, |s| s.nodes.len());
        let total = self
            .index_entries
            .load(Ordering::Acquire)
            .checked_sub(previous)
            .context("invalid workspace index accounting")?
            .checked_add(nodes)
            .context("workspace index count overflow")?;
        ensure!(
            total <= MAX_FILES,
            "workspace index exceeds the global bounded entry limit"
        );
        let paths = self
            .index_path_bytes
            .load(Ordering::Acquire)
            .checked_sub(previous_paths)
            .and_then(|bytes| bytes.checked_add(new_paths))
            .context("invalid workspace index path accounting")?;
        ensure!(
            paths <= model::MAX_PATH_BYTES,
            "workspace index exceeds the global native path/link memory bound"
        );
        Ok((total, paths))
    }

    fn backup_baseline_totals(
        &self,
        app: &Runtime,
        baseline: &Snapshot,
        default: bool,
    ) -> Result<(usize, usize)> {
        let previous = app.baseline.as_deref().filter(|_| default);
        let nodes = self
            .baseline_entries
            .load(Ordering::Acquire)
            .checked_sub(previous.map_or(0, |s| s.nodes.len()))
            .and_then(|total| total.checked_add(baseline.nodes.len()))
            .context("invalid baseline entry accounting")?;
        let paths = self
            .baseline_path_bytes
            .load(Ordering::Acquire)
            .checked_sub(previous.map(Snapshot::path_bytes).transpose()?.unwrap_or(0))
            .and_then(|bytes| bytes.checked_add(baseline.path_bytes().ok()?))
            .context("invalid baseline path accounting")?;
        Ok((nodes, paths))
    }

    fn prepare_upload(
        &self,
        app: &mut Runtime,
        provider_id: &str,
        file_ids: Option<&[String]>,
        automatic: bool,
    ) -> Result<Value> {
        self.prepare_upload_mode(app, provider_id, file_ids, automatic, false, None)
    }

    fn prepare_upload_mode(
        &self,
        app: &mut Runtime,
        provider_id: &str,
        file_ids: Option<&[String]>,
        automatic: bool,
        awaiting_receipt: bool,
        replace_failed: Option<&str>,
    ) -> Result<Value> {
        self.validate_tracking(app)
            .context(UploadPreparationFailure::TrackingApproval)?;
        ensure!(
            !app.scheduler.paused,
            UploadPreparationFailure::TrackingApproval
        );
        ensure!(
            !automatic || app.record.provider_id.as_deref() == Some(provider_id),
            "autosave provider differs from the approved saved selection"
        );
        if let Some(enrollment) = &app.record.auto_enrollment {
            enrollment.revalidate_native(self.store.as_ref(), &self.policy)?;
        }
        ensure!(
            self.store.provider_writable(provider_id)?,
            "provider is offline, disconnected, or read-only"
        );
        if automatic {
            ensure!(
                self.validate_autosave(app)?,
                "persistent autosave grant is invalid"
            );
            ensure!(app.watch_ok, "native root watchers are not active");
        }
        let full_scope = file_ids.is_none();
        check_backup_available(app, provider_id, full_scope, replace_failed)?;
        if awaiting_receipt {
            check_native_manual_selection(&app.record, file_ids)?;
        }
        let destination = app.record.for_destination(provider_id);
        let alternate = app.record.provider_id != destination.provider_id;
        let destination_baseline = if alternate {
            scan::load_baseline(&destination, self.store.as_ref(), &self.policy)?.map(Arc::new)
        } else {
            app.baseline.clone()
        };
        if let Some(baseline) = &destination_baseline {
            let (nodes, paths) = self.backup_baseline_totals(app, baseline, !alternate)?;
            ensure!(
                nodes <= MAX_FILES && paths <= model::MAX_PATH_BYTES,
                "destination baseline exceeds the workspace metadata bound"
            );
        }
        // These are the epochs of the snapshot, not epochs to resample after
        // selection, pinning and durable proof work.
        let event_epoch = app.observation_event_epoch;
        let uncertainty_epoch = app.observation_uncertainty_epoch;
        let watch_requested = self.watch_reset_requested.load(Ordering::Acquire);
        let watch_confirmed = self.watch_reset_confirmed.load(Ordering::Acquire);
        let events = app.event_epoch.clone();
        let is_current = || {
            events.load(Ordering::Acquire) == event_epoch
                && self.uncertainty_epoch.load(Ordering::Acquire) == uncertainty_epoch
                && (!automatic
                    || (watch_requested <= watch_confirmed
                        && self.watch_reset_requested.load(Ordering::Acquire) == watch_requested
                        && self.watch_reset_confirmed.load(Ordering::Acquire) == watch_confirmed))
                && !self.stop.load(Ordering::Acquire)
        };
        ensure!(is_current(), UploadPreparationFailure::SourceChanged);
        let captured = app
            .current
            .as_ref()
            .context("source scan is required")?
            .clone();
        let empty = Snapshot::default();
        let baseline = destination_baseline.as_deref().unwrap_or(&empty);
        let selected: BTreeSet<String> = if let Some(ids) = file_ids {
            ensure!(
                !ids.is_empty() && ids.len() <= MAX_SELECTION,
                "invalid file selection size"
            );
            let set: BTreeSet<_> = ids.iter().cloned().collect();
            ensure!(set.len() == ids.len(), "duplicate selected file ID");
            for id in &set {
                ensure!(
                    captured.nodes.contains_key(id) || baseline.nodes.contains_key(id),
                    "selected file ID is outside this software's approved scope"
                );
            }
            set
        } else {
            captured
                .nodes
                .keys()
                .chain(baseline.nodes.keys())
                .cloned()
                .collect()
        };
        let (exact_ids, deleted): (Vec<&String>, Vec<String>) = if full_scope {
            (
                captured.nodes.keys().collect(),
                baseline
                    .nodes
                    .keys()
                    .filter(|id| !captured.nodes.contains_key(*id))
                    .cloned()
                    .collect(),
            )
        } else {
            let (exact, deleted): (Vec<_>, Vec<_>) = selected
                .iter()
                .partition(|id| captured.nodes.contains_key(*id));
            (exact, deleted.into_iter().cloned().collect())
        };
        ensure!(
            deleted.is_empty() || self.policy.supports_deletion_snapshots,
            "deleted files require additive tombstone snapshot support; no data is deleted"
        );
        ensure!(deleted.is_empty() || full_scope,
            "deleted nodes require an authenticated full-root omission snapshot, not selected siblings");
        ensure!(
            selected.len() <= MAX_FILES,
            "selected snapshot exceeds metadata bound"
        );
        ensure!(
            !captured.nodes.is_empty() || (full_scope && self.policy.supports_metadata_snapshots),
            "empty-directory snapshots are unsupported by this native writer"
        );
        ensure!(
            self.policy.supports_metadata_snapshots
                || captured
                    .nodes
                    .values()
                    .all(|node| { !node.directory && node.link.is_none() }),
            "native writer lacks verified directory/link snapshot support"
        );
        let evidence = if awaiting_receipt {
            None
        } else {
            Some(expected_files(&selected, &captured)?)
        };
        ensure!(
            awaiting_receipt
                || self.policy.supports_metadata_snapshots
                || evidence
                    .as_ref()
                    .is_some_and(|files| files.as_array().is_some_and(|files| !files.is_empty())),
            "empty or tombstone-only capture is unsupported"
        );
        let frozen_metadata_identity = match app.indexed_identity() {
            Some(identity) => identity.to_owned(),
            None => captured.identity()?,
        };
        let mut capture_source =
            self.capture_source_with_identity(app, Some(&frozen_metadata_identity));
        let work_id = uuid::Uuid::new_v4().to_string();
        let generation = app.scheduler.dirty_generation;
        let scope = destination.autosave_scope(); // Binds the actual destination.
        let baseline_kind = if destination_baseline.is_none() {
            "none"
        } else if destination.baseline_full_scope {
            "full"
        } else {
            "partial"
        };
        capture_source["baselineKind"] = json!(baseline_kind);
        capture_source["lastConfirmedUploadedGeneration"] =
            json!(destination.last_confirmed_uploaded_generation);
        let source_pins = app
            .record
            .roots
            .iter()
            .map(scan::PinnedRoot::open)
            .collect::<Result<Vec<_>>>()?;
        for pin in &source_pins {
            pin.check()?;
        }
        let full_scope_proof = if full_scope {
            let proof_scope = json!({
                "version": 1, "workId": work_id, "softwareId": app.record.id,
                "providerId": provider_id, "generation": generation,
                "trackingScopeHash": bundle::digest(&app.record.tracking_scope())?,
                "metadataIdentity": frozen_metadata_identity,
                "rootIds": app.record.roots.iter().map(|root| &root.id).collect::<Vec<_>>(),
                "expectedNodeIdsHash": bundle::digest(&json!(exact_ids))?,
                "deletedNodeIdsHash": bundle::digest(&json!(deleted))?,
                "baselineKind": baseline_kind,
                "baselineIdentity": destination.baseline.as_ref().map(|reference| &reference.hash),
                "snapshotMode": "additive_full_scope", "keepsHistory": true,
            });
            ensure!(is_current(), UploadPreparationFailure::SourceChanged);
            let grant = self
                .store
                .issue_grant("tracking_full_capture", &proof_scope)?;
            ensure!(
                self.store
                    .verify_grant("tracking_full_capture", &proof_scope, &grant)?,
                "full capture scope could not be authenticated"
            );
            Some(json!({"scope": proof_scope, "grant": grant}))
        } else {
            None
        };
        capture_source["expectedFullScope"] = json!(full_scope_proof);
        capture_source["selectionKind"] = json!(if full_scope {
            "full_scope"
        } else {
            "selected_nodes"
        });
        capture_source["stage"] = json!(if awaiting_receipt {
            "awaiting_native_capture_receipt"
        } else {
            "content_frozen"
        });
        if let Some(evidence) = evidence {
            capture_source["expectedFiles"] = evidence;
        } else {
            capture_source["metadataSelection"] = json!({
                "workId": work_id, "metadataIdentity": frozen_metadata_identity,
                "nodeCount": exact_ids.len(), "source": "tracker_native_index",
            });
        }
        let request = json!({
            "workId": work_id, "softwareId": app.record.id, "appId": app.record.app_id,
            "sourceIdentity": app.record.source_identity,
            "name": app.record.name, "providerId": provider_id, "generation": generation,
            "fileIds": exact_ids,
            "deletedFileIds": deleted, "automatic": automatic,
            "roots": app.record.roots.iter().map(scan::root_request).collect::<Vec<_>>(),
            "captureSource": capture_source,
            "authorization": {
                "trackingScope": app.record.tracking_scope(),
                "trackingGrant": app.record.tracking_grant,
                "autosaveScope": if automatic { Some(app.record.autosave_scope()) } else { None },
                "autosaveGrant": if automatic { app.record.autosave_grant.clone() } else { None },
            }
        });
        model::bounded_serialized(&request, 512 * 1024 * 1024)?;
        ensure!(is_current(), UploadPreparationFailure::SourceChanged);
        let flight = if alternate || replace_failed.is_some() {
            app.scheduler
                .begin_destination(work_id.clone(), self.now(), false)?
        } else {
            app.scheduler.begin(work_id.clone(), self.now())?
        };
        app.pending = Some(Pending {
            work_id,
            generation: flight.generation,
            captured,
            selected,
            full_scope,
            event_epoch,
            uncertainty_epoch,
            scope,
            receipt: None,
            receipt_evidence: None,
            source_expected_manifest_auth: None,
            awaiting_receipt,
            frozen_metadata_identity,
            full_scope_proof,
            source_pins,
            automatic,
            deleted,
            immutable_prepared_capture: false,
            frozen_authorization: request["authorization"].clone(),
            frozen_baseline: destination_baseline,
            frozen_baseline_reference: destination.baseline.clone(),
            frozen_baseline_scope: destination
                .baseline
                .as_ref()
                .map(|reference| destination.baseline_scope(&reference.name, &reference.hash)),
            frozen_baseline_full_scope: destination.baseline_full_scope,
            unknown_generation: app.record.unknown_generation,
            original_frame: None,
            recovered: false,
        });
        if awaiting_receipt {
            if let Err(error) = trackingresume::persist_initial(self, app, &request) {
                app.pending = None;
                app.scheduler.flight = None;
                return Err(error).context(UploadPreparationFailure::SaveFrozenWork);
            }
        }
        sync_record(app);
        if let Err(error) = self.save_runtime_record(app, None, awaiting_receipt) {
            // No callback may run if the original in-flight plan wasn't durable.
            app.pending = None;
            app.scheduler.flight = None;
            return Err(error).context(UploadPreparationFailure::SaveFrozenWork);
        }
        if awaiting_receipt {
            self.frozen_frames
                .lock()
                .map_err(|_| anyhow::anyhow!("native frame quota poisoned"))?
                .install(&app.record.id, app.record.pending_for(provider_id).unwrap())?;
        }
        Ok(request)
    }

    fn release_failed_flight(
        &self,
        app: &mut Runtime,
        work_id: &str,
        generation: u64,
    ) -> Result<()> {
        let pending = app
            .pending
            .as_ref()
            .context("Failed upload work is missing")?;
        ensure!(
            pending.work_id == work_id && pending.generation == generation,
            "Failed upload does not match the current work"
        );
        let default = app.record.provider_id.as_deref() == Some(pending.provider());
        app.scheduler.complete_destination(
            work_id,
            generation,
            false,
            false,
            self.now(),
            default,
        )?;
        app.pending = None;
        app.force_hash = true;
        Ok(())
    }

    fn complete_upload(&self, work_id: &str, generation: u64, success: bool) -> Result<Value> {
        let mut apps = self.apps()?;
        let app = apps
            .values_mut()
            .find(|app| app.pending.as_ref().is_some_and(|p| p.work_id == work_id))
            .context("unknown upload work ID")?;
        let pending = app.pending.as_ref().unwrap();
        ensure!(
            pending.generation == generation,
            "completion generation does not match original upload"
        );
        self.validate_tracking(app)?;
        let pending = app.pending.as_ref().unwrap();
        if pending.recovered {
            return trackingresume::complete_recovered(self, app, work_id, generation, success);
        }
        let provider = pending.provider().to_owned();
        let default = app.record.provider_id.as_deref() == Some(&provider);
        let same_scope = pending.matches_source(&app.record);
        let completed_event = pending.event_epoch;
        let mut confirmed = false;
        let receipt_backed = pending.receipt.is_some();
        if success && same_scope && !app.scheduler.paused {
            // Receipt acceptance already published the exact immutable index.
            // Never replace a later index with the uploaded generation.
            let pending = app.pending.as_ref().unwrap();
            let epochs_match = || {
                app.event_epoch.load(Ordering::Acquire) == pending.event_epoch
                    && app.record.unknown_generation == pending.unknown_generation
                    && self.uncertainty_epoch.load(Ordering::Acquire) == pending.uncertainty_epoch
            };
            let captured_after = if pending.awaiting_receipt {
                Err(anyhow::anyhow!(
                    "actual native source capture receipt is required"
                ))
            } else if receipt_backed && !epochs_match() {
                Err(anyhow::anyhow!("The captured generation was superseded"))
            } else if receipt_backed {
                receipt::verify_pending_receipt(self, app, pending).and_then(|()| {
                    scan::capture_index(
                        &app.record.roots,
                        Some(&pending.captured),
                        false,
                        false,
                        &self.policy,
                        &self.stop,
                        &self.io,
                    )
                })
            } else {
                scan::capture_index(
                    &app.record.roots,
                    None,
                    true,
                    true,
                    &self.policy,
                    &self.stop,
                    &self.io,
                )
            };
            if let Some(after) = captured_after.ok().filter(|_| epochs_match()) {
                let installed = receipt_backed
                    && app
                        .current
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &pending.captured))
                    && *pending.captured == after;
                let selected_stable = installed
                    || pending
                        .selected
                        .iter()
                        .all(|id| after.nodes.get(id) == pending.captured.nodes.get(id));
                let totals = (!installed)
                    .then(|| self.index_totals_after(app, &after))
                    .transpose();
                if let (true, Ok(totals)) = (selected_stable, totals) {
                    let baseline = trackingresume::confirmed_snapshot(
                        pending.full_scope,
                        pending.frozen_baseline.as_deref(),
                        &pending.captured,
                        &pending.selected,
                    );
                    let (baseline_total, baseline_paths) =
                        self.backup_baseline_totals(app, &baseline, default)?;
                    if baseline_total > MAX_FILES
                        || baseline_paths > model::MAX_PATH_BYTES
                        // A merged subset may exceed the serialized bound even
                        // when both inputs fit. Full receipts already measured it.
                        || ((!pending.full_scope || !receipt_backed) && baseline.identity().is_err())
                    {
                        // The engine may have succeeded, but an unpersistable
                        // tracking baseline must never clear dirtiness or hold
                        // a terminal engine operation in flight forever.
                        app.scheduler.complete_destination(
                            work_id,
                            generation,
                            false,
                            false,
                            self.now(),
                            default,
                        )?;
                        app.pending = None;
                        app.force_hash = true;
                        if default {
                            app.record.error = Some("Confirmed tracking metadata exceeds the bounded workspace limit; approve narrower roots.".into());
                        }
                        self.persist(app)?;
                        return Ok(json!({
                            "workId": work_id, "generation": generation, "sourceConfirmed": false,
                            "reconciliationRequired": true, "software": app.record.sanitized()
                        }));
                    }
                    let mut target = app.record.for_destination(&provider);
                    target.baseline_full_scope =
                        pending.full_scope || pending.frozen_baseline_full_scope;
                    // Only the exact installed full receipt already owns the
                    // complete baseline bytes. Merged subsets need their own file.
                    target.baseline = Some(if installed && pending.full_scope {
                        let index = &target
                            .bundle_index_source
                            .as_ref()
                            .context("installed capture index is missing")?
                            .index;
                        scan::bind_baseline(
                            &target,
                            self.store.as_ref(),
                            index.name.clone(),
                            index.hash.clone(),
                        )?
                    } else {
                        scan::save_baseline(&baseline, &target, self.store.as_ref(), &self.policy)?
                    });
                    let fully_confirmed = target.baseline_full_scope
                        && ((installed && pending.full_scope) || *baseline == after)
                        && !app
                            .record
                            .auto_enrollment
                            .as_ref()
                            .is_some_and(bundle::AutoEnrollment::has_failed_roots);
                    if !default && fully_confirmed {
                        target.last_confirmed_uploaded_generation =
                            target.last_confirmed_uploaded_generation.max(generation);
                        target.last_saved_at = Some(chrono::Utc::now().to_rfc3339());
                    }
                    // Publish only this destination, with the shared source index.
                    let mut next = app.record.clone();
                    next.update_destination(&target)?;
                    if totals.is_some() {
                        next.bundle_index_source = Some(bundle::write_index(
                            &after,
                            &next,
                            self.store.as_ref(),
                            &self.policy,
                        )?);
                    }
                    let mut scheduler = app.scheduler.clone();
                    scheduler.complete_destination(
                        work_id,
                        generation,
                        true,
                        fully_confirmed,
                        self.now(),
                        default,
                    )?;
                    if default && fully_confirmed {
                        scheduler.reset_autosave_event(completed_event);
                        next.last_saved_at = Some(chrono::Utc::now().to_rfc3339());
                    }
                    trackingresume::commit_completion(self, app, next, scheduler)?;
                    if default {
                        app.baseline = Some(baseline);
                        self.baseline_entries
                            .store(baseline_total, Ordering::Release);
                        self.baseline_path_bytes
                            .store(baseline_paths, Ordering::Release);
                    }
                    if let Some(totals) = totals {
                        let identity = app
                            .record
                            .bundle_index_source
                            .as_ref()
                            .unwrap()
                            .snapshot_identity
                            .clone();
                        self.install_current(app, Arc::new(after), &identity, totals);
                    }
                    confirmed = true;
                }
            }
        }
        if !confirmed {
            let mut scheduler = app.scheduler.clone();
            scheduler.complete_destination(
                work_id,
                generation,
                false,
                false,
                self.now(),
                default,
            )?;
            let metadata_only_cancel = !success
                && app.pending.as_ref().is_some_and(|pending| {
                    pending.awaiting_receipt
                        && pending.receipt.is_none()
                        && pending.receipt_evidence.is_none()
                });
            if metadata_only_cancel {
                trackingresume::commit_completion(self, app, app.record.clone(), scheduler)?;
            } else {
                // Prepared or uncertain work remains recoverable.
                app.scheduler = scheduler;
                if default && success {
                    app.record.error = Some(
                        "An immutable version was uploaded, but newer or uncertain local changes remain pending."
                            .into(),
                    );
                }
                app.pending = None;
                app.force_hash = true;
                self.persist(app)?;
            }
        }
        app.pending = None;
        app.force_hash = !(confirmed && receipt_backed);
        self.wake();
        Ok(json!({
            "workId": work_id, "generation": generation, "sourceConfirmed": confirmed,
            "reconciliationRequired": true, "software": app.record.sanitized()
        }))
    }
}

fn sync_record(app: &mut Runtime) {
    sync_record_fields(
        &mut app.record,
        &app.scheduler,
        app.authorization_paused,
        app.pending.is_some(),
    );
}

fn sync_record_fields(
    record: &mut TrackedSoftware,
    scheduler: &Scheduler,
    authorization_paused: bool,
    uploading: bool,
) {
    record.dirty_generation = scheduler.dirty_generation;
    record.last_confirmed_uploaded_generation = scheduler.last_confirmed_uploaded_generation;
    record.dirty = scheduler.content_dirty || scheduler.needs_reconcile;
    record.status = if authorization_paused {
        "needs_authorization"
    } else if scheduler.paused {
        "error"
    } else if uploading {
        "uploading"
    } else if record.error.is_some() {
        "error"
    } else if scheduler.needs_reconcile {
        "checking"
    } else if scheduler.content_dirty {
        "needs_backup"
    } else {
        "saved"
    }
    .into();
}

fn optional_string(value: &Value, name: &str) -> Result<Option<String>> {
    match value.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(string)) => Ok(Some(string.clone())),
        _ => bail!("{name} must be a string"),
    }
}

fn expected_files(selected: &BTreeSet<String>, captured: &Snapshot) -> Result<Value> {
    let mut files = Vec::with_capacity(selected.len());
    for id in selected {
        let Some(node) = captured.nodes.get(id) else {
            continue;
        };
        files.push(expected_node(id, node)?);
    }
    Ok(json!(files))
}

fn expected_node(id: &str, node: &model::Node) -> Result<Value> {
    if node.directory {
        Ok(json!({"id": id, "kind": "directory", "size": 0}))
    } else if let Some(link) = &node.link {
        Ok(json!({
            "id": id, "kind": "symlink", "size": 0,
            "linkTargetHash": blake3::hash(link.target.as_bytes()).to_hex().to_string(),
        }))
    } else {
        let hash = node
            .hash
            .as_ref()
            .context("captured file has no content hash")?;
        Ok(json!({"id": id, "fileHash": hash, "size": node.size}))
    }
}

fn validate_work_files(
    request: &Value,
    selected: &BTreeSet<String>,
    captured: &Snapshot,
) -> Result<()> {
    let ids = request["fileIds"]
        .as_array()
        .context("queued work lacks exact file IDs")?;
    let files = request["captureSource"]["expectedFiles"]
        .as_array()
        .context("queued work lacks expected native file evidence")?;
    let count = selected
        .iter()
        .filter(|id| captured.nodes.contains_key(*id))
        .count();
    ensure!(
        ids.len() == count && files.len() == count,
        "queued exact file set changed"
    );
    let selected = selected
        .iter()
        .filter_map(|id| captured.nodes.get(id).map(|node| (id, node)));
    for ((id, node), (given_id, file)) in selected.zip(ids.iter().zip(files)) {
        ensure!(
            given_id.as_str() == Some(id.as_str()) && file == &expected_node(id, node)?,
            "queued expected file contents or logical identity changed"
        );
    }
    Ok(())
}

#[cfg(test)]
mod materialization_progress_tests;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests;
