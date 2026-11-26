// SPDX-License-Identifier: GPL-3.0-only
//! Owned native observation admission and Tracker bridge. Native Rust only:
//! never dispatch this module with renderer records, paths, booleans or grants.
//!
//! Parent wiring: keep Option<ObservationSession> in the native tracking owner;
//! call start_if_enabled only after native policy activation/materialization,
//! use enabled=false in isolated development, and shutdown BEFORE Tracker.
//! A changed materialized root/executable set requires joined replacement.
#[cfg(windows)]
use crate::boundary as dto;
use anyhow::{anyhow, ensure, Context, Result};
#[cfg(any(unix, windows))]
use quicksave_noland::observation_control::{NativeIndexOwner, NativeIndexScope};
use quicksave_observation::{
    integration::{ObservationContext, TrackerBundleBinding},
    native, EvidenceSource, ExecutionState, GapReason, NativeFileIdentity, ObservationEngine,
    ObservationLimits, ObservationScope, ObservationSnapshot, ObservationWatermark,
    ObservationWorker, ScopeConsent, ScopeRequest, WorkerConfig,
};
use quicksave_state::WorkspaceStore;
use quicksave_tracking::{Tracker, TrackingPolicy};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
#[cfg(windows)]
use std::{sync::atomic::AtomicU64, time::Duration};

const MAX_APPS: usize = 4096;
const MAX_ROOTS: usize = 4096;
const MAX_AUTHORITY_BYTES: usize = 16 * 1024 * 1024;
const MAX_DIAGNOSTICS: usize = 256;
const MAX_EXCLUSIONS: usize = 256;

/// Native immutable evidence plus the actual installation->source-ID mappings.
/// The sink must remain bounded, must not reenter joined shutdown, and may record
/// APP_USES_PATH/loss facts, never infer ownership or expand a root grant.
/// This contains native path proofs and must NEVER be returned through IPC.
pub(super) type SourceGraphSink =
    Arc<dyn Fn(Arc<ObservationSnapshot>, Arc<[TrackerBundleBinding]>) -> Result<()> + Send + Sync>;

pub(super) struct ObservationSession {
    worker: Option<ObservationWorker>,
    shared: Arc<Shared>,
    store: Option<WorkspaceStore>,
}

struct Shared {
    stopping: AtomicBool,
    revoked: AtomicBool,
    admission_valid: AtomicBool,
    state: Mutex<Progress>,
}

struct Progress {
    state: &'static str,
    indexed: usize,
    inspected: usize,
    bound: usize,
    roots: usize,
    protected_files: usize,
    unconfirmed: usize,
    emitted: u64,
    callback_failures: u64,
    diagnostics: Vec<Value>,
    diagnostic_keys: BTreeSet<(String, String)>,
    omitted: u64,
    graph_bound: bool,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            state: "disabled",
            indexed: 0,
            inspected: 0,
            bound: 0,
            roots: 0,
            protected_files: 0,
            unconfirmed: 0,
            emitted: 0,
            callback_failures: 0,
            diagnostics: Vec::new(),
            diagnostic_keys: BTreeSet::new(),
            omitted: 0,
            graph_bound: false,
        }
    }
}

impl Shared {
    fn new(state: &'static str, graph_bound: bool) -> Arc<Self> {
        Arc::new(Self {
            stopping: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            admission_valid: AtomicBool::new(false),
            state: Mutex::new(Progress {
                state,
                graph_bound,
                ..Progress::default()
            }),
        })
    }
    fn diagnostic(&self, software: Option<&str>, code: &'static str) -> Result<()> {
        let software = software.unwrap_or("");
        ensure!(
            software.len() <= 512,
            "observation diagnostic ID exceeds bound"
        );
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?;
        let key = (software.to_owned(), code.to_owned());
        if state.diagnostic_keys.contains(&key) {
            return Ok(());
        }
        if state.diagnostics.len() == MAX_DIAGNOSTICS {
            state.omitted = state.omitted.saturating_add(1);
            return Ok(());
        }
        state.diagnostic_keys.insert(key);
        state.diagnostics.push(json!({
            "softwareId": if software.is_empty() { Value::Null } else { json!(software) },
            "code":code, "unconfirmed":true, "trackingAuthorityGranted":false,
        }));
        Ok(())
    }
}

#[derive(Clone)]
struct TrackingAuthority {
    scope: Value,
    grant: Value,
}

struct Consent {
    store: WorkspaceStore,
    shared: Arc<Shared>,
    expected_request_hash: String,
    policy_scope: Value,
    policy_grant: Value,
    tracking: Vec<TrackingAuthority>,
}

impl ScopeConsent for Consent {
    fn verify(&self, request: &ScopeRequest) -> Result<bool> {
        let result = self.verify_current(request);
        self.shared
            .admission_valid
            .store(result.as_ref().is_ok_and(|valid| *valid), Ordering::Release);
        result
    }
}

impl Consent {
    fn verify_current(&self, request: &ScopeRequest) -> Result<bool> {
        if self.shared.stopping.load(Ordering::Acquire)
            || self.shared.revoked.load(Ordering::Acquire)
        {
            return Ok(false);
        }
        if request.fingerprint()? != self.expected_request_hash {
            return Ok(false);
        }
        // No worker-wide/UI-projection cache. A fresh bounded read exists for
        // this one admission, and each MAC still checks its persistent native
        // nonce. This avoids one whole-state read per app or per open FD.
        let current = self.store.app_tracking_policy()?;
        if current.as_ref().is_none_or(|policy| {
            policy["policyScope"] != self.policy_scope || policy["policyGrant"] != self.policy_grant
        }) {
            self.shared.revoked.store(true, Ordering::Release);
            return Ok(false);
        }
        let view = self.store.read_snapshot()?;
        if !view.verify_grant(
            "app_tracking_policy",
            &self.policy_scope,
            &self.policy_grant,
        )? {
            self.shared.revoked.store(true, Ordering::Release);
            return Ok(false);
        }
        for authority in &self.tracking {
            if !view.verify_grant("tracking", &authority.scope, &authority.grant)? {
                self.shared.revoked.store(true, Ordering::Release);
                return Ok(false);
            }
        }
        // A concurrent state mutation is uncertainty, not authority to reuse
        // this view for a later poll/publication. No callback can publish clean.
        view.is_current()
    }
}

impl ObservationSession {
    /// Preferred native composition when the source engine has already
    /// registered the actual records. Source index import is an explicit parent
    /// materialization action, never a side effect of this worker/status path.
    #[cfg(unix)]
    pub(super) fn start_with_source_engine(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        excluded_paths: Vec<PathBuf>,
        protected_native_files: Vec<NativeFileIdentity>,
        engine: Arc<quicksave_noland::NativeEngine>,
    ) -> Result<Self> {
        let sink = native_source_graph_sink(
            store.clone(),
            tracker.clone(),
            engine,
            protected_native_files.clone(),
        )?;
        Self::start_with_protected_files(
            store,
            tracker,
            policy,
            excluded_paths,
            protected_native_files,
            Some(sink),
        )
    }

    /// Explicitly inert: does not read settings/vaults, start watchers, determine
    /// a user, or construct an ambient process source.
    #[cfg(test)]
    pub(super) fn disabled() -> Self {
        Self {
            worker: None,
            shared: Shared::new("disabled", false),
            store: None,
        }
    }

    /// Native policy owner only. No provider/default-provider access is needed.
    /// Unit tests cannot take this ambient source path.
    #[cfg(test)]
    pub(super) fn start(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        excluded_paths: Vec<PathBuf>,
    ) -> Result<Self> {
        Self::start_with_graph(store, tracker, policy, excluded_paths, None)
    }

    #[cfg(test)]
    pub(super) fn start_if_enabled(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        excluded_paths: Vec<PathBuf>,
        enabled: bool,
    ) -> Result<Self> {
        if !enabled {
            return Ok(Self::disabled());
        }
        Self::start(store, tracker, policy, excluded_paths)
    }

    #[cfg(test)]
    pub(super) fn start_with_graph(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        excluded_paths: Vec<PathBuf>,
        sink: Option<SourceGraphSink>,
    ) -> Result<Self> {
        Self::start_with_protected_files(store, tracker, policy, excluded_paths, vec![], sink)
    }

    /// Pass native IDs from the owner's ALREADY PINNED marker/key handles.
    /// This observer must not open excluded secrets just to discover their IDs.
    /// Names/paths alone cannot reject a hard-link alias with a different name.
    pub(super) fn start_with_protected_files(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        excluded_paths: Vec<PathBuf>,
        excluded_native_files: Vec<NativeFileIdentity>,
        sink: Option<SourceGraphSink>,
    ) -> Result<Self> {
        #[cfg(test)]
        {
            let _ = (
                store,
                tracker,
                policy,
                excluded_paths,
                excluded_native_files,
                sink,
            );
            anyhow::bail!(
                "ambient process observation is forbidden in tests; inject an evidence source"
            );
        }
        #[cfg(not(test))]
        Self::start_internal(
            store,
            tracker,
            policy,
            excluded_paths,
            excluded_native_files,
            None,
            sink,
            native::native_user_id,
            quicksave_observation::native_source,
            WorkerConfig::default(),
        )
    }

    #[cfg(test)]
    #[allow(
        clippy::too_many_arguments,
        reason = "injected native observation dependencies stay explicit"
    )]
    fn start_injected<F>(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        excluded_paths: Vec<PathBuf>,
        uid: u32,
        source: F,
        worker_config: WorkerConfig,
        sink: Option<SourceGraphSink>,
    ) -> Result<Self>
    where
        F: FnOnce(&ObservationScope) -> Result<Box<dyn EvidenceSource>>,
    {
        Self::start_internal(
            store,
            tracker,
            policy,
            excluded_paths,
            vec![],
            Some(uid),
            sink,
            || anyhow::bail!("injected observation must not query the ambient user"),
            source,
            worker_config,
        )
    }

    /// Synchronous owned startup, called on the parent's native blocking worker.
    /// A factory is invoked only AFTER current policy/grants and exact roots are
    /// verified. This is also the non-ambient injection seam used by unit tests.
    #[allow(clippy::too_many_arguments)]
    fn start_internal<U, F>(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        excluded_paths: Vec<PathBuf>,
        excluded_native_files: Vec<NativeFileIdentity>,
        injected_uid: Option<u32>,
        sink: Option<SourceGraphSink>,
        user: U,
        source: F,
        worker_config: WorkerConfig,
    ) -> Result<Self>
    where
        U: FnOnce() -> Result<u32>,
        F: FnOnce(&ObservationScope) -> Result<Box<dyn EvidenceSource>>,
    {
        // A missing/off policy must not unlock a device key just to display idle
        // state. Even an enabled plaintext setting is not the following grant.
        let document = store.document()?;
        ensure!(
            document
                .settings
                .app_tracking
                .as_ref()
                .is_some_and(|policy| policy.policy_scope.enabled),
            "explicit native app tracking policy is not enabled"
        );
        drop(document);
        ensure!(
            policy.excluded_paths.len() <= MAX_EXCLUSIONS
                && excluded_paths.len() <= MAX_EXCLUSIONS
                && excluded_native_files.len() <= MAX_EXCLUSIONS,
            "native observation protection input exceeds bounds"
        );
        let global = store
            .app_tracking_policy()?
            .context("native app tracking policy is invalid or revoked")?;
        let policy_scope = global["policyScope"].clone();
        let policy_grant = global["policyGrant"].clone();
        ensure!(
            store.verify_grant("app_tracking_policy", &policy_scope, &policy_grant)?,
            "native observer policy admission failed"
        );
        let uid = match injected_uid {
            Some(uid) => uid,
            None => user()?,
        };
        let shared = Shared::new("preparing", sink.is_some());
        let mut session = Self {
            worker: None,
            shared: shared.clone(),
            store: Some(store.clone()),
        };
        let mut request = ScopeRequest::new(
            format!("native-observation:{}", uuid::Uuid::new_v4()),
            uid,
            vec![],
            vec![],
        );
        let mut exclusions: BTreeSet<PathBuf> = policy
            .excluded_paths
            .into_iter()
            .chain(excluded_paths)
            .collect();
        for value in policy_scope["excludedPaths"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let path = PathBuf::from(
                value
                    .as_str()
                    .context("native policy exclusion is invalid")?,
            );
            ensure!(
                path.is_absolute(),
                "native policy exclusion must be absolute"
            );
            exclusions.insert(path);
        }
        ensure!(
            exclusions.len() <= MAX_EXCLUSIONS,
            "too many protected native observation paths"
        );
        request.excluded_paths = exclusions.into_iter().collect();
        request.excluded_native_files = excluded_native_files
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        shared
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?
            .protected_files = request.excluded_native_files.len();
        let bundles = tracker.bundles()?;
        ensure!(
            bundles.len() <= MAX_APPS,
            "materialized observation app count exceeds 4096"
        );
        shared
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?
            .indexed = bundles.len();
        let mut bindings = Vec::new();
        let mut authorities = Vec::new();
        let mut authority_bytes = 0usize;
        let mut app_ids = BTreeSet::new();
        let mut executables = BTreeSet::new();
        for bundle in bundles {
            let software = bundle["id"]
                .as_str()
                .context("materialized bundle ID missing")?;
            ensure!(
                !software.is_empty() && software.len() <= 512,
                "invalid materialized bundle ID"
            );
            shared
                .state
                .lock()
                .map_err(|_| anyhow!("observation progress lock failed"))?
                .inspected += 1;
            let prepared = (|| -> Result<Option<(TrackerBundleBinding, TrackingAuthority)>> {
                let record = tracker.bundle_record(software)?;
                let authority = tracker.root_authority(software)?;
                if record.pointer("/autoEnrollment/policyScope") != Some(&policy_scope)
                    || record.pointer("/autoEnrollment/policyGrant") != Some(&policy_grant)
                {
                    return Ok(None);
                }
                let Some(path) = record
                    .pointer("/sourceIdentity/canonical_executable")
                    .and_then(Value::as_str)
                else {
                    return Ok(None);
                };
                let executable = Path::new(path);
                ensure!(
                    executable.is_absolute() && path.len() <= 4096,
                    "native executable path is invalid"
                );
                ensure!(
                    !request
                        .excluded_paths
                        .iter()
                        .any(|excluded| executable.starts_with(excluded)),
                    "native executable is protected"
                );
                let verifier = |kind: &str, scope: &Value, grant: &Value| {
                    store.verify_grant(kind, scope, grant)
                };
                let binding = TrackerBundleBinding::from_native_records(
                    &record, &authority, executable, &verifier,
                )?;
                ensure!(
                    !request
                        .excluded_native_files
                        .contains(&NativeFileIdentity::from(
                            &binding.application().executable_stamp
                        )),
                    "native executable aliases a protected marker or private key"
                );
                let auth = TrackingAuthority {
                    scope: authority["scope"].clone(),
                    grant: authority["grant"].clone(),
                };
                Ok(Some((binding, auth)))
            })();
            let (binding, authority) = match prepared {
                Ok(Some(prepared)) => prepared,
                Ok(None) => {
                    shared.diagnostic(
                        Some(software),
                        "canonical_executable_or_current_policy_unconfirmed",
                    )?;
                    shared
                        .state
                        .lock()
                        .map_err(|_| anyhow!("observation progress lock failed"))?
                        .unconfirmed += 1;
                    continue;
                }
                Err(_) => {
                    shared.diagnostic(Some(software), "materialized_native_binding_unavailable")?;
                    shared
                        .state
                        .lock()
                        .map_err(|_| anyhow!("observation progress lock failed"))?
                        .unconfirmed += 1;
                    continue;
                }
            };
            // Ambiguous images are not attributed by title or basename. Fail the
            // whole observer rather than arbitrarily choosing the first app.
            if !app_ids.insert(binding.app_id().to_owned())
                || !executables.insert(binding.application().executable.clone())
            {
                return session.unavailable("ambiguous_native_bindings", Some(software));
            }
            let bytes = serde_json::to_vec(&authority.scope)?
                .len()
                .checked_add(serde_json::to_vec(&authority.grant)?.len())
                .context("native authority size overflow")?;
            authority_bytes = authority_bytes
                .checked_add(bytes)
                .context("native authority size overflow")?;
            if authority_bytes > MAX_AUTHORITY_BYTES {
                return session.unavailable("native_authority_memory_limit", Some(software));
            }
            let new_roots = binding
                .roots()
                .iter()
                .filter(|root| !request.roots.iter().any(|old| old.id == root.id))
                .count();
            if request.roots.len().saturating_add(new_roots) > MAX_ROOTS {
                return session.unavailable("global_observation_root_limit_4096", Some(software));
            }
            if binding.append_to_scope(&mut request).is_err() {
                return session.unavailable("exact_scope_collision_or_limit", Some(software));
            }
            authorities.push(authority);
            bindings.push(binding);
            let mut progress = shared
                .state
                .lock()
                .map_err(|_| anyhow!("observation progress lock failed"))?;
            progress.bound = bindings.len();
            progress.roots = request.roots.len();
        }
        if bindings.is_empty() {
            return session.unavailable("no_confirmed_native_executable", None);
        }
        let request_hash = match request.fingerprint() {
            Ok(hash) => hash,
            Err(_) => return session.unavailable("observation_scope_byte_limit", None),
        };
        // Exact derived request + the real current policy and tracking MACs.
        // This native-only constructor accepts no incoming request, so there
        // is no separate root grant or per-session vault registry growth.
        let callback_policy_scope = policy_scope.clone();
        let callback_policy_grant = policy_grant.clone();
        let consent: Arc<dyn ScopeConsent> = Arc::new(Consent {
            store: store.clone(),
            shared: shared.clone(),
            expected_request_hash: request_hash,
            policy_scope,
            policy_grant,
            tracking: authorities,
        });
        let limits = ObservationLimits {
            max_roots: MAX_ROOTS,
            max_applications: MAX_APPS,
            max_poll_interval_ms: 60_000,
            ..ObservationLimits::default()
        };
        let scope = match ObservationScope::approve_with_limits(request, consent, &limits) {
            Ok(scope) => scope,
            Err(_) => {
                return session
                    .unavailable("native_scope_identity_permission_or_handle_limit", None)
            }
        };
        let context = scope.context();
        let source = match source(&scope) {
            Ok(source) => source,
            Err(_) => return session.unavailable("native_process_source_unavailable", None),
        };
        let engine = ObservationEngine::new(scope, source, limits)?;
        let bindings: Arc<[TrackerBundleBinding]> = bindings.into();
        let by_app: BTreeMap<_, _> = bindings
            .iter()
            .enumerate()
            .map(|(index, binding)| (binding.app_id().to_owned(), index))
            .collect();
        let callback_shared = shared.clone();
        let callback = Arc::new(move |snapshot: Arc<ObservationSnapshot>| {
            process_snapshot(
                &store,
                &tracker,
                &bindings,
                &by_app,
                &context,
                &callback_policy_scope,
                &callback_policy_grant,
                &callback_shared,
                snapshot,
                sink.as_ref(),
            )
        });
        let worker = match ObservationWorker::start(engine, worker_config, callback) {
            Ok(worker) => worker,
            Err(_) => return session.unavailable("native_observation_worker_unavailable", None),
        };
        session.worker = Some(worker);
        shared
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?
            .state = "observing_incomplete";
        Ok(session)
    }

    fn unavailable(self, code: &'static str, software: Option<&str>) -> Result<Self> {
        self.shared.diagnostic(software, code)?;
        self.shared
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?
            .state = code;
        Ok(self)
    }

    /// Cached, bounded, path/grant-free metadata. No Tracker scan, store/vault
    /// read, process probe or file inventory is performed by a UI/status query.
    pub(super) fn status(&self) -> Result<Value> {
        let progress = self
            .shared
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?;
        let snapshot = self
            .worker
            .as_ref()
            .map(ObservationWorker::snapshot)
            .transpose()?;
        let watermark = self.watermark();
        let running = watermark
            .as_ref()
            .is_some_and(|watermark| !watermark.stopped);
        let revoked = self.shared.revoked.load(Ordering::Acquire);
        let admission_valid = self.shared.admission_valid.load(Ordering::Acquire);
        let admitted = self.worker.is_some()
            && admission_valid
            && !revoked
            && !self.shared.stopping.load(Ordering::Acquire);
        let mut status = json!({
            "enabled":admitted, "running":running, "state":progress.state,
            "policyAuthority":if self.store.is_none() {"not_checked"} else if revoked {"revoked_or_replaced"} else if !admission_valid {"last_poll_not_admitted"} else {"last_native_verification_succeeded"},
            "completeness":"unknown", "applicationAtomic":false,
            "observationsAreHints":true, "clean":false, "cloudWrite":false,
            "indexedBundles":progress.indexed, "inspectedBundles":progress.inspected,
            "preparedBindings":progress.bound,
            "boundBundles":if self.worker.is_some() {progress.bound} else {0},
            "unboundBundles":progress.indexed.saturating_sub(if self.worker.is_some() {progress.bound} else {0}),
            "observedBundles":0,
            "unconfirmedBundles":progress.unconfirmed,
            "unprocessedBundles":progress.indexed.saturating_sub(progress.inspected),
            "preparedLogicalRoots":progress.roots,
            "logicalRoots":if self.worker.is_some() {progress.roots} else {0},
            "emittedHints":progress.emitted,
            "callbackFailures":progress.callback_failures,
            "diagnostics":progress.diagnostics, "omittedDiagnostics":progress.omitted,
            "limits":{"applications":MAX_APPS,"logicalRoots":MAX_ROOTS,
                "authorityBytes":MAX_AUTHORITY_BYTES,"diagnostics":MAX_DIAGNOSTICS,
                "selectedLeaves":16384,"scopePathBytes":16*1024*1024,"serializedScopeBytes":64*1024*1024},
            "sourceGraphBridge":if !progress.graph_bound {"not_bound"} else if self.worker.is_some() {"callback_bound"} else {"configured_inactive"},
            "trackerGapInvalidation":"unavailable_no_public_overflow_api",
            "gapDelivery":"authenticated_change_hint_with_unknown_reasons",
            "protectedFileIdentities":"native_owner_supplied_only",
            "protectedNativeFileCount":progress.protected_files,
            "incomplete":true,
        });
        if let Some(snapshot) = snapshot {
            status["observedBundles"] = json!(snapshot
                .applications
                .iter()
                .filter(|app| app.registered_identity
                    && (app
                        .active_sessions
                        .iter()
                        .any(|session| session.currently_observed)
                        || !app.ended_sessions.is_empty()))
                .count());
            status["pollEpoch"] = json!(snapshot.epoch);
            status["uncertaintyEpoch"] = json!(snapshot.uncertainty_epoch);
            status["lastPollMs"] = json!(snapshot.observed_at_ms);
            status["source"] = serde_json::to_value(&snapshot.source)?;
            status["unknownReasons"] = serde_json::to_value(&snapshot.gaps)?;
            status["runningProcessesObserved"] = json!(snapshot
                .applications
                .iter()
                .filter(
                    |app| app.registered_identity && app.execution_state == ExecutionState::Running
                )
                .map(|app| app
                    .active_sessions
                    .iter()
                    .filter(|session| session.currently_observed)
                    .count())
                .sum::<usize>());
            status["openFileEvidence"] = json!(snapshot.files.len());
            status["unconfirmedProcesses"] = json!(snapshot
                .applications
                .iter()
                .filter(|app| !app.registered_identity)
                .map(|app| app
                    .active_sessions
                    .iter()
                    .filter(|session| session.currently_observed)
                    .count())
                .sum::<usize>());
            status["pendingAssociationReview"] = json!(snapshot
                .applications
                .iter()
                .filter(|app| !app.registered_identity)
                .map(|app| app.root_candidates.len())
                .sum::<usize>());
        }
        if let Some(watermark) = watermark {
            status["pendingLoss"] = json!(watermark.pending_loss);
            if watermark.stopped {
                status["observedBundles"] = json!(0);
                status["runningProcessesObserved"] = json!(0);
                status["unconfirmedProcesses"] = json!(0);
                status["openFileEvidence"] = json!(0);
            }
        }
        if revoked {
            status["state"] = json!("policy_revoked");
        }
        Ok(status)
    }

    /// Stops callback admission and joins/drains the sole native worker. No app data,
    /// provider, tracking policy, saved version or index is removed.
    pub(super) fn shutdown(&self) -> Result<()> {
        self.shared.stopping.store(true, Ordering::Release);
        if let Some(worker) = &self.worker {
            worker.shutdown()?;
        }
        self.shared
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?
            .state = "stopped";
        Ok(())
    }

    /// Native capture-fence input, never a saved/clean proof or UI authority.
    pub(super) fn watermark(&self) -> Option<ObservationWatermark> {
        let mut watermark = self.worker.as_ref()?.watermark();
        if self.shared.stopping.load(Ordering::Acquire)
            || self.shared.revoked.load(Ordering::Acquire)
            || !self.shared.admission_valid.load(Ordering::Acquire)
        {
            watermark.pending_loss = true;
        }
        Some(watermark)
    }

    #[cfg(test)]
    pub(super) fn request_reconcile(&self) -> Result<()> {
        self.worker
            .as_ref()
            .context("native observation is inactive")?
            .request_reconcile()
    }
}

impl Drop for ObservationSession {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "bounded native snapshot ownership and verification inputs stay explicit"
)]
fn process_snapshot(
    store: &WorkspaceStore,
    tracker: &Tracker,
    bindings: &Arc<[TrackerBundleBinding]>,
    by_app: &BTreeMap<String, usize>,
    context: &ObservationContext,
    policy_scope: &Value,
    policy_grant: &Value,
    shared: &Shared,
    snapshot: Arc<ObservationSnapshot>,
    sink: Option<&SourceGraphSink>,
) -> Result<()> {
    if shared.stopping.load(Ordering::Acquire) || shared.revoked.load(Ordering::Acquire) {
        return Ok(());
    }
    let current = store.app_tracking_policy()?;
    if current.as_ref().is_none_or(|current| {
        &current["policyScope"] != policy_scope || &current["policyGrant"] != policy_grant
    }) {
        shared.revoked.store(true, Ordering::Release);
        shared.diagnostic(None, "native_policy_revoked_or_replaced")?;
        return Ok(());
    }
    let mut failed = false;
    let unknown: Vec<_> = snapshot.gaps.iter().map(|gap| gap.reason).collect();
    for app in snapshot
        .applications
        .iter()
        .filter(|app| app.registered_identity && !app.capture_triggers.is_empty())
    {
        let Some(index) = by_app.get(&app.app_id) else {
            continue;
        };
        let binding = &bindings[*index];
        let result = (|| -> Result<()> {
            let record = tracker.bundle_record(binding.software_id())?;
            let authority = tracker.root_authority(binding.software_id())?;
            let verify =
                |kind: &str, scope: &Value, grant: &Value| store.verify_grant(kind, scope, grant);
            binding.validate_current(&record, &authority, &verify)?;
            if shared.stopping.load(Ordering::Acquire) || shared.revoked.load(Ordering::Acquire) {
                return Ok(());
            }
            let event = if let Some(hint) = binding.hint(&snapshot, context)? {
                let grant = store.issue_grant("tracking_observation", hint.scope())?;
                let mut event = hint.into_event(grant);
                event["nativeObservation"]["unknownReasons"] = serde_json::to_value(&unknown)?;
                event
            } else {
                // A real observer gap is evidence of uncertainty even when no
                // process survived long enough for a generation proof. Do not
                // fabricate app_open/app_close or a session-generation hash.
                if !snapshot.gaps.iter().any(|gap| actionable_gap(gap.reason)) {
                    return Ok(());
                }
                let roots: BTreeSet<_> =
                    binding.roots().iter().map(|root| root.id.clone()).collect();
                let scope = json!({"version":1,"softwareId":binding.software_id(),"appId":binding.app_id(),
                    "kind":"change_hint","rootIds":roots,
                    "trackingScopeHash":blake3::hash(&serde_json::to_vec(&authority["scope"])?).to_hex().to_string()});
                let grant = store.issue_grant("tracking_observation", &scope)?;
                json!({"softwareId":binding.software_id(),"appId":binding.app_id(),"kind":"change_hint",
                    "rootIds":roots,"scope":scope,"grant":grant,
                    "nativeObservation":{"epoch":snapshot.epoch,"kind":"observation_gap",
                        "processGeneration":null,"unknownReasons":unknown,"completeness":"unknown",
                        "clean":false,"applicationAtomic":false,"requiresReconciliation":true}})
            };
            let admitted = tracker.observe_application(&event)?;
            ensure!(
                admitted["reconciliationRequired"] == true && admitted["cloudWrite"] == false,
                "native tracking did not admit an uncertainty hint"
            );
            let mut progress = shared
                .state
                .lock()
                .map_err(|_| anyhow!("observation progress lock failed"))?;
            progress.emitted = progress.emitted.saturating_add(1);
            Ok(())
        })();
        if result.is_err() {
            failed = true;
            shared.diagnostic(
                Some(binding.software_id()),
                "native_observation_binding_changed_or_delivery_failed",
            )?;
        }
    }
    if !failed && !shared.stopping.load(Ordering::Acquire) {
        if let Some(sink) = sink {
            if sink(snapshot, bindings.clone()).is_err() {
                failed = true;
                shared.diagnostic(None, "source_graph_bridge_failed")?;
            }
        }
    }
    if failed {
        let mut progress = shared
            .state
            .lock()
            .map_err(|_| anyhow!("observation progress lock failed"))?;
        progress.callback_failures = progress.callback_failures.saturating_add(1);
        anyhow::bail!("native observation delivery is uncertain; reconciliation is required");
    }
    Ok(())
}

fn actionable_gap(reason: GapReason) -> bool {
    !matches!(
        reason,
        GapReason::PollingCannotObserveShortLivedOpens | GapReason::PollingCannotObserveExecAndBack
    )
}

/// Authenticated, bounded actual No Land DB sink. The source bridge independently
/// verifies current policy/tracking MACs, native registration and exact paths.
/// No runtime/preflight, provider, capture, index walk, content hash or Linux
/// collector is requested here. Windows source graph admission is not claimed.
#[cfg(unix)]
pub(super) fn native_source_graph_sink(
    store: WorkspaceStore,
    tracker: Arc<Tracker>,
    engine: Arc<quicksave_noland::NativeEngine>,
    protected_native_files: Vec<NativeFileIdentity>,
) -> Result<SourceGraphSink> {
    ensure!(
        protected_native_files.len() <= MAX_EXCLUSIONS,
        "source graph native protection bound exceeded"
    );
    let observer = uuid::Uuid::new_v4();
    let protected = serde_json::to_value(protected_native_files)?;
    Ok(Arc::new(move |snapshot, bindings| {
        for app in snapshot
            .applications
            .iter()
            .filter(|app| app.registered_identity)
        {
            let Some(binding) = bindings
                .iter()
                .find(|binding| binding.app_id() == app.app_id)
            else {
                continue;
            };
            let hints: Vec<_> = snapshot
                .unattributed_root_hints
                .iter()
                .filter(|id| binding.roots().iter().any(|root| &root.id == *id))
                .collect();
            if app.capture_triggers.is_empty() && hints.is_empty() {
                continue;
            }
            let record = tracker.bundle_record(binding.software_id())?;
            let authority = tracker.root_authority(binding.software_id())?;
            binding.validate_current(
                &record,
                &authority,
                &|kind: &str, scope: &Value, grant: &Value| store.verify_grant(kind, scope, grant),
            )?;
            let sessions: Vec<_> = app
                .active_sessions
                .iter()
                .map(|session| (session, false))
                .chain(app.ended_sessions.iter().map(|session| (session, true)))
                .collect();
            let scope_fingerprint = sessions
                .first()
                .map(|(session, _)| session.process.scope_fingerprint());
            let processes: Vec<Value> = sessions.iter().map(|(session,ended)|json!({
                "id":session.id,"proof":session.process,"current":session.currently_observed,
                "ended":ended,"nativeReason":format!("{:?}",session.boundary),
            })).collect();
            let files: Vec<_> = snapshot
                .files
                .iter()
                .filter(|file| file.process().app_id() == binding.app_id())
                .collect();
            let app_gaps: Vec<_> = snapshot
                .gaps
                .iter()
                .filter(|gap| {
                    gap.root_id
                        .as_deref()
                        .is_none_or(|id| binding.roots().iter().any(|root| root.id == id))
                })
                .collect();
            let mut gaps = serde_json::to_value(app_gaps)?
                .as_array()
                .context("native source gaps unavailable")?
                .clone();
            for root in hints {
                gaps.push(json!({"reason":"approved_unattributed_root_hint","root_id":root}));
            }
            ensure!(gaps.len() <= 128, "native source graph gap bound exceeded");
            let pages = files.len().max(1).div_ceil(256);
            for page in 0..pages {
                let start = (page * 256).min(files.len());
                let end = (start + 256).min(files.len());
                let observation = json!({
                    "version":1,"observerId":observer,"epoch":snapshot.epoch,"page":page,
                    "finalPage":page+1 == pages,"observedAtMs":snapshot.observed_at_ms,
                    "scopeFingerprint":scope_fingerprint,"source":snapshot.source,
                    "processes":processes,"files":files[start..end],"gaps":gaps,
                    "protectedNativeFiles":protected,"completeness":"unknown","clean":false,"applicationAtomic":false,
                });
                let scope = quicksave_noland::NativeEngine::native_observation_scope(
                    &record,
                    &authority,
                    &observation,
                )?;
                let grant = store.issue_grant("source_native_observation", &scope)?;
                let admitted = engine.native_observe_application(json!({
                    "record":record,"rootAuthority":authority,"observation":observation,"scope":scope,"grant":grant,
                }))?;
                ensure!(
                    admitted["requiresReconciliation"] == true
                        && admitted["coverageTrusted"] == false
                        && admitted["cloudWrite"] == false
                        && admitted["appId"] == binding.source_app_id()
                        && admitted["softwareInstanceId"] == binding.app_id()
                        && admitted["nativeFileUseFacts"].as_u64() == Some((end - start) as u64),
                    "actual native source DB did not acknowledge the uncertainty facts"
                );
            }
        }
        Ok(())
    }))
}

/// Private adapters close over the actual frozen Tracker owner; no JSON caller
/// can install these callbacks or substitute UI file listings for native stamps.
#[cfg(any(unix, windows))]
struct SourceMetadataIndexOwner {
    store: WorkspaceStore,
    tracker: Arc<Tracker>,
    scope: NativeIndexScope,
    protected: Vec<(u64, [u64; 2])>,
    frozen: Arc<quicksave_tracking::NativeMetadataIndex>,
    #[cfg(unix)]
    typed_nodes: Arc<Vec<quicksave_noland::capture_control::FrozenCaptureNode>>,
}

#[cfg(any(unix, windows))]
impl SourceMetadataIndexOwner {
    fn new(
        store: WorkspaceStore,
        tracker: Arc<Tracker>,
        scope: NativeIndexScope,
        protected: Vec<(u64, [u64; 2])>,
        frozen: Arc<quicksave_tracking::NativeMetadataIndex>,
    ) -> Result<Self> {
        #[cfg(unix)]
        let typed_nodes = Arc::new(load_typed_frozen_nodes(&frozen, &scope)?);
        Ok(Self {
            store,
            tracker,
            scope,
            protected,
            frozen,
            #[cfg(unix)]
            typed_nodes,
        })
    }

    /// Bridge integration point: collect pages first, then keep both native
    /// mutation guards alive through checked DB commit and owner bookkeeping.
    /// The bridge callback must use the borrowed workspace admission instead
    /// of reentering this owner or the ordinary WorkspaceStore methods.
    fn with_commit_admission(
        &self,
        scope: &NativeIndexScope,
        commit: &mut dyn FnMut(&Value, &quicksave_state::WorkspaceAdmission<'_>) -> Result<Value>,
    ) -> Result<Value> {
        ensure!(
            scope == &self.scope,
            "native source requested a different frozen metadata scope"
        );
        self.frozen.with_metadata_admission(|record, authority| {
            ensure!(
                source_index_scope(record)? == *scope,
                "actual native Tracker index identity/revision changed"
            );
            self.store.with_metadata_admission(|admission| {
                // The bridge performs the complete policy/root/sidecar verification
                // once in the DB precommit callback. This layer only composes and
                // retains the Tracker/workspace mutation guards through bookkeeping.
                commit(authority, admission)
            })
        })
    }
}

#[cfg(any(unix, windows))]
impl NativeIndexOwner for SourceMetadataIndexOwner {
    fn with_commit_admission(
        &self,
        scope: &NativeIndexScope,
        commit: &mut dyn FnMut(
            &Value,
            &dyn quicksave_noland::observation_control::NativeIndexCommitAuthority,
        ) -> Result<Value>,
    ) -> Result<Value> {
        SourceMetadataIndexOwner::with_commit_admission(self, scope, &mut |authority, admission| {
            commit(authority, admission)
        })
    }

    fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value> {
        ensure!(scope == &self.scope, "native source metadata scope changed");
        self.tracker.root_authority(&scope.software_id)
    }

    fn verify_current(&self, scope: &NativeIndexScope) -> Result<()> {
        ensure!(
            scope == &self.scope,
            "native source requested a different frozen metadata scope"
        );
        self.frozen.revalidate()?;
        let record = self.tracker.bundle_record(&scope.software_id)?;
        if record["bundleIndexSource"]["revisionId"] != scope.revision_id
            || record["bundleIndexSource"]["snapshotIdentity"] != scope.snapshot_identity
        {
            // Classify only through the frozen owner's fresh authority checks.
            // A changed root/grant/policy is not a retryable metadata race.
            self.frozen.revalidate()?;
        }
        ensure!(
            record["appId"] == scope.instance_id
                && record["sourceIdentity"]["app_id"] == scope.app_id
                && record["bundleIndexSource"]["revisionId"] == scope.revision_id
                && record["bundleIndexSource"]["snapshotIdentity"] == scope.snapshot_identity
                && record["bundleIndexSource"]["trackingScopeHash"] == scope.tracking_scope_hash,
            "actual native Tracker index identity/revision changed"
        );
        let current = self
            .store
            .app_tracking_policy()?
            .context("native source index policy is absent or revoked")?;
        ensure!(
            current["policyScope"] == record["autoEnrollment"]["policyScope"]
                && current["policyGrant"] == record["autoEnrollment"]["policyGrant"],
            "native source index policy changed"
        );
        let authority = self.tracker.root_authority(&scope.software_id)?;
        ensure!(
            self.store
                .verify_grant("tracking", &authority["scope"], &authority["grant"])?,
            "native source index tracking MAC is revoked"
        );
        Ok(())
    }

    fn protected_file_ids(&self) -> Result<Vec<(u64, [u64; 2])>> {
        Ok(self.protected.clone())
    }

    fn node_page(
        &self,
        scope: &NativeIndexScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<quicksave_noland::capture_control::FrozenCaptureNode>> {
        ensure!(
            scope == &self.scope && limit > 0 && limit <= 256 && offset <= scope.node_count,
            "native source metadata page exceeds its frozen scope"
        );
        #[cfg(windows)]
        {
            use quicksave_tracking::NativeMetadataNodeKind;
            let page = self.frozen.frozen_node_page_for_admission(offset, limit)?;
            ensure!(
                page.node_count == scope.node_count
                    && page.revision_id == scope.revision_id
                    && page.metadata_identity == scope.snapshot_identity,
                "native frozen page scope changed"
            );
            return page
                .nodes
                .into_iter()
                .map(|node| {
                    let kind = match node.kind {
                        NativeMetadataNodeKind::File => "file",
                        NativeMetadataNodeKind::Directory => "directory",
                        NativeMetadataNodeKind::Symlink => {
                            anyhow::bail!("Windows native metadata rejects symbolic links")
                        }
                    };
                    Ok(quicksave_noland::capture_control::FrozenCaptureNode {
                        id: node.id.to_owned(),
                        root_id: node.root_id.to_owned(),
                        logical_root: String::new(),
                        path: node.path.to_owned(),
                        kind: kind.into(),
                        size: node.size,
                        stamp: node.stamp.clone(),
                        link_target_hash: None,
                    })
                })
                .collect();
        }
        #[cfg(unix)]
        {
            ensure!(
                self.typed_nodes.len() == scope.node_count,
                "typed frozen metadata count changed"
            );
            Ok(self
                .typed_nodes
                .iter()
                .skip(offset)
                .take(limit)
                .cloned()
                .collect())
        }
    }
}

#[cfg(unix)]
fn load_typed_frozen_nodes(
    frozen: &quicksave_tracking::NativeMetadataIndex,
    scope: &NativeIndexScope,
) -> Result<Vec<quicksave_noland::capture_control::FrozenCaptureNode>> {
    const PAGE: usize = 500;
    const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;
    let mut nodes = Vec::with_capacity(scope.node_count.min(4096));
    let mut retained = 0usize;
    while nodes.len() < scope.node_count {
        let offset = nodes.len();
        let limit = PAGE.min(scope.node_count - offset);
        let page = frozen.node_page(offset, limit)?;
        ensure!(
            page["revisionId"] == scope.revision_id
                && page["metadataIdentity"] == scope.snapshot_identity
                && page["nodeCount"].as_u64() == Some(scope.node_count as u64)
                && page["offset"].as_u64() == Some(offset as u64)
                && page["metadataOnly"] == true
                && page["fileStateTrust"] == "VERIFY_REQUIRED"
                && page["reconciliationRequired"] == true
                && page["saved"] == false,
            "actual frozen native Tracker page changed identity or trust"
        );
        let rows = page["nodes"]
            .as_array()
            .context("actual frozen native nodes are unavailable")?;
        ensure!(
            rows.len() == limit,
            "actual frozen native page count changed"
        );
        for node in rows {
            let text = |key: &str, bound: usize| -> Result<String> {
                let text = node[key]
                    .as_str()
                    .context("actual frozen native node field is missing")?;
                ensure!(
                    !text.is_empty() && text.len() <= bound && !text.chars().any(char::is_control),
                    "actual frozen native node field exceeds bounds"
                );
                Ok(text.into())
            };
            ensure!(
                node.get("fileHash").is_none(),
                "metadata import cannot accept a predicted content hash"
            );
            let root = text("rootId", 512)?;
            let typed = quicksave_noland::capture_control::FrozenCaptureNode {
                id: text("id", 512)?,
                root_id: root.clone(),
                logical_root: quicksave_noland::native_capture_root_token(&scope.app_id, &root)?,
                path: text("path", 4096)?,
                kind: text("kind", 32)?,
                size: node["size"]
                    .as_u64()
                    .context("actual native metadata node size is missing")?,
                stamp: serde_json::from_value(node["stamp"].clone())
                    .context("actual native metadata node requires its full original stamp")?,
                link_target_hash: node
                    .get("linkTargetHash")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            };
            for length in [
                typed.id.len(),
                typed.root_id.len(),
                typed.logical_root.len(),
                typed.path.len(),
                typed.kind.len(),
                typed.link_target_hash.as_ref().map_or(0, String::len),
                256,
            ] {
                retained = retained
                    .checked_add(length)
                    .filter(|bytes| *bytes <= MAX_RETAINED_BYTES)
                    .context("typed frozen metadata retention bound exceeded")?;
            }
            nodes.push(typed);
        }
    }
    ensure!(
        frozen.node_page(scope.node_count, 1)?["nodes"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "actual frozen native index has undeclared terminal nodes"
    );
    Ok(nodes)
}

#[cfg(any(unix, windows))]
#[derive(Default)]
struct SourceIndexRegistration {
    indexed: usize,
    summaries: Vec<Value>,
    #[cfg(windows)]
    scopes: BTreeMap<String, AcknowledgedSource>,
    diagnostics: Vec<Value>,
    omitted: usize,
    canonical: BTreeSet<String>,
    imported_nodes: u64,
}

#[cfg(any(unix, windows))]
impl SourceIndexRegistration {
    fn acknowledge(&mut self, summary: Value) -> Result<()> {
        self.canonical.insert(
            summary["sourceAppId"]
                .as_str()
                .context("actual source app acknowledgment missing")?
                .to_owned(),
        );
        self.imported_nodes = self
            .imported_nodes
            .checked_add(
                summary["sourceIndexedNodes"]
                    .as_u64()
                    .context("actual source index node acknowledgment missing")?,
            )
            .context("native source node count overflow")?;
        self.summaries.push(summary);
        Ok(())
    }

    fn failure(&mut self, software: &str, name: &Value, stage: &str, error: &anyhow::Error) {
        #[cfg(windows)]
        if cfg!(debug_assertions)
            && std::env::var_os("QUICKSAVE_DEV_SCAN_DIAGNOSTICS").as_deref()
                == Some(std::ffi::OsStr::new("1"))
        {
            eprintln!(
                "[QuickSave source-index] {stage}: {}",
                source_index_failure_reason(error)
            );
        }
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            self.diagnostics.push(
                json!({"softwareId":software,"code":"native_source_index_unavailable_or_changed",
                "stage":stage,"reason":source_index_failure_reason(error),"name":name,
                "sourceIndexMaterialized":false,"requiresReconciliation":true}),
            );
        } else {
            self.omitted += 1;
        }
    }

    fn report(&self) -> Value {
        json!({"indexedBundles":self.indexed,"sourceIndexedInstances":self.summaries.len(),
            "sourceCanonicalApps":self.canonical.len(),"sourceIndexedNodes":self.imported_nodes,
            "diagnostics":self.diagnostics,"omittedDiagnostics":self.omitted,
            "incomplete":!self.diagnostics.is_empty() || self.omitted > 0,
            "fileStateTrust":"VERIFY_REQUIRED","coverageTrusted":false,"complete":false,"saved":false,"cloudWrite":false})
    }
}

/// Explicit native materialization, never a status/file-list poll.
#[cfg(any(unix, windows))]
pub(super) fn materialize_source_indices(
    store: WorkspaceStore,
    tracker: Arc<Tracker>,
    engine: Arc<quicksave_noland::NativeEngine>,
    protected_native_files: Vec<NativeFileIdentity>,
) -> Result<Value> {
    #[cfg(windows)]
    {
        WindowsSourceHandoff::new(
            store,
            engine,
            protected_native_files,
            None,
            #[cfg(test)]
            None,
        )
        .finish(&tracker)
    }
    #[cfg(unix)]
    {
        let policy = verified_source_policy(&store, &protected_native_files)?;
        let bundles = tracker.bundles()?;
        ensure!(
            bundles.len() <= MAX_APPS,
            "native metadata app count exceeds bound"
        );
        let mut registration = SourceIndexRegistration {
            indexed: bundles.len(),
            ..Default::default()
        };
        for bundle in bundles {
            let software = source_candidate_id(&bundle)?;
            let (stage, result) = prepare_source_index(
                &store,
                &tracker,
                &engine,
                &policy,
                &protected_native_files,
                software,
            );
            match result {
                Ok(summary) => registration.acknowledge(summary)?,
                Err(error) => registration.failure(software, &bundle["name"], stage, &error),
            }
        }
        Ok(registration.into_report())
    }
}

#[cfg(any(unix, windows))]
fn verified_source_policy(
    store: &WorkspaceStore,
    protected_native_files: &[NativeFileIdentity],
) -> Result<Value> {
    ensure!(
        protected_native_files.len() <= MAX_EXCLUSIONS,
        "native metadata protection bound exceeded"
    );
    let document = store.document()?;
    ensure!(
        document
            .settings
            .app_tracking
            .as_ref()
            .is_some_and(|policy| policy.policy_scope.enabled),
        "native metadata import requires explicit enabled app tracking policy"
    );
    drop(document);
    let policy = store
        .app_tracking_policy()?
        .context("native metadata import policy is invalid or revoked")?;
    ensure!(
        store.verify_grant(
            "app_tracking_policy",
            &policy["policyScope"],
            &policy["policyGrant"]
        )?,
        "native metadata import policy MAC is invalid"
    );
    Ok(policy)
}

#[cfg(unix)]
type PreparedSource = Value;

#[cfg(any(unix, windows))]
fn prepare_source_index(
    store: &WorkspaceStore,
    tracker: &Arc<Tracker>,
    engine: &quicksave_noland::NativeEngine,
    policy: &Value,
    protected_native_files: &[NativeFileIdentity],
    software: &str,
    #[cfg(windows)] census: Option<&FreshSourceCensus>,
) -> (&'static str, Result<PreparedSource>) {
    let mut stage = "load_verified_record";
    #[cfg(windows)]
    let mut census = census;
    let result = retry_metadata_revision(|| {
        #[cfg(windows)]
        let census = census.take();
        stage = "load_verified_record";
        let preflight = tracker.preflight_metadata_index(software)?;
        let record = preflight.record;
        stage = "bind_index_scope";
        let scope = source_index_scope(&record)?;
        stage = "verify_current_policy";
        let authority = preflight.authority;
        ensure!(
            record["autoEnrollment"]["policyScope"] == policy["policyScope"]
                && record["autoEnrollment"]["policyGrant"] == policy["policyGrant"]
                && store.verify_grant("tracking", &authority["scope"], &authority["grant"])?,
            "native index instance/current policy authority changed"
        );
        let frozen = preflight.index;
        // An older census is not authority for a newer preflight. The ordinary
        // checked native preparation path can verify that newer revision.
        #[cfg(windows)]
        let census = census.filter(|(_, proof)| proof.matches(&frozen));
        stage = "verify_frozen_header";
        let header = preflight.header;
        ensure!(
            header["version"] == 1
                && header["softwareId"] == scope.software_id
                && header["appId"] == scope.app_id
                && header["instanceId"] == scope.instance_id
                && header["revisionId"] == scope.revision_id
                && header["snapshotIdentity"] == scope.snapshot_identity
                && header["trackingScopeHash"] == scope.tracking_scope_hash
                && header["nodeCount"].as_u64() == Some(scope.node_count as u64)
                && header["metadataOnly"] == true
                && header["fileStateTrust"] == "VERIFY_REQUIRED"
                && header["reconciliationRequired"] == true
                && header["coverageTrusted"] == false
                && header["complete"] == false
                && header["saved"] == false
                && header["cloudWrite"] == false,
            "actual frozen index header does not match exact native instance/trust"
        );
        let owner = Arc::new(SourceMetadataIndexOwner::new(
            store.clone(),
            tracker.clone(),
            scope.clone(),
            protected_native_files
                .iter()
                .map(|id| (id.device, id.file_id))
                .collect(),
            frozen,
        )?);
        #[cfg(unix)]
        {
            stage = "verify_frozen_owner";
            owner.verify_current(&scope)?;
        }
        stage = "register_source_roots";
        engine.register_materialized(&record)?;
        stage = "import_source_index";
        #[cfg(windows)]
        {
            let prepared = match census {
                Some((_, evidence)) => engine.prepare_fresh_windows_index(&record, owner.clone(), &owner.frozen, evidence),
                None => engine.prepare_native_index(&record, owner.clone()),
            }.inspect_err(|error| {
                    if let Some(failure) = error.downcast_ref::<quicksave_noland::observation_control::NativeIndexImportFailure>() {
                        stage = failure.stage();
                    }
                })?;
            ensure!(
                prepared.scope() == &scope,
                "prepared native source scope changed"
            );
            Ok((prepared, owner))
        }
        #[cfg(unix)]
        {
            let imported = engine
                .native_materialize_index(record, owner)
                .inspect_err(|error| {
                    if let Some(failure) = error.downcast_ref::<
                    quicksave_noland::observation_control::NativeIndexImportFailure>() {
                    stage = failure.stage();
                    // Only a static, redacted stage: never backend bodies,
                    // paths, record JSON, grant contents or credential errors.
                    eprintln!("[QuickSave source-index] {}", stage);
                }
                })?;
            stage = "verify_source_acknowledgement";
            ensure!(
                imported["softwareId"] == scope.software_id
                    && imported["sourceAppId"] == scope.app_id
                    && imported["softwareInstanceId"] == scope.instance_id
                    && imported["revisionId"] == scope.revision_id
                    && imported["sourceIndexedNodes"].as_u64() == Some(scope.node_count as u64)
                    && imported["sourceIndexMaterialized"] == true
                    && imported["metadataOnly"] == true
                    && imported["fileStateTrust"] == "VERIFY_REQUIRED"
                    && imported["coverageTrusted"] == false
                    && imported["complete"] == false
                    && imported["saved"] == false
                    && imported["cloudWrite"] == false,
                "actual source DB did not acknowledge frozen metadata import"
            );
            Ok(imported)
        }
    });
    (stage, result)
}

#[cfg(any(unix, windows))]
impl SourceIndexRegistration {
    fn into_report(mut self) -> Value {
        self.summaries
            .sort_by(|a, b| a["softwareId"].as_str().cmp(&b["softwareId"].as_str()));
        let mut report = self.report();
        report["instances"] = json!(self.summaries);
        report
    }
}

#[cfg(any(unix, windows))]
fn source_candidate_id(bundle: &Value) -> Result<&str> {
    let id = bundle["id"]
        .as_str()
        .context("actual native bundle ID is missing")?;
    ensure!(
        !id.is_empty() && id.len() <= 512 && !id.chars().any(char::is_control),
        "actual native bundle ID exceeds bound"
    );
    Ok(id)
}

#[cfg(windows)]
type PreparedSource = (
    quicksave_noland::observation_control::PreparedNativeIndex,
    Arc<SourceMetadataIndexOwner>,
);
#[cfg(windows)]
type SourcePreparation = (String, Value, &'static str, Result<PreparedSource>);
#[cfg(windows)]
pub(super) type FreshSourceCensus = (
    Arc<quicksave_tracking::NativeMetadataIndex>,
    quicksave_tracking::FreshWindowsMetadataIndex,
);
#[cfg(windows)]
type SourceJob = (usize, String, Value, Option<FreshSourceCensus>);
#[cfg(windows)]
type SourceProgress = Arc<dyn Fn(Value) + Send + Sync>;
#[cfg(windows)]
pub(super) type SourceAcknowledgement = Arc<dyn Fn(&AcknowledgedSource, bool) + Send + Sync>;

#[cfg(windows)]
#[derive(Clone, PartialEq, Eq)]
pub(super) struct AcknowledgedSource {
    pub scope: NativeIndexScope,
    pub provider_id: Option<String>,
    pub tracking_grant_digest: String,
}
#[cfg(all(test, windows))]
pub(super) type WindowsSourcePrepareHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Shared only by the saved-index startup pass; workers record numbers, never log.
#[cfg(windows)]
#[derive(Default)]
pub(super) struct WindowsStartupSourceTimings {
    prepare_attempts: AtomicU64,
    prepare_us: AtomicU64,
    commit_batch_us: AtomicU64,
    db_transactions: AtomicU64,
    db_reused_apps: AtomicU64,
    db_writer_acquire_us: AtomicU64,
    sql_us: AtomicU64,
}

#[cfg(windows)]
impl WindowsStartupSourceTimings {
    pub(super) fn log(&self, wall: Duration, policy_preflight: Duration) {
        let _ = self.write_summary(std::io::stderr().lock(), wall, policy_preflight);
    }

    fn write_summary(
        &self,
        mut output: impl std::io::Write,
        wall: Duration,
        policy_preflight: Duration,
    ) -> std::io::Result<()> {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        writeln!(
            output,
            "[QuickSave startup indexing] phase=resume startup_wall_us={} policy_preflight_us={} source_prepare_attempts={} source_prepare_us={} source_commit_batch_us={} db_transactions={} db_reused_apps={} db_writer_acquire_us={} sql_us={}",
            wall.as_micros(),
            policy_preflight.as_micros(),
            read(&self.prepare_attempts),
            read(&self.prepare_us),
            read(&self.commit_batch_us),
            read(&self.db_transactions),
            read(&self.db_reused_apps),
            read(&self.db_writer_acquire_us),
            read(&self.sql_us),
        )
    }
}

#[cfg(all(test, windows))]
#[test]
fn windows_startup_source_summary_has_only_fixed_numeric_fields() -> Result<()> {
    let timings = WindowsStartupSourceTimings::default();
    timings.prepare_attempts.store(2, Ordering::Relaxed);
    timings.prepare_us.store(600, Ordering::Relaxed);
    timings.commit_batch_us.store(170, Ordering::Relaxed);
    timings.db_transactions.store(1, Ordering::Relaxed);
    timings.db_reused_apps.store(3, Ordering::Relaxed);
    timings.db_writer_acquire_us.store(10, Ordering::Relaxed);
    timings.sql_us.store(120, Ordering::Relaxed);
    let mut output = Vec::new();
    timings.write_summary(&mut output, Duration::from_micros(500), Duration::ZERO)?;
    assert_eq!(
        String::from_utf8(output)?,
        "[QuickSave startup indexing] phase=resume startup_wall_us=500 policy_preflight_us=0 \
         source_prepare_attempts=2 source_prepare_us=600 source_commit_batch_us=170 \
         db_transactions=1 db_reused_apps=3 db_writer_acquire_us=10 sql_us=120\n"
    );
    Ok(())
}

#[cfg(windows)]
fn timing_micros(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
}

/// Owns one pipeline for a verification/materialization pass. Handoffs carry
/// bounded IDs, plus optional reference-counted, Tracker-budgeted fresh evidence.
/// No guard or node list crosses the queue.
#[cfg(windows)]
pub(super) struct WindowsSourceHandoff {
    store: WorkspaceStore,
    engine: Arc<quicksave_noland::NativeEngine>,
    protected: Vec<NativeFileIdentity>,
    progress: Option<SourceProgress>,
    acknowledgement: Option<SourceAcknowledgement>,
    verified_policy: Option<Value>,
    startup_timings: Option<Arc<WindowsStartupSourceTimings>>,
    #[cfg(test)]
    prepare_hook: Option<WindowsSourcePrepareHook>,
    submitted: BTreeMap<String, Value>,
    failure: Option<anyhow::Error>,
    sender: Option<std::sync::mpsc::SyncSender<SourceJob>>,
    writer: Option<std::thread::JoinHandle<Result<SourceIndexRegistration>>>,
}

#[cfg(windows)]
impl WindowsSourceHandoff {
    pub(super) fn new(
        store: WorkspaceStore,
        engine: Arc<quicksave_noland::NativeEngine>,
        protected: Vec<NativeFileIdentity>,
        progress: Option<SourceProgress>,
        #[cfg(test)] prepare_hook: Option<WindowsSourcePrepareHook>,
    ) -> Self {
        Self {
            store,
            engine,
            protected,
            progress,
            acknowledgement: None,
            verified_policy: None,
            startup_timings: None,
            #[cfg(test)]
            prepare_hook,
            submitted: BTreeMap::new(),
            failure: None,
            sender: None,
            writer: None,
        }
    }

    pub(super) fn with_acknowledgements(mut self, publish: SourceAcknowledgement) -> Self {
        self.acknowledgement = Some(publish);
        self
    }

    pub(super) fn with_startup_timings(
        mut self,
        timings: Arc<WindowsStartupSourceTimings>,
    ) -> Self {
        self.startup_timings = Some(timings);
        self
    }

    pub(super) fn submit(
        &mut self,
        tracker: &Arc<Tracker>,
        software: &str,
        name: &Value,
        candidates: usize,
    ) {
        self.submit_observation(tracker, software, name, candidates, None);
    }

    pub(super) fn submit_observation(
        &mut self,
        tracker: &Arc<Tracker>,
        software: &str,
        name: &Value,
        candidates: usize,
        census: Option<FreshSourceCensus>,
    ) {
        if self.failure.is_none() {
            self.failure = self
                .enqueue(tracker, software, name, candidates, census)
                .err();
        }
    }

    fn enqueue(
        &mut self,
        tracker: &Arc<Tracker>,
        software: &str,
        name: &Value,
        candidates: usize,
        census: Option<FreshSourceCensus>,
    ) -> Result<()> {
        if self.submitted.contains_key(software) {
            return Ok(());
        }
        ensure!(
            self.submitted.len() < MAX_APPS,
            "native metadata app count exceeds bound"
        );
        if self.sender.is_none() {
            // One slot per possible app, but only for the small handoff token.
            // A slow prepare/commit must never make the Tracker callback wait.
            let (sender, jobs) = std::sync::mpsc::sync_channel(MAX_APPS);
            let store = self.store.clone();
            let engine = self.engine.clone();
            let tracker = tracker.clone();
            let protected = std::mem::take(&mut self.protected);
            let progress = self.progress.clone();
            let acknowledgement = self.acknowledgement.clone();
            let verified_policy = self.verified_policy.take();
            let startup_timings = self.startup_timings.clone();
            #[cfg(test)]
            let prepare_hook = self.prepare_hook.clone();
            self.writer = Some(
                std::thread::Builder::new()
                    .name("quicksave-source-commit".into())
                    .spawn(move || {
                        run_windows_source_registration(
                            store,
                            tracker,
                            engine,
                            protected,
                            jobs,
                            candidates.clamp(1, MAX_APPS),
                            progress,
                            acknowledgement,
                            verified_policy,
                            startup_timings.as_deref(),
                            #[cfg(test)]
                            prepare_hook,
                        )
                    })
                    .context("start Windows source metadata writer")?,
            );
            self.sender = Some(sender);
        }
        self.sender
            .as_ref()
            .expect("source handoff sender")
            .try_send((
                self.submitted.len() + 1,
                software.to_owned(),
                name.clone(),
                census,
            ))
            .map_err(|_| anyhow!("Windows source metadata handoff unavailable"))?;
        self.submitted.insert(software.to_owned(), name.clone());
        Ok(())
    }

    pub(super) fn finish(mut self, tracker: &Arc<Tracker>) -> Result<Value> {
        // Keep the previous graph scope: a fresh pass might not have emitted a
        // handoff for an unchanged, already-materialized bundle. Don't prepare
        // it twice if Tracker already handed it off in this pass.
        if self.writer.is_none() {
            if let Some(error) = self.failure.take() {
                return Err(error);
            }
            // On a standalone refresh (no incremental handoff), authorize the
            // source pass before enumerating Tracker's verified bundles.
            self.verified_policy = Some(verified_source_policy(&self.store, &self.protected)?);
        }
        let bundles = tracker.bundles()?;
        ensure!(
            bundles.len() <= MAX_APPS,
            "native metadata app count exceeds bound"
        );
        for bundle in &bundles {
            let software = source_candidate_id(bundle)?;
            self.submit(tracker, software, &bundle["name"], bundles.len());
        }
        self.finish_submitted()
    }

    /// Startup emits every verified record. Do not list and reverify it again.
    pub(super) fn finish_submitted(mut self) -> Result<Value> {
        let mut registration = self.join().transpose()?.unwrap_or_default();
        if let Some(error) = self.failure.take() {
            return Err(error);
        }
        registration.indexed = self.submitted.len();
        if registration.summaries.is_empty() {
            return Ok(registration.into_report());
        }
        // Read the durable Tracker revisions once, *after* every writer has
        // drained. A pre-join view could accept a superseded early result.
        let document = self.store.document()?;
        let scopes = std::mem::take(&mut registration.scopes);
        let current: BTreeMap<_, _> = document
            .software
            .iter()
            .map(|row| (row.id.as_str(), row))
            .collect();
        let summaries = std::mem::take(&mut registration.summaries);
        registration.canonical.clear();
        registration.imported_nodes = 0;
        for ack in summaries {
            let software = ack["softwareId"]
                .as_str()
                .context("actual source software acknowledgement missing")?;
            let name = self
                .submitted
                .get(software)
                .context("source acknowledgement has no handoff")?;
            let acknowledged = scopes
                .get(software)
                .context("source acknowledgement scope missing")?;
            let scope = &acknowledged.scope;
            if current.get(software).is_some_and(|row| {
                row.tracked
                    && !row.authorization_pending
                    && row.provider_id == acknowledged.provider_id
                    && row
                        .tracking_grant
                        .as_ref()
                        .and_then(|grant| dto::fingerprint(grant).ok())
                        .as_ref()
                        == Some(&acknowledged.tracking_grant_digest)
                    && row.app_id.as_deref() == Some(scope.instance_id.as_str())
                    && row
                        .source_identity
                        .as_ref()
                        .is_some_and(|identity| identity["app_id"] == scope.app_id)
                    && row.bundle_index_source.as_ref().is_some_and(|index| {
                        index["revisionId"] == scope.revision_id
                            && index["snapshotIdentity"] == scope.snapshot_identity
                            && index["trackingScopeHash"] == scope.tracking_scope_hash
                    })
            }) {
                registration.acknowledge(ack)?;
            } else {
                if let Some(publish) = &self.acknowledgement {
                    publish(acknowledged, false);
                }
                registration.failure(
                    software,
                    name,
                    "source_import_revalidate_revision",
                    &quicksave_tracking::MetadataIndexRevisionChanged.into(),
                );
            }
        }
        Ok(registration.into_report())
    }

    fn join(&mut self) -> Option<Result<SourceIndexRegistration>> {
        drop(self.sender.take());
        self.writer.take().map(|worker| {
            worker
                .join()
                .map_err(|_| anyhow!("Windows source metadata writer failed"))?
        })
    }
}

#[cfg(windows)]
impl Drop for WindowsSourceHandoff {
    fn drop(&mut self) {
        // Also join on a failed producer/hydration; never detach a DB writer.
        let _ = self.join();
    }
}

#[cfg(windows)]
fn run_windows_source_registration(
    store: WorkspaceStore,
    tracker: Arc<Tracker>,
    engine: Arc<quicksave_noland::NativeEngine>,
    protected: Vec<NativeFileIdentity>,
    jobs: std::sync::mpsc::Receiver<SourceJob>,
    candidates: usize,
    progress: Option<SourceProgress>,
    acknowledgement: Option<SourceAcknowledgement>,
    verified_policy: Option<Value>,
    startup_timings: Option<&WindowsStartupSourceTimings>,
    #[cfg(test)] prepare_hook: Option<WindowsSourcePrepareHook>,
) -> Result<SourceIndexRegistration> {
    // First job is emitted only after Tracker verification; in fresh
    // materialization the policy may have just been installed or replaced.
    let policy = match verified_policy {
        Some(policy) => policy,
        None => verified_source_policy(&store, &protected)?,
    };
    let cpu = std::thread::available_parallelism()
        .ok()
        .map(|count| count.get());
    let memory = quicksave_platform::windows_available_memory_bytes();
    let workers = source_worker_count(candidates, cpu, memory);
    let log_timing = source_index_diagnostics_enabled();
    if log_timing {
        eprintln!("[QuickSave source-index] workers={workers} candidates={candidates}");
    }
    let jobs = Mutex::new(jobs);
    let mut registration = SourceIndexRegistration::default();
    with_source_workers(
        workers,
        || {
            jobs.lock()
                .expect("source preparation queue poisoned")
                .recv()
                .ok()
        },
        |(ordinal, software, name, census)| {
            let started = (log_timing || startup_timings.is_some()).then(std::time::Instant::now);
            if log_timing {
                eprintln!("[QuickSave source-index] prepare_start candidate={ordinal}");
            }
            #[cfg(test)]
            if let Some(hook) = &prepare_hook {
                hook(&software);
            }
            let (stage, outcome) = prepare_source_index(
                &store,
                &tracker,
                &engine,
                &policy,
                &protected,
                &software,
                census.as_ref(),
            );
            if let (Some(timings), Some(started)) = (startup_timings, started) {
                timings.prepare_attempts.fetch_add(1, Ordering::Relaxed);
                timings
                    .prepare_us
                    .fetch_add(timing_micros(started.elapsed()), Ordering::Relaxed);
            }
            if let Some(started) = started.filter(|_| log_timing) {
                let input = match &outcome {
                    Ok((index, _)) if index.uses_fresh_windows_observation() => "fresh_census",
                    Ok(_) => "targeted",
                    Err(_) => "rejected",
                };
                eprintln!("[QuickSave source-index] prepare_finish candidate={ordinal} elapsed_ms={} success={} input={input}",
                    started.elapsed().as_millis(), outcome.is_ok());
            }
            (software, name, stage, outcome)
        },
        |receiver| {
            collect_windows_ready(
                &store,
                &engine,
                |deadline| next_source_result(&receiver, deadline),
                &mut registration,
                progress
                    .as_deref()
                    .map(|progress| progress as &dyn Fn(Value)),
                acknowledgement.as_ref(),
                startup_timings,
            )
        },
    )?;
    Ok(registration)
}
#[cfg(windows)]
type ReadySourceIndex = (
    quicksave_noland::observation_control::PreparedNativeIndex,
    Arc<SourceMetadataIndexOwner>,
    Value,
);

#[cfg(windows)]
fn source_index_diagnostics_enabled() -> bool {
    cfg!(debug_assertions)
        && std::env::var_os("QUICKSAVE_DEV_SCAN_DIAGNOSTICS").as_deref()
            == Some(std::ffi::OsStr::new("1"))
}

#[cfg(windows)]
const SOURCE_BATCH_APPS: usize = 16;
#[cfg(windows)]
const SOURCE_BATCH_BYTES: usize = 64 * 1024 * 1024;

#[cfg(windows)]
fn source_worker_count(
    jobs: usize,
    available_cpus: Option<usize>,
    available_bytes: Option<u64>,
) -> usize {
    // Leave one logical CPU for the writer/UI. Budget extra parallelism from
    // a quarter of current headroom, less the writer buffer. A worker can hold
    // a 64 MiB index plus temporary path/identity bookkeeping.
    const WORKER_BYTES: u64 = 128 * 1024 * 1024;
    let cpu_limit = available_cpus.unwrap_or(1).saturating_sub(1).max(1);
    let memory_limit = available_bytes.map_or(1, |bytes| {
        usize::try_from((bytes / 4).saturating_sub(SOURCE_BATCH_BYTES as u64) / WORKER_BYTES)
            .unwrap_or(SOURCE_BATCH_APPS)
            .max(1)
    });
    jobs.min(cpu_limit).min(memory_limit).min(SOURCE_BATCH_APPS)
}

// Each worker can retain one bounded index. Do not queue complete indexes on
// top of the in-flight workers and the writer's 64 MiB staging group.
#[cfg(windows)]
fn with_source_workers<J: Send, T: Send, R>(
    workers: usize,
    next_job: impl Fn() -> Option<J> + Sync,
    prepare: impl Fn(J) -> T + Sync,
    consume: impl FnOnce(std::sync::mpsc::Receiver<T>) -> Result<R>,
) -> Result<R> {
    ensure!(
        (1..=SOURCE_BATCH_APPS).contains(&workers),
        "invalid source worker count"
    );
    let (output, input) = std::sync::mpsc::sync_channel(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let output = output.clone();
            let next_job = &next_job;
            let prepare = &prepare;
            std::thread::Builder::new()
                .name("quicksave-source-prepare".into())
                .spawn_scoped(scope, move || {
                    while let Some(job) = next_job() {
                        if output.send(prepare(job)).is_err() {
                            break;
                        }
                    }
                })
                .context("start Windows source metadata preparation worker")?;
        }
        drop(output);
        consume(input)
    })
}

#[cfg(windows)]
enum SourceReady<T> {
    Item(T),
    Flush,
    Done,
}

#[cfg(windows)]
fn next_source_result<T>(
    rx: &std::sync::mpsc::Receiver<T>,
    deadline: Option<std::time::Instant>,
) -> SourceReady<T> {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Instant;
    if let Some(deadline) = deadline {
        let Some(wait) = deadline.checked_duration_since(Instant::now()) else {
            return SourceReady::Flush;
        };
        match rx.recv_timeout(wait) {
            Ok(item) => SourceReady::Item(item),
            Err(RecvTimeoutError::Timeout) => SourceReady::Flush,
            Err(RecvTimeoutError::Disconnected) => SourceReady::Done,
        }
    } else {
        rx.recv().map_or(SourceReady::Done, SourceReady::Item)
    }
}

#[cfg(windows)]
fn collect_windows_ready(
    store: &WorkspaceStore,
    engine: &quicksave_noland::NativeEngine,
    mut next: impl FnMut(Option<std::time::Instant>) -> SourceReady<SourcePreparation>,
    registration: &mut SourceIndexRegistration,
    progress: Option<&dyn Fn(Value)>,
    acknowledgement: Option<&SourceAcknowledgement>,
    startup_timings: Option<&WindowsStartupSourceTimings>,
) -> Result<()> {
    use std::time::{Duration, Instant};
    const READY_WINDOW: Duration = Duration::from_millis(350);
    let mut pending = Vec::<ReadySourceIndex>::new();
    let mut pending_bytes = 0usize;
    let mut deadline = None;
    loop {
        match next(deadline) {
            SourceReady::Item((software, name, stage, outcome)) => {
                registration.indexed += 1;
                match outcome {
                    Ok((prepared, owner)) => {
                        let bytes = prepared.retained_bytes();
                        // Distinct installations can share a canonical app ID but
                        // are not allowed to share a DB transaction for that ID.
                        if !pending.is_empty()
                            && (pending_bytes.saturating_add(bytes) > SOURCE_BATCH_BYTES
                                || pending.iter().any(|(other, _, _)| {
                                    other.scope().app_id == prepared.scope().app_id
                                }))
                        {
                            commit_windows_source_chunk(
                                store,
                                engine,
                                std::mem::take(&mut pending),
                                registration,
                                progress,
                                acknowledgement,
                                startup_timings,
                            )?;
                            pending_bytes = 0;
                            deadline = None;
                        }
                        pending_bytes = pending_bytes.saturating_add(bytes);
                        pending.push((prepared, owner, name));
                        // Flush the first ready app immediately, not after a
                        // second app finishes or the batch window expires.
                        if registration.summaries.is_empty()
                            || pending.len() == SOURCE_BATCH_APPS
                            || pending_bytes >= SOURCE_BATCH_BYTES
                        {
                            commit_windows_source_chunk(
                                store,
                                engine,
                                std::mem::take(&mut pending),
                                registration,
                                progress,
                                acknowledgement,
                                startup_timings,
                            )?;
                            pending_bytes = 0;
                            deadline = None;
                        } else if deadline.is_none() {
                            deadline = Some(Instant::now() + READY_WINDOW);
                        }
                    }
                    Err(error) => {
                        registration.failure(&software, &name, stage, &error);
                        if let Some(progress) = progress {
                            progress(registration.report());
                        }
                    }
                }
            }
            SourceReady::Flush => {
                commit_windows_source_chunk(
                    store,
                    engine,
                    std::mem::take(&mut pending),
                    registration,
                    progress,
                    acknowledgement,
                    startup_timings,
                )?;
                pending_bytes = 0;
                deadline = None;
            }
            SourceReady::Done => {
                return commit_windows_source_chunk(
                    store,
                    engine,
                    pending,
                    registration,
                    progress,
                    acknowledgement,
                    startup_timings,
                );
            }
        }
    }
}

#[cfg(windows)]
fn commit_windows_source_chunk(
    store: &WorkspaceStore,
    engine: &quicksave_noland::NativeEngine,
    pending: Vec<ReadySourceIndex>,
    registration: &mut SourceIndexRegistration,
    progress: Option<&dyn Fn(Value)>,
    acknowledgement: Option<&SourceAcknowledgement>,
    startup_timings: Option<&WindowsStartupSourceTimings>,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let startup_started = startup_timings.map(|_| std::time::Instant::now());
    let timing = source_index_diagnostics_enabled().then(std::time::Instant::now);
    let db_before = timing.map(|_| engine.native_index_database_timings());
    let candidate_count = pending.len();
    let bytes: usize = pending
        .iter()
        .map(|(index, _, _)| index.retained_bytes())
        .sum();
    let mut prepared = Some(BTreeMap::new());
    let mut owners = BTreeMap::new();
    for (index, owner, name) in pending {
        let software = index.scope().software_id.clone();
        ensure!(
            prepared
                .as_mut()
                .unwrap()
                .insert(software.clone(), index)
                .is_none(),
            "duplicate prepared software"
        );
        owners.insert(software, (owner, name));
    }
    let frozen: Vec<_> = owners
        .values()
        .map(|(owner, _)| owner.frozen.as_ref())
        .collect();
    let tracker_started = timing.map(|_| std::time::Instant::now());
    let mut tracker_admission_us = None;
    let mut workspace_admission_us = None;
    let mut checked_authorities = BTreeMap::new();
    let result =
        quicksave_tracking::NativeMetadataIndex::with_metadata_admission_batch(&frozen, |views| {
            tracker_admission_us = tracker_started.map(|start| start.elapsed().as_micros());
            let mut authorities = BTreeMap::new();
            for view in views {
                prepared
                    .as_ref()
                    .unwrap()
                    .get(view.software_id())
                    .context("native batch owner is missing")?
                    .verify_tracker_record(&view.record_value()?)?;
                let authority = view.authority_value()?;
                let scope = owners
                    .get(view.software_id())
                    .context("Missing frozen source owner")?
                    .0
                    .scope
                    .clone();
                checked_authorities.insert(
                    view.software_id().to_owned(),
                    AcknowledgedSource {
                        scope,
                        provider_id: authority["providerId"].as_str().map(str::to_owned),
                        tracking_grant_digest: dto::fingerprint(view.tracking_grant())?,
                    },
                );
                authorities.insert(view.software_id().to_owned(), authority);
            }
            let workspace_started = timing.map(|_| std::time::Instant::now());
            store.with_metadata_admission(|workspace| {
                workspace_admission_us = workspace_started.map(|start| start.elapsed().as_micros());
                let indices = prepared.take().unwrap().into_values().collect();
                let before = startup_timings.map(|_| engine.native_index_database_timings());
                let reused_before =
                    startup_timings.and_then(|_| engine.native_index_durable_reuses().ok());
                let committed =
                    engine.commit_prepared_native_indices(indices, &authorities, workspace, views);
                if let (Some(timings), Some(before)) = (startup_timings, before) {
                    if let Some((before, after)) =
                        reused_before.zip(engine.native_index_durable_reuses().ok())
                    {
                        timings
                            .db_reused_apps
                            .fetch_add(after.saturating_sub(before), Ordering::Relaxed);
                    }
                    // These phases are recorded only after a successful SQLite commit.
                    // Sample close to the call; the counters are shared by this DB handle.
                    let after = engine.native_index_database_timings();
                    let sql_us = [
                        after.native_stage_us.saturating_sub(before.native_stage_us),
                        after
                            .native_invalidation_us
                            .saturating_sub(before.native_invalidation_us),
                        after
                            .native_upsert_us
                            .saturating_sub(before.native_upsert_us),
                        after
                            .native_commit_us
                            .saturating_sub(before.native_commit_us),
                    ]
                    .into_iter()
                    .fold(0, u64::saturating_add);
                    timings.sql_us.fetch_add(sql_us, Ordering::Relaxed);
                    timings.db_transactions.fetch_add(
                        after
                            .native_import_transactions
                            .saturating_sub(before.native_import_transactions),
                        Ordering::Relaxed,
                    );
                    timings.db_writer_acquire_us.fetch_add(
                        after
                            .native_writer_acquire_us
                            .saturating_sub(before.native_writer_acquire_us),
                        Ordering::Relaxed,
                    );
                }
                committed
            })
        });
    if let (Some(timings), Some(started)) = (startup_timings, startup_started) {
        timings
            .commit_batch_us
            .fetch_add(timing_micros(started.elapsed()), Ordering::Relaxed);
    }
    if let (Some(timing), Some(before)) = (timing, db_before) {
        let after = engine.native_index_database_timings();
        let delta = u64::saturating_sub;
        eprintln!(
            "[QuickSave source-index] commit_finish apps={candidate_count} bytes={bytes} elapsed_ms={} success={} tracker_admission_us={} workspace_admission_us={} transactions={} rows={} db_validation_us={} db_writer_acquire_us={} sql_stage_us={} sql_invalidate_us={} sql_upsert_us={} precommit_authority_us={} sqlite_commit_us={} transaction_hold_us={}",
            timing.elapsed().as_millis(),
            result.is_ok(),
            tracker_admission_us.map_or(-1, |us| us as i128),
            workspace_admission_us.map_or(-1, |us| us as i128),
            delta(after.native_import_transactions, before.native_import_transactions),
            delta(after.native_entries_staged, before.native_entries_staged),
            delta(after.native_batch_validation_us, before.native_batch_validation_us),
            delta(after.native_writer_acquire_us, before.native_writer_acquire_us),
            delta(after.native_stage_us, before.native_stage_us),
            delta(after.native_invalidation_us, before.native_invalidation_us),
            delta(after.native_upsert_us, before.native_upsert_us),
            delta(after.native_authority_us, before.native_authority_us),
            delta(after.native_commit_us, before.native_commit_us),
            delta(after.native_transaction_hold_us, before.native_transaction_hold_us),
        );
    }
    match result {
        Ok(acks) => {
            #[cfg(debug_assertions)]
            if std::env::var_os("QUICKSAVE_DEV_SCAN_DIAGNOSTICS").as_deref()
                == Some(std::ffi::OsStr::new("1"))
            {
                eprintln!(
                    "[QuickSave source-index] acknowledged_instances={}",
                    acks.len()
                );
            }
            ensure!(
                acks.len() == owners.len(),
                "Incomplete source DB acknowledgements"
            );
            for ack in acks {
                let software = dto::id(&ack, "softwareId")?;
                let accepted = checked_authorities
                    .remove(software)
                    .context("Unexpected source DB acknowledgement")?;
                let scope = &accepted.scope;
                ensure!(
                    ack["sourceAppId"] == scope.app_id
                        && ack["softwareInstanceId"] == scope.instance_id
                        && ack["revisionId"] == scope.revision_id
                        && ack["sourceIndexedNodes"].as_u64() == Some(scope.node_count as u64)
                        && ack["sourceIndexMaterialized"] == true
                        && ack["metadataOnly"] == true
                        && ack["fileStateTrust"] == "VERIFY_REQUIRED"
                        && ack["coverageTrusted"] == false
                        && ack["complete"] == false
                        && ack["saved"] == false
                        && ack["cloudWrite"] == false,
                    "Source DB did not acknowledge the prepared metadata scope"
                );
                ensure!(
                    registration
                        .scopes
                        .insert(software.to_owned(), accepted.clone())
                        .is_none(),
                    "Duplicate source DB acknowledgement"
                );
                registration.acknowledge(ack)?;
                if let Some(publish) = acknowledgement {
                    publish(&accepted, true);
                }
            }
        }
        Err(error) => {
            // If Tracker rejected a member before source submission, isolate
            // retained members once. Never replay an uncertain DB transaction
            // or convert a grant failure into permission to use stale metadata.
            if candidate_count > 1
                && error
                    .chain()
                    .any(|cause| cause.is::<quicksave_tracking::MetadataIndexRevisionChanged>())
            {
                if let Some(prepared) = prepared {
                    for (software, index) in prepared {
                        let (owner, name) = owners
                            .remove(&software)
                            .context("Missing source batch owner")?;
                        commit_windows_source_chunk(
                            store,
                            engine,
                            vec![(index, owner, name)],
                            registration,
                            progress,
                            acknowledgement,
                            startup_timings,
                        )?;
                    }
                    return Ok(());
                }
            }
            for (software, (_, name)) in owners {
                registration.failure(&software, &name, "source_import_batch_commit", &error);
            }
        }
    }
    // Publish only after the checked commit and both admission guards return.
    if let Some(progress) = progress {
        progress(registration.report());
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn retry_metadata_revision<T>(mut read: impl FnMut() -> Result<T>) -> Result<T> {
    match read() {
        Err(error)
            if error
                .chain()
                .any(|cause| cause.is::<quicksave_tracking::MetadataIndexRevisionChanged>()) =>
        {
            read()
        }
        result => result,
    }
}

#[cfg(any(unix, windows))]
fn source_index_failure_reason(error: &anyhow::Error) -> &'static str {
    // Never copy source/credential/native error bodies into renderer diagnostics.
    #[cfg(windows)]
    if error
        .chain()
        .any(|cause| cause.is::<quicksave_tracking::MetadataIndexRevisionChanged>())
    {
        return "The verified Tracker index revision changed during source registration.";
    }
    #[cfg(windows)]
    if let Some(reason) = error.chain().find_map(|cause| {
        cause
            .downcast_ref::<quicksave_noland::observation_control::NativeIndexImportFailure>()
            .and_then(|failure| failure.reason())
    }) {
        return match reason {
            "stamp_changed" => "Windows file metadata changed since the saved index was captured.",
            "duplicate_or_alias" => "Multiple indexed paths refer to the same native entry.",
            "protected_identity" => "An indexed entry matched a protected native file identity.",
            "hard_link" => "An indexed entry has multiple hard links.",
            "native_entry_rejected" => {
                "An indexed entry is a reparse point or its native type is no longer supported."
            }
            "page_changed" => "The frozen index page no longer matches the expected metadata.",
            "leaf_scope_changed" => {
                "The frozen metadata no longer matches the approved file selection."
            }
            "memory_bound" => "The app exceeded the bounded source metadata preparation limit.",
            "native_permission" => "Native metadata access was denied.",
            "native_missing" => "Required native metadata is no longer present.",
            "native_lookup_failed" => {
                "Windows could not reopen an indexed entry for metadata verification."
            }
            _ => "The native metadata could not be validated.",
        };
    }
    match error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind)
    {
        Some(std::io::ErrorKind::PermissionDenied) => "Native metadata access was denied.",
        Some(std::io::ErrorKind::NotFound) => "Required native metadata is no longer present.",
        _ => "The native scope, index, or source acknowledgement could not be validated.",
    }
}

#[cfg(any(unix, windows))]
pub(super) fn source_index_scope(record: &Value) -> Result<NativeIndexScope> {
    let index = &record["bundleIndexSource"];
    let text = |value: &Value| -> Result<String> {
        let text = value
            .as_str()
            .context("actual native index identity is missing")?;
        ensure!(
            !text.is_empty() && text.len() <= 512 && !text.chars().any(char::is_control),
            "actual native index identity exceeds bounds"
        );
        Ok(text.to_owned())
    };
    let count = ["fileCount", "directoryCount", "symlinkCount"]
        .into_iter()
        .try_fold(0usize, |count, key| -> Result<usize> {
            count
                .checked_add(usize::try_from(
                    index[key]
                        .as_u64()
                        .context("actual native index count is missing")?,
                )?)
                .context("actual native index count overflow")
        })?;
    ensure!(
        count <= 250_000,
        "actual native index exceeds the Tracker/source node bound"
    );
    Ok(NativeIndexScope {
        software_id: text(&record["id"])?,
        app_id: text(&record["sourceIdentity"]["app_id"])?,
        instance_id: text(&record["appId"])?,
        revision_id: text(&index["revisionId"])?,
        snapshot_identity: text(&index["snapshotIdentity"])?,
        tracking_scope_hash: text(&index["trackingScopeHash"])?,
        node_count: count,
    })
}

#[cfg(all(test, any(unix, windows)))]
mod metadata_contract_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn source_workers_are_bounded_by_hardware_and_candidate_count() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(source_worker_count(0, Some(32), Some(16 * GIB)), 0);
        assert_eq!(source_worker_count(40, Some(1), Some(16 * GIB)), 1);
        assert_eq!(source_worker_count(40, Some(4), Some(16 * GIB)), 3);
        assert_eq!(source_worker_count(40, Some(32), Some(2 * GIB)), 3);
        assert_eq!(source_worker_count(40, Some(32), Some(0)), 1);
        assert_eq!(source_worker_count(40, None, Some(16 * GIB)), 1);
        assert_eq!(source_worker_count(40, Some(32), None), 1);
        assert_eq!(source_worker_count(40, Some(32), Some(16 * GIB)), 16);
        assert_eq!(source_worker_count(2, Some(32), Some(16 * GIB)), 2);
    }

    #[cfg(windows)]
    #[test]
    fn source_worker_hardware_probe_keeps_worker_count_in_range() {
        let cpu = std::thread::available_parallelism()
            .ok()
            .map(|count| count.get());
        let memory = quicksave_platform::windows_available_memory_bytes();
        let workers = source_worker_count(16, cpu, memory);
        eprintln!("Source preparation capacity: CPUs={cpu:?}, available memory MiB={:?}, workers={workers}", memory.map(|bytes| bytes / (1024 * 1024)));
        assert!((1..=SOURCE_BATCH_APPS).contains(&workers));
    }

    #[cfg(windows)]
    #[test]
    fn source_worker_preparation_and_flush_do_not_wait_for_a_slow_app() -> Result<()> {
        use std::{
            sync::mpsc,
            time::{Duration, Instant},
        };
        let (release, wait) = mpsc::sync_channel(1);
        let wait = Mutex::new(wait);
        let (entered, started) = mpsc::sync_channel(1);
        let (handoff, jobs) = mpsc::sync_channel(2);
        let jobs = Mutex::new(jobs);
        with_source_workers(
            2,
            || jobs.lock().unwrap().recv().ok(),
            |app| {
                if app == 1 {
                    entered.send(()).unwrap();
                    wait.lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(5))
                        .unwrap();
                }
                app
            },
            move |rx| {
                handoff.send(1)?;
                started.recv_timeout(Duration::from_secs(2))?;
                handoff.send(2)?;
                assert!(matches!(
                    next_source_result(&rx, Some(Instant::now() + Duration::from_secs(2))),
                    SourceReady::Item(2)
                ));
                // The writer's coalescing window expires while app one still runs.
                assert!(matches!(
                    next_source_result(&rx, Some(Instant::now() + Duration::from_millis(20))),
                    SourceReady::Flush
                ));
                release.send(())?;
                assert!(matches!(
                    next_source_result(&rx, Some(Instant::now() + Duration::from_secs(2))),
                    SourceReady::Item(1)
                ));
                drop(handoff);
                assert!(matches!(next_source_result(&rx, None), SourceReady::Done));
                Ok(())
            },
        )
    }

    #[test]
    fn zero_node_metadata_scope_is_legitimate_not_a_placeholder() {
        let record = json!({"id":"software", "appId":"instance",
            "sourceIdentity":{"app_id":"canonical"},
            "bundleIndexSource":{"revisionId":"revision", "snapshotIdentity":"snapshot",
                "trackingScopeHash":"scope", "fileCount":0, "directoryCount":0, "symlinkCount":0}});
        assert_eq!(source_index_scope(&record).unwrap().node_count, 0);
        let mut missing = record.clone();
        missing["bundleIndexSource"]
            .as_object_mut()
            .unwrap()
            .remove("fileCount");
        assert!(source_index_scope(&missing).is_err());
        let mut oversized = record;
        oversized["bundleIndexSource"]["fileCount"] = json!(250_001);
        assert!(source_index_scope(&oversized).is_err());
    }

    #[test]
    fn metadata_protocol_retries_only_one_revision_race_and_redacts_failures() {
        let mut calls = 0;
        let result = retry_metadata_revision(|| {
            calls += 1;
            if calls == 1 {
                Err(quicksave_tracking::MetadataIndexRevisionChanged.into())
            } else {
                Ok(json!({"sourceIndexedNodes":0}))
            }
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(result["sourceIndexedNodes"], 0);
        let mut calls = 0;
        assert!(retry_metadata_revision::<()>(|| {
            calls += 1;
            Err(quicksave_tracking::MetadataIndexRevisionChanged.into())
        })
        .is_err());
        assert_eq!(calls, 2);
        let error = anyhow!("private backend body and credential details");
        assert_eq!(
            source_index_failure_reason(&error),
            "The native scope, index, or source acknowledgement could not be validated."
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use quicksave_observation::{
        CapabilityState, DescriptorSample, ImageIdentityBinding, NativeFileIdentity, PollingSource,
        ProbeListing, ProcessDescriptor, ProcessGeneration, ProcessProbe, SourceCapabilities,
        SourceKind,
    };
    use quicksave_platform::{FileStamp, SafeRoot};
    use quicksave_state::MemoryVault;
    use quicksave_tracking::TrackingStore;
    use std::{
        fs,
        sync::{
            atomic::AtomicUsize,
            mpsc::{sync_channel, Receiver, SyncSender},
        },
        time::{Duration, Instant},
    };

    #[test]
    fn metadata_revision_retry_is_once_only_and_never_retries_other_failures() {
        let mut calls = 0;
        let result = retry_metadata_revision(|| {
            calls += 1;
            Err(quicksave_tracking::MetadataIndexRevisionChanged.into())
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
        let mut calls = 0;
        let result = retry_metadata_revision(|| {
            calls += 1;
            anyhow::bail!("revoked authority or unsupported scope")
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
    }

    #[test]
    fn source_index_diagnostics_do_not_expose_backend_bodies_or_guess_permissions() {
        let unknown = anyhow!("synthetic PRIVATE-CREDENTIAL /private/backend/path");
        let message = source_index_failure_reason(&unknown);
        assert!(!message.contains("PRIVATE-CREDENTIAL"));
        assert!(!message.contains("/private"));
        assert!(!message.contains("denied"));
        let denied =
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                .context("private diagnostic body");
        assert_eq!(
            source_index_failure_reason(&denied),
            "Native metadata access was denied."
        );
    }

    // Only temporary local files and MemoryVault. Records remain in this
    // injected Tracker store; all grants still use the real WorkspaceStore MAC
    // and persistent (in-memory vault) nonce implementation.
    struct TestTrackingStore {
        store: WorkspaceStore,
        records: Mutex<BTreeMap<String, Value>>,
        observation_scopes: Mutex<Vec<Value>>,
        accepted_observations: Mutex<Vec<Value>>,
        initial_audit: SyncSender<String>,
    }
    impl TrackingStore for TestTrackingStore {
        fn load_records(&self) -> Result<Vec<Value>> {
            Ok(Vec::new())
        }
        fn save_record(&self, value: &Value) -> Result<()> {
            self.records
                .lock()
                .unwrap()
                .insert(value["id"].as_str().unwrap().into(), value.clone());
            // Observe the real startup metadata audit, not a fabricated clean
            // transition. Notification is bounded/nonblocking while Tracker may
            // hold its own state lock. Fixture-only, never a production guard.
            if std::thread::current().name() == Some("quicksave-tracking")
                && value["status"] == "needs_backup"
                && value["dirty"] == true
                && value["bundleIndexSource"]["contentState"] == "metadata_indexed"
            {
                if let Some(software) = value["id"].as_str() {
                    let _ = self.initial_audit.try_send(software.to_owned());
                }
            }
            Ok(())
        }
        fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
            if kind == "tracking_observation" {
                self.observation_scopes.lock().unwrap().push(scope.clone());
            }
            self.store.issue_grant(kind, scope)
        }
        fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
            let valid = self.store.verify_grant(kind, scope, grant)?;
            if valid && kind == "tracking_observation" {
                self.accepted_observations
                    .lock()
                    .unwrap()
                    .push(scope.clone());
            }
            Ok(valid)
        }
        fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()> {
            self.store.revoke_grant(kind, scope)
        }
        fn provider_writable(&self, _: &str) -> Result<bool> {
            Ok(false)
        }
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        store: WorkspaceStore,
        vault: Arc<MemoryVault>,
        tracking: Arc<TestTrackingStore>,
        tracker: Arc<Tracker>,
        policy: TrackingPolicy,
        app: PathBuf,
        executable: PathBuf,
        file: PathBuf,
        software: String,
        app_id: String,
        initial_audit: Mutex<Receiver<String>>,
    }

    fn stamp(path: &Path) -> FileStamp {
        SafeRoot::open(path.parent().unwrap())
            .unwrap()
            .read_file(path.file_name().unwrap().to_str().unwrap())
            .unwrap()
            .1
    }
    fn digest(value: &Value) -> String {
        blake3::hash(&serde_json::to_vec(value).unwrap())
            .to_hex()
            .to_string()
    }

    impl Fixture {
        fn new(with_policy: bool, known_executable: bool, file_only: bool) -> Self {
            let base = fs::canonicalize(std::env::temp_dir()).unwrap();
            let temp = tempfile::tempdir_in(base).unwrap();
            let applications = temp.path().join("Applications");
            let app = applications.join("Synthetic");
            fs::create_dir_all(&app).unwrap();
            let executable = app.join("game.bin");
            let file = app.join("slot.dat");
            fs::write(&executable, b"synthetic image never executed").unwrap();
            fs::write(&file, b"synthetic saved file never read by the observer").unwrap();
            let data = temp.path().join("state");
            let vault = Arc::new(MemoryVault::default());
            let store = WorkspaceStore::open_with_vault(&data, vault.clone()).unwrap();
            let mut policy = TrackingPolicy::new(&data);
            policy.supports_metadata_snapshots = true;
            policy.excluded_paths.push(data.clone());
            // Keep periodic audits outside these bounded unit-test windows.
            // The initial mandatory audit still runs and remains observable.
            policy.audit_interval = Duration::from_secs(60 * 60);
            let (initial_audit_tx, initial_audit_rx) = sync_channel(1);
            let tracking = Arc::new(TestTrackingStore {
                store: store.clone(),
                records: Mutex::new(BTreeMap::new()),
                observation_scopes: Mutex::new(Vec::new()),
                accepted_observations: Mutex::new(Vec::new()),
                initial_audit: initial_audit_tx,
            });
            let tracker = Arc::new(
                Tracker::open(tracking.clone(), Arc::new(|_| Ok(())), policy.clone()).unwrap(),
            );
            let app_id = "steam:480@native-fixture-install".to_owned();
            let mut software = String::new();
            if with_policy {
                let root = SafeRoot::open(&applications).unwrap().identity().unwrap();
                let scope = json!({
                    "version":1,"policyId":"fixture-native-policy","rolePolicyVersion":1,
                    "source":"verified_native_discovery","enabled":true,
                    "baseDirectories":[{"id":"fixture-base","path":applications,"identity":root,
                        "allowedRoles":["runtime"],"ownershipRules":["native_executable_handle"]}],
                    "appIdentityPolicy":{"allowedAppIds":[app_id],"allowNewVerifiedApps":false,
                        "allowedEvidenceKinds":["native_executable_handle"],"allowNativeInstallationOnly":false},
                    "excludedPaths":[data],
                });
                let grant = store.issue_grant("app_tracking_policy", &scope).unwrap();
                store
                    .set_app_tracking_policy(&json!({"policyScope":scope,"policyGrant":grant}))
                    .unwrap();
                let evidence =
                    json!([{"kind":"native_executable_handle","identifier":"fixture-runtime"}]);
                let native = if file_only {
                    let stamp = stamp(&executable);
                    json!({"platform":"unix","kind":"regular_file","device":stamp.device,"inode":stamp.file_id[0]})
                } else {
                    let identity = SafeRoot::open(&app).unwrap().identity().unwrap();
                    json!({"platform":"unix","kind":"directory","device":identity.device,"inode":identity.file_id[0]})
                };
                let candidate = json!({
                    "appId":app_id,"productId":"steam:480","displayName":"Synthetic",
                    "sourceIdentity":{"app_id":"steam:480","steam_app_id":480,"display_name":"Synthetic",
                        "canonical_executable":if known_executable {json!(executable)} else {Value::Null},
                        "desktop_entry_id":null,"launcher":"steam","aliases":[],"identity_confidence":1.0,"icon_path":null},
                    "identityEvidence":evidence,"rootsComplete":false,"unresolvedRoots":[],"unresolvedReasons":[],
                    "sourceRoots":[{"rootId":"fixture-runtime","path":if file_only {json!(executable)} else {json!(app)},
                        "classification":"runtime","roles":["runtime"],"status":"verified_candidate",
                        "nativeIdentity":native,"evidence":evidence,"ownership":"exact_native_runtime"}],
                });
                let candidates = json!([candidate]);
                let discovery = json!({"version":1,"source":"verified_native_discovery",
                    "policyHash":digest(&scope),"candidatesHash":digest(&candidates)});
                let discovery_grant = store.issue_grant("bundle_discovery", &discovery).unwrap();
                let authority = json!({"policyScope":scope,"policyGrant":grant,
                    "discoveryScope":discovery,"discoveryGrant":discovery_grant});
                let output = tracker
                    .materialize_bundles(candidates.as_array().unwrap(), &authority)
                    .unwrap();
                software = output["bundles"][0]["id"]
                    .as_str()
                    .expect("actual materialized fixture bundle")
                    .into();
            }
            Self {
                _temp: temp,
                store,
                vault,
                tracking,
                tracker,
                policy,
                app,
                executable,
                file,
                software,
                app_id,
                initial_audit: Mutex::new(initial_audit_rx),
            }
        }

        fn wait_for_initial_metadata_audit(&self) {
            let software = self
                .initial_audit
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .expect(
                    "real initial Tracker metadata audit did not finish within the fixture bound",
                );
            assert_eq!(software, self.software);
            let record = self.tracker.bundle_record(&software).unwrap();
            assert_eq!(record["status"], "needs_backup");
            assert_eq!(record["dirty"], true);
            assert_eq!(
                record["bundleIndexSource"]["contentState"],
                "metadata_indexed"
            );
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.tracker.shutdown();
        }
    }

    struct InjectedProcesses {
        process: ProcessDescriptor,
        file: DescriptorSample,
        running: Arc<AtomicBool>,
        calls: Arc<AtomicUsize>,
        on_first_process: Option<Box<dyn FnMut() -> Result<()> + Send>>,
    }
    impl ProcessProbe for InjectedProcesses {
        fn capabilities(&self) -> SourceCapabilities {
            SourceCapabilities {
                source: SourceKind::InjectedFixture,
                state: CapabilityState::Available,
                process_generations: true,
                executable_stamps: true,
                running_image_native_identity: true,
                native_open_file_identity: true,
                bundle_identifier_verification: false,
                complete_lifecycle_stream: false,
                complete_file_stream: false,
                reason: "Injected temporary native observation fixture; no OS process enumeration.",
            }
        }
        fn processes(&mut self, _: &ObservationScope, _: usize) -> Result<ProbeListing<u32>> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Ok(ProbeListing {
                items: if self.running.load(Ordering::Acquire) {
                    vec![41]
                } else {
                    vec![]
                },
                complete: true,
            })
        }
        fn process(&mut self, _: &ObservationScope, _: u32) -> Result<Option<ProcessDescriptor>> {
            if let Some(mut hook) = self.on_first_process.take() {
                hook()?;
            }
            Ok(Some(self.process.clone()))
        }
        fn descriptors(&mut self, _: u32, _: usize) -> Result<ProbeListing<u64>> {
            Ok(ProbeListing {
                items: vec![7],
                complete: true,
            })
        }
        fn descriptor(
            &mut self,
            _: &ObservationScope,
            _: u32,
            _: u64,
        ) -> Result<Option<DescriptorSample>> {
            Ok(Some(self.file.clone()))
        }
    }

    fn config() -> WorkerConfig {
        WorkerConfig {
            poll_interval: Duration::from_millis(10),
            idle_poll_interval: Duration::from_millis(100),
            queue_capacity: 8,
            watch_roots: false,
        }
    }

    const LIFECYCLE_EVENT_LIMIT: usize = 64;

    /// Consume only fixture notifications, not the worker's native evidence.
    /// Older legitimate frames may already be queued when a reconcile is
    /// requested. Neither each received frame nor a stale matching state can
    /// extend the absolute deadline or satisfy the requested epoch fence.
    fn wait_for_execution_state(
        receiver: &Receiver<(u64, ExecutionState)>,
        expected: ExecutionState,
        after_epoch: u64,
        deadline: Instant,
        event_limit: usize,
    ) -> Result<(u64, usize)> {
        ensure!(
            event_limit > 0 && event_limit <= LIFECYCLE_EVENT_LIMIT,
            "invalid fixture lifecycle event bound"
        );
        for received in 1..=event_limit {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .context("fixture lifecycle absolute deadline expired")?;
            let (epoch, state) = receiver
                .recv_timeout(remaining)
                .context("fixture lifecycle notification timed out or disconnected")?;
            ensure!(
                Instant::now() <= deadline,
                "fixture lifecycle absolute deadline expired"
            );
            if epoch > after_epoch && state == expected {
                return Ok((epoch, received));
            }
        }
        anyhow::bail!("fixture lifecycle event bound exceeded before the requested state/epoch");
    }

    #[test]
    fn lifecycle_wait_drains_queued_running_and_stale_terminal_notifications() {
        let (tx, rx) = sync_channel(4);
        tx.try_send((1, ExecutionState::NotObservedRunning))
            .unwrap();
        tx.try_send((2, ExecutionState::Running)).unwrap();
        tx.try_send((3, ExecutionState::Running)).unwrap();
        tx.try_send((4, ExecutionState::NotObservedRunning))
            .unwrap();
        let (epoch, received) = wait_for_execution_state(
            &rx,
            ExecutionState::NotObservedRunning,
            2,
            Instant::now() + Duration::from_secs(10),
            4,
        )
        .unwrap();
        assert_eq!((epoch, received), (4, 4));
    }

    #[test]
    fn lifecycle_wait_cannot_extend_its_deadline_or_event_budget() {
        let (tx, rx) = sync_channel(3);
        tx.try_send((1, ExecutionState::Running)).unwrap();
        tx.try_send((2, ExecutionState::Running)).unwrap();
        tx.try_send((3, ExecutionState::NotObservedRunning))
            .unwrap();
        let error = wait_for_execution_state(
            &rx,
            ExecutionState::NotObservedRunning,
            0,
            Instant::now() + Duration::from_secs(10),
            2,
        )
        .unwrap_err();
        assert!(error.to_string().contains("event bound"));
        let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let error =
            wait_for_execution_state(&rx, ExecutionState::NotObservedRunning, 0, expired, 1)
                .unwrap_err();
        assert!(error.to_string().contains("deadline"));
        // The expired wait did not silently accept or remove a matching frame.
        assert_eq!(
            rx.try_recv().unwrap(),
            (3, ExecutionState::NotObservedRunning)
        );
    }

    #[test]
    fn disabled_and_status_paths_do_not_read_a_vault_or_construct_process_sources() {
        let fixture = Fixture::new(false, false, false);
        let before = fixture.vault.access_log().unwrap();
        let session = ObservationSession::start_if_enabled(
            fixture.store.clone(),
            fixture.tracker.clone(),
            fixture.policy.clone(),
            vec![],
            false,
        )
        .unwrap();
        for _ in 0..5 {
            assert_eq!(session.status().unwrap()["running"], false);
            assert_eq!(session.status().unwrap()["enabled"], false);
        }
        session.shutdown().unwrap();
        assert_eq!(fixture.vault.access_log().unwrap(), before);
        assert!(ObservationSession::start(
            fixture.store.clone(),
            fixture.tracker.clone(),
            fixture.policy.clone(),
            vec![]
        )
        .is_err()); // cfg(test) forbids ambient startup
    }

    #[test]
    fn real_frozen_index_owner_preserves_exact_file_selection_and_full_change_stamps() {
        let fixture = Fixture::new(true, true, true);
        fixture.wait_for_initial_metadata_audit();
        let record = fixture.tracker.bundle_record(&fixture.software).unwrap();
        let scope = source_index_scope(&record).unwrap();
        let owner = SourceMetadataIndexOwner::new(
            fixture.store.clone(),
            fixture.tracker.clone(),
            scope.clone(),
            vec![],
            fixture
                .tracker
                .freeze_metadata_index(&fixture.software)
                .unwrap(),
        )
        .unwrap();
        let before = fixture.tracker.performance_counters();
        let vault_before = fixture.vault.access_log().unwrap();
        let page = owner.node_page(&scope, 0, 256).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].path, "game.bin");
        let actual_stamp: FileStamp =
            serde_json::from_value(serde_json::to_value(&page[0].stamp).unwrap()).unwrap();
        assert_eq!(actual_stamp, stamp(&fixture.executable));
        owner.verify_current(&scope).unwrap();
        assert!(owner
            .node_page(&scope, scope.node_count, 1)
            .unwrap()
            .is_empty());
        assert_eq!(fixture.tracker.performance_counters(), before);
        assert_eq!(
            fixture.vault.access_log().unwrap(),
            vault_before,
            "typed bridge pages must not perform per-page workspace/vault checks"
        );
    }

    #[test]
    fn commit_admission_holds_workspace_revocation_until_bookkeeping_returns() {
        let fixture = Fixture::new(true, true, false);
        fixture.wait_for_initial_metadata_audit();
        let record = fixture.tracker.bundle_record(&fixture.software).unwrap();
        let scope = source_index_scope(&record).unwrap();
        let owner = SourceMetadataIndexOwner::new(
            fixture.store.clone(),
            fixture.tracker.clone(),
            scope.clone(),
            vec![],
            fixture
                .tracker
                .freeze_metadata_index(&fixture.software)
                .unwrap(),
        )
        .unwrap();
        let authority = fixture.tracker.root_authority(&fixture.software).unwrap();
        let store = fixture.store.clone();
        let revoke_scope = authority["scope"].clone();
        let (enter, entered) = sync_channel(0);
        let (attempt, attempted) = sync_channel(0);
        let (finished, completion) = sync_channel(1);
        let writer = std::thread::spawn(move || {
            entered.recv_timeout(Duration::from_secs(5)).unwrap();
            attempt.send(()).unwrap();
            let result = store.revoke_grant("tracking", &revoke_scope);
            finished.send(result).unwrap();
        });
        let mut commits = 0;
        let result = owner
            .with_commit_admission(&scope, &mut |current, admission| {
                assert_eq!(*current, authority);
                enter.send(()).unwrap();
                attempted.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(admission.verify_grant(
                    "tracking",
                    &current["scope"],
                    &current["grant"]
                )?);
                assert!(matches!(
                    completion.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ));
                commits += 1; // Mock DB commit plus admitted-owner bookkeeping.
                assert!(admission.verify_grant(
                    "tracking",
                    &current["scope"],
                    &current["grant"]
                )?);
                Ok(json!({"committed":true}))
            })
            .unwrap();
        assert_eq!(result["committed"], true);
        completion
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        writer.join().unwrap();
        assert!(owner
            .with_commit_admission(&scope, &mut |_, _| {
                commits += 1;
                Ok(Value::Null)
            })
            .is_err());
        assert_eq!(
            commits, 1,
            "pre-existing revocation must reject before commit"
        );
    }

    #[test]
    fn explicit_source_import_uses_actual_native_owner_and_never_hashes_content() {
        let fixture = Fixture::new(true, true, false);
        let home = fixture._temp.path().join("source-home");
        fs::create_dir(&home).unwrap();
        let engine = Arc::new(
            quicksave_noland::NativeEngine::open(&fixture._temp.path().join("state"), &home)
                .unwrap()
                .with_workspace(fixture.store.clone())
                .unwrap(),
        );
        fixture.wait_for_initial_metadata_audit();
        let before = fixture.tracker.performance_counters();
        let result = materialize_source_indices(
            fixture.store.clone(),
            fixture.tracker.clone(),
            engine.clone(),
            vec![],
        )
        .unwrap();
        assert_eq!(result["sourceIndexedInstances"], 1);
        assert_eq!(result["sourceCanonicalApps"], 1);
        assert_eq!(result["sourceIndexedNodes"], 2);
        assert_eq!(result["incomplete"], false);
        assert_eq!(result["fileStateTrust"], "VERIFY_REQUIRED");
        assert_eq!(result["complete"], false);
        assert_eq!(result["saved"], false);
        assert_eq!(result["cloudWrite"], false);
        assert_eq!(
            engine.native_observation_status(&fixture.software).unwrap()["sourceIndexMaterialized"],
            true
        );
        assert_eq!(
            fixture.tracker.performance_counters(),
            before,
            "the first explicit import must only read the frozen metadata index"
        );
        let retained = fixture
            .tracker
            .freeze_metadata_index(&fixture.software)
            .unwrap();
        let again = materialize_source_indices(
            fixture.store.clone(),
            fixture.tracker.clone(),
            engine,
            vec![],
        )
        .unwrap();
        let current = fixture
            .tracker
            .freeze_metadata_index(&fixture.software)
            .unwrap();
        assert!(
            Arc::ptr_eq(&retained, &current),
            "unchanged explicit refresh must reuse the frozen Tracker owner"
        );
        assert_eq!(again["sourceIndexedInstances"], 1);
        assert_eq!(
            fixture.tracker.performance_counters(),
            before,
            "explicit reimport must not add a Tracker tree walk, metadata refresh, or content read"
        );
    }

    #[test]
    fn source_import_accepts_real_nested_directories_and_confined_link_metadata() {
        let fixture = Fixture::new(true, true, false);
        fixture.wait_for_initial_metadata_audit();
        let root = fixture.executable.parent().unwrap();
        fs::create_dir(root.join("nested")).unwrap();
        fs::write(
            root.join("nested/settings:fixture"),
            b"isolated owned settings",
        )
        .unwrap();
        for index in 0..300 {
            fs::write(root.join(format!("nested/owned-{index}")), b"fixture").unwrap();
        }
        std::os::unix::fs::symlink("nested", root.join("current")).unwrap();
        fixture.tracker.scan_metadata(&fixture.software).unwrap();
        let home = fixture._temp.path().join("source-nested-home");
        fs::create_dir(&home).unwrap();
        let engine = Arc::new(
            quicksave_noland::NativeEngine::open(&fixture._temp.path().join("nested-state"), &home)
                .unwrap()
                .with_workspace(fixture.store.clone())
                .unwrap(),
        );
        let result = materialize_source_indices(
            fixture.store.clone(),
            fixture.tracker.clone(),
            engine,
            vec![],
        )
        .unwrap();
        assert_eq!(result["sourceIndexedInstances"], 1, "{result}");
        assert_eq!(result["sourceIndexedNodes"], 305, "{result}");
        assert_eq!(result["incomplete"], false);
        assert_eq!(fixture.tracker.performance_counters()["bytesRead"], 0);
    }

    #[test]
    fn actual_source_import_reacquires_once_after_a_metadata_revision_race() {
        struct ChangingOwner {
            inner: SourceMetadataIndexOwner,
            change_once: Arc<AtomicBool>,
            file: PathBuf,
        }
        impl NativeIndexOwner for ChangingOwner {
            fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value> {
                self.inner.root_authority(scope)
            }
            fn verify_current(&self, scope: &NativeIndexScope) -> Result<()> {
                self.inner.verify_current(scope)
            }
            fn protected_file_ids(&self) -> Result<Vec<(u64, [u64; 2])>> {
                self.inner.protected_file_ids()
            }
            fn node_page(
                &self,
                scope: &NativeIndexScope,
                offset: usize,
                limit: usize,
            ) -> Result<Vec<quicksave_noland::capture_control::FrozenCaptureNode>> {
                if self.change_once.swap(false, Ordering::AcqRel) {
                    fs::write(
                        &self.file,
                        b"changed fixture while original index was being imported",
                    )?;
                    self.inner.tracker.scan_metadata(&scope.software_id)?;
                }
                self.inner.node_page(scope, offset, limit)
            }
        }
        let fixture = Fixture::new(true, true, false);
        fixture.wait_for_initial_metadata_audit();
        let home = fixture._temp.path().join("racing-source-home");
        fs::create_dir(&home).unwrap();
        let engine = quicksave_noland::NativeEngine::open(
            &fixture._temp.path().join("racing-source-state"),
            &home,
        )
        .unwrap()
        .with_workspace(fixture.store.clone())
        .unwrap();
        let change_once = Arc::new(AtomicBool::new(true));
        let mut attempts = 0;
        let result = retry_metadata_revision(|| {
            attempts += 1;
            let record = fixture.tracker.bundle_record(&fixture.software)?;
            let scope = source_index_scope(&record)?;
            let frozen = fixture.tracker.freeze_metadata_index(&fixture.software)?;
            let owner = ChangingOwner {
                inner: SourceMetadataIndexOwner::new(
                    fixture.store.clone(),
                    fixture.tracker.clone(),
                    scope,
                    vec![],
                    frozen,
                )?,
                change_once: change_once.clone(),
                file: fixture.file.clone(),
            };
            engine.register_materialized(&record)?;
            engine.native_materialize_index(record, Arc::new(owner))
        })
        .unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(result["sourceIndexedNodes"], 2);
        assert_eq!(result["sourceIndexMaterialized"], true);
        assert_eq!(result["saved"], false);
        assert_eq!(fixture.tracker.performance_counters()["bytesRead"], 0);
        assert_eq!(
            result["revisionId"],
            fixture.tracker.bundle_record(&fixture.software).unwrap()["bundleIndexSource"]
                ["revisionId"]
        );
    }

    #[test]
    fn no_native_policy_means_no_vault_unlock_or_injected_source_admission() {
        let fixture = Fixture::new(false, false, false);
        let before = fixture.vault.access_log().unwrap();
        let admitted = Arc::new(AtomicUsize::new(0));
        let count = admitted.clone();
        let result = ObservationSession::start_injected(
            fixture.store.clone(),
            fixture.tracker.clone(),
            fixture.policy.clone(),
            vec![],
            501,
            move |_| {
                count.fetch_add(1, Ordering::AcqRel);
                anyhow::bail!("must not construct source");
            },
            config(),
            None,
        );
        assert!(result.is_err());
        assert_eq!(admitted.load(Ordering::Acquire), 0);
        assert_eq!(fixture.vault.access_log().unwrap(), before);
    }

    #[test]
    fn unknown_executable_remains_a_diagnostic_without_any_process_source() {
        let fixture = Fixture::new(true, false, false);
        let admitted = Arc::new(AtomicUsize::new(0));
        let count = admitted.clone();
        let session = ObservationSession::start_injected(
            fixture.store.clone(),
            fixture.tracker.clone(),
            fixture.policy.clone(),
            vec![],
            501,
            move |_| {
                count.fetch_add(1, Ordering::AcqRel);
                anyhow::bail!("unknown image must not start a source");
            },
            config(),
            None,
        )
        .unwrap();
        let status = session.status().unwrap();
        assert_eq!(status["running"], false);
        assert_eq!(status["unconfirmedBundles"], 1);
        assert_eq!(status["observedBundles"], 0);
        assert_eq!(admitted.load(Ordering::Acquire), 0);
        assert!(!status.to_string().contains(fixture.app.to_str().unwrap()));
        session.shutdown().unwrap();
    }

    #[test]
    fn actual_materialized_instance_ids_sign_hints_and_selected_files_never_expand() {
        let fixture = Fixture::new(true, true, true);
        let running = Arc::new(AtomicBool::new(true));
        let calls = Arc::new(AtomicUsize::new(0));
        let live = running.clone();
        let observed = calls.clone();
        let file = DescriptorSample {
            path: fixture.file.clone(),
            identity: NativeFileIdentity::from(&stamp(&fixture.file)),
        };
        let expected = fixture.app_id.clone();
        let (tx, rx) = sync_channel(LIFECYCLE_EVENT_LIMIT);
        let sink: SourceGraphSink = Arc::new(move |snapshot, bindings| {
            assert_eq!(bindings[0].app_id(), expected);
            assert_eq!(bindings[0].source_app_id(), "steam:480");
            assert_eq!(snapshot.files.len(), 0); // unselected slot.dat is not parent permission
            let _ = tx.try_send((snapshot.epoch, snapshot.applications[0].execution_state));
            Ok(())
        });
        let session = ObservationSession::start_injected(
            fixture.store.clone(),
            fixture.tracker.clone(),
            fixture.policy.clone(),
            vec![],
            501,
            move |scope| {
                let app = &scope.native_applications()[0];
                assert_eq!(
                    scope.roots().next().unwrap().allowed_files,
                    Some(BTreeSet::from(["game.bin".to_owned()]))
                );
                let process = ProcessDescriptor {
                    generation: ProcessGeneration {
                        pid: 41,
                        uid: 501,
                        start: [9, 1],
                        namespace: [1, 1],
                    },
                    executable: app.executable.clone(),
                    executable_identity: NativeFileIdentity::from(&app.executable_stamp),
                    image_binding: ImageIdentityBinding::MappedImageNativeFile,
                    bundle_identifier: None,
                };
                Ok(Box::new(PollingSource::new(InjectedProcesses {
                    process,
                    file,
                    running: live,
                    calls: observed,
                    on_first_process: None,
                })) as Box<dyn EvidenceSource>)
            },
            config(),
            Some(sink),
        )
        .unwrap();
        let (running_epoch, _) = wait_for_execution_state(
            &rx,
            ExecutionState::Running,
            0,
            Instant::now() + Duration::from_secs(10),
            LIFECYCLE_EVENT_LIMIT,
        )
        .unwrap();
        let record = fixture.tracker.bundle_record(&fixture.software).unwrap();
        assert_eq!(record["appId"], fixture.app_id);
        assert_eq!(record["appRunning"], true);
        assert_eq!(record["roots"][0]["allowedFiles"], json!(["game.bin"]));
        let status = session.status().unwrap();
        assert!(status["emittedHints"].as_u64().unwrap() >= 1);
        assert_eq!(status["completeness"], "unknown");
        assert_eq!(status["clean"], false);
        assert!(!status
            .to_string()
            .contains(fixture.executable.to_str().unwrap()));
        let after_epoch = session.worker.as_ref().unwrap().snapshot().unwrap().epoch;
        assert!(after_epoch >= running_epoch);
        let deadline = Instant::now() + Duration::from_secs(10);
        running.store(false, Ordering::Release);
        session.request_reconcile().unwrap();
        let (closed_epoch, _) = wait_for_execution_state(
            &rx,
            ExecutionState::NotObservedRunning,
            after_epoch,
            deadline,
            LIFECYCLE_EVENT_LIMIT,
        )
        .unwrap();
        assert!(closed_epoch > after_epoch);
        session.shutdown().unwrap();
        let joined_count = calls.load(Ordering::Acquire);
        assert_eq!(session.status().unwrap()["running"], false);
        assert_eq!(calls.load(Ordering::Acquire), joined_count);
        assert_eq!(
            fixture.tracker.bundle_record(&fixture.software).unwrap()["appRunning"],
            false
        );
        assert!(
            fixture
                .tracking
                .observation_scopes
                .lock()
                .unwrap()
                .is_empty(),
            "native owner, not TrackingStore::issue_grant, signs observation scopes"
        );
        let accepted = fixture.tracking.accepted_observations.lock().unwrap();
        assert!(!accepted.is_empty());
        assert!(accepted
            .iter()
            .all(|scope| scope["appId"] == fixture.app_id));
    }

    #[test]
    fn protected_native_id_cannot_be_rebound_as_a_harmless_executable_name() {
        let fixture = Fixture::new(true, true, true);
        let admitted = Arc::new(AtomicUsize::new(0));
        let count = admitted.clone();
        let protected = NativeFileIdentity::from(&stamp(&fixture.executable));
        let session = ObservationSession::start_internal(
            fixture.store.clone(),
            fixture.tracker.clone(),
            fixture.policy.clone(),
            vec![],
            vec![protected],
            Some(501),
            None,
            || anyhow::bail!("must not query the ambient user"),
            move |_| {
                count.fetch_add(1, Ordering::AcqRel);
                anyhow::bail!("protected image must not start a source")
            },
            config(),
        )
        .unwrap();
        let status = session.status().unwrap();
        assert_eq!(status["running"], false);
        assert_eq!(status["unconfirmedBundles"], 1);
        assert_eq!(status["protectedNativeFileCount"], 1);
        assert_eq!(admitted.load(Ordering::Acquire), 0);
        assert!(fixture
            .tracking
            .accepted_observations
            .lock()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn native_policy_revoked_during_injected_poll_discards_all_proofs_and_signatures() {
        let fixture = Fixture::new(true, true, false);
        let record = fixture.tracker.bundle_record(&fixture.software).unwrap();
        let authority = fixture.tracker.root_authority(&fixture.software).unwrap();
        let verifier = |kind: &str, scope: &Value, grant: &Value| {
            fixture.store.verify_grant(kind, scope, grant)
        };
        let binding = TrackerBundleBinding::from_native_records(
            &record,
            &authority,
            &fixture.executable,
            &verifier,
        )
        .unwrap();
        let mut request = ScopeRequest::new("mid-poll-revocation", 501, vec![], vec![]);
        binding.append_to_scope(&mut request).unwrap();
        let policy = fixture.store.app_tracking_policy().unwrap().unwrap();
        let shared = Shared::new("fixture", false);
        let consent: Arc<dyn ScopeConsent> = Arc::new(Consent {
            store: fixture.store.clone(),
            shared: shared.clone(),
            expected_request_hash: request.fingerprint().unwrap(),
            policy_scope: policy["policyScope"].clone(),
            policy_grant: policy["policyGrant"].clone(),
            tracking: vec![TrackingAuthority {
                scope: authority["scope"].clone(),
                grant: authority["grant"].clone(),
            }],
        });
        let scope = ObservationScope::approve(request, consent).unwrap();
        let context = scope.context();
        let app = &scope.native_applications()[0];
        let process = ProcessDescriptor {
            generation: ProcessGeneration {
                pid: 41,
                uid: 501,
                start: [9, 1],
                namespace: [1, 1],
            },
            executable: app.executable.clone(),
            executable_identity: NativeFileIdentity::from(&app.executable_stamp),
            image_binding: ImageIdentityBinding::MappedImageNativeFile,
            bundle_identifier: None,
        };
        let store = fixture.store.clone();
        let probe = InjectedProcesses {
            process,
            file: DescriptorSample {
                path: fixture.file.clone(),
                identity: NativeFileIdentity::from(&stamp(&fixture.file)),
            },
            running: Arc::new(AtomicBool::new(true)),
            calls: Arc::new(AtomicUsize::new(0)),
            on_first_process: Some(Box::new(move || store.clear_app_tracking_policy())),
        };
        let mut engine = ObservationEngine::new(
            scope,
            Box::new(PollingSource::new(probe)),
            ObservationLimits::default(),
        )
        .unwrap();
        let snapshot = engine.reconcile(100).unwrap();
        assert!(snapshot.files.is_empty());
        assert!(snapshot
            .applications
            .iter()
            .all(|app| app.active_sessions.is_empty()));
        assert!(snapshot
            .gaps
            .iter()
            .any(|gap| gap.reason == GapReason::ConsentRevoked));
        assert!(shared.revoked.load(Ordering::Acquire));
        assert!(!shared.admission_valid.load(Ordering::Acquire));
        let by_app = BTreeMap::from([(binding.app_id().to_owned(), 0)]);
        process_snapshot(
            &fixture.store,
            &fixture.tracker,
            &Arc::from(vec![binding]),
            &by_app,
            &context,
            &policy["policyScope"],
            &policy["policyGrant"],
            &shared,
            snapshot,
            None,
        )
        .unwrap();
        assert!(fixture
            .tracking
            .accepted_observations
            .lock()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_real_source_gap_signs_only_unknown_change_hints_never_fake_lifecycle() {
        let fixture = Fixture::new(true, true, false);
        let (tx, rx) = sync_channel(2);
        let sink: SourceGraphSink = Arc::new(move |snapshot, _| {
            assert!(snapshot
                .applications
                .iter()
                .all(|app| app.active_sessions.is_empty()));
            assert!(snapshot
                .gaps
                .iter()
                .any(|gap| gap.reason == GapReason::SourcePermissionDenied));
            let _ = tx.try_send(());
            Ok(())
        });
        let session = ObservationSession::start_injected(
            fixture.store.clone(),
            fixture.tracker.clone(),
            fixture.policy.clone(),
            vec![],
            501,
            |_| {
                Ok(Box::new(native::UnavailableSource::new(
                    SourceKind::InjectedFixture,
                    CapabilityState::NeedsNativePermission,
                    "injected source denial",
                )) as Box<dyn EvidenceSource>)
            },
            config(),
            Some(sink),
        )
        .unwrap();
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
        session.shutdown().unwrap();
        let accepted = fixture.tracking.accepted_observations.lock().unwrap();
        assert!(!accepted.is_empty());
        assert!(accepted
            .iter()
            .all(|scope| scope["kind"] == "change_hint" && scope["appId"] == fixture.app_id));
        assert!(fixture.tracker.bundle_record(&fixture.software).unwrap()["appRunning"].is_null());
        assert_eq!(session.status().unwrap()["clean"], false);
    }

    #[test]
    fn global_limits_are_explicit_not_the_old_sixty_four_root_cutoff() {
        assert_eq!(MAX_ROOTS, 4096);
        assert_eq!(MAX_APPS, 4096);
        let limits = ObservationLimits {
            max_roots: MAX_ROOTS,
            max_applications: MAX_APPS,
            ..ObservationLimits::default()
        };
        limits.validate().unwrap();
    }
}
