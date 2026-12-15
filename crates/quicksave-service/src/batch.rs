// SPDX-License-Identifier: GPL-3.0-only
//! Actual all/selected-app upload groups over the existing service transfer path.
//!
//! # Parent wiring (required, not optional success fallbacks)
//!
//! Declare `mod native_plans; mod batch;` and attach one `Arc<NativeBatchRuntime>`
//! to the service after construction. Construct with `NativeBatchRuntime::open`
//! using the service, private storage path, native signer, `BatchSourceVerifier`,
//! and `BatchRecovery`. `preview_upload_all`, `approval_scope`, `execute`,
//! `operation`, `cancel`, `retry` are the bounded native gateway entry points.
//!
//! In `WorkspaceService::publication_guard`, if the private plan parameters have
//! `_nativeBatchPlanId`, call the runtime's `check_child_publication(id, plan_id)`
//! BEFORE publication. This installs the durable group cancellation/root guard
//! in the ACTUAL source callback; omission must not be advertised as supported.
//! `NativeBatchRuntime::confirm_core_hooks_installed()` is a native-only
//! constructor handoff, never an incoming JSON flag.
//! Also call `finalize_child(source_id, work, success).await` inside
//! run_transfer to authenticate and acknowledge the exact work. Both hooks are required by
//! `confirm_core_hooks_installed`, not merely a terminal service activity.
//!
//! `BatchSourceVerifier::authenticate` MUST use the actual source's private
//! submission/replay HMAC and real worker owner with the expected exact native
//! roots/capture/mode/provider. No DB JSON, matching ID or service activity alone
//! authenticates a source operation. Missing native support explicitly errors.
//! `reauthenticate_existing` is called ONLY by an admitted explicit group
//! execution/retry, before the coordinator sees retained capture bindings. It is
//! never called by preview, approval, status, cancellation or child monitoring.
//!
//! `BatchRecovery::recover_original_work` may return only the original
//! authenticated work/receipt, with tracker/source reattachment already done.
//! It may not call prepare_upload_scope on today's files. If unavailable,
//! `mark_unknown_dirty` must durably invalidate the exact software baseline; the
//! group reports a reconciliation gap and NEVER resubmits a completed source.
//!
//! Native children use `run_transfer` with fixed source IDs and non-admitted
//! child lifetime guards. One group owns admission/close protection. Source
//! pack/chunk concurrency is untouched; children are not per-file uploads.

use crate::{
    boundary as dto,
    interfaces::{NativeFuture, PublishGuard},
    native_plans::{
        self, FinalizedNativeChild, FrozenCaptureBinding, FrozenNativePlan, FrozenNativePlanStore,
        NativeHistoryChild, NativeHistoryMetadata, ReconciliationGap, ReconciliationGapKind,
    },
    operations::{
        ChildDispatch, ChildState, FrozenChildPlan, FrozenPlanSet, NativeObservation,
        NativeOperationBackend, OperationBindings, OperationCoordinator, OperationFuture,
        OperationSummary, ParentState, PublicationGuard, SelectionIntent, StoreSigner,
        MAX_APPS_PER_PLAN, MAX_CHILDREN_PER_JOB,
    },
    Active, Operation, OperationGuard, RetryPlan, WorkspaceService,
};
#[cfg(test)]
use crate::{interfaces::SourceGuard, operations::NativeChildStatus};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
    time::Duration,
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceProofPurpose {
    Observation,
    Cancellation,
}

/// Produced ONLY by the injected native source verifier after the actual source
/// authenticates its submission/committed receipt. This is not an IPC DTO and
/// there is no Deserialize implementation or `"authenticated":true` escape.
#[derive(Clone, Debug)]
pub struct VerifiedSourceOperation {
    pub purpose: SourceProofPurpose,
    pub observation: NativeObservation,
    pub root_authority_revision: String,
    pub capture_digest: Option<String>,
    /// Stable actual source submission/selection/repository binding digest.
    pub binding_digest: Option<String>,
    /// Stable authenticated actual committed result, not a timestamp/status hash.
    pub completion_digest: Option<String>,
}
impl VerifiedSourceOperation {
    fn validate(
        &self,
        plan: &FrozenNativePlan,
        capture: Option<&FrozenCaptureBinding>,
        purpose: SourceProofPurpose,
    ) -> Result<()> {
        ensure!(
            self.purpose == purpose
                && self.observation.source_id() == plan.source_id
                && self.root_authority_revision == plan.root_authority_revision,
            "Actual source attestation belongs to another frozen root/instance/child"
        );
        if let Some(capture) = capture {
            capture.validate(plan)?;
            ensure!(
                self.capture_digest.as_deref() == Some(capture.digest()?.as_str()),
                "Actual source selection differs from its original frozen capture"
            );
        } else {
            ensure!(
                self.capture_digest.is_none(),
                "A source record cannot add an unapproved captured scope"
            );
        }
        if let NativeObservation::Present { status } = &self.observation {
            if purpose == SourceProofPurpose::Observation {
                ensure!(
                    capture.is_some(),
                    "A source row exists without its original signed capture binding"
                );
                native_plans::checked_digest(
                    self.binding_digest
                        .as_deref()
                        .context("Actual source submission HMAC proof is unavailable")?,
                )?;
                if status.state == ChildState::Completed && !status.worker_running {
                    native_plans::checked_digest(
                        self.completion_digest
                            .as_deref()
                            .context("Actual source committed receipt proof is unavailable")?,
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// Parent native adapter requirements:
/// - Absence means an actual same-workspace StateDb + worker-owner lookup.
/// - Present observation authenticates source replay/submission HMAC, canonical
///   app, mode, provider/account binding and native exact root/file selection.
/// - Compare NativeSelection.snapshot_identity with capture.metadata_identity;
///   compare sorted logical file IDs against capture.selection_digest/count.
/// - Expected roots/source identity come from plan.registration_record(), whose
///   device MAC was checked first. Do not trust the row's own roots/digests.
/// - Cancellation verifies a retained exact-ID native capability and real
///   worker owner, even if current provider write/root authority was revoked.
///
/// Raw SQL/JSON status is never a successful implementation.
pub trait BatchSourceVerifier: Send + Sync + 'static {
    fn operation_manager(&self) -> quicksave_noland::OperationManager;
    fn require_supported(&self) -> Result<()>;
    fn wait_stopped(&self, _id: Uuid) -> NativeFuture<'_, ()> {
        Box::pin(async { bail!("Native child drain ownership is unavailable") })
    }
    fn authenticate<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        plan: &'a FrozenNativePlan,
        capture: Option<&'a FrozenCaptureBinding>,
        purpose: SourceProofPurpose,
    ) -> NativeFuture<'a, VerifiedSourceOperation>;

    /// Read-only registry/DB ownership of device-MAC-verified fixed IDs. This is
    /// NOT a committed-result proof and cannot mark data Saved. Never request
    /// provider credentials, read retry selections, or perform provider I/O.
    /// Implementations must check the same native workspace, backup kind and
    /// original canonical app ID. Missing support is honestly unknown.
    fn history_owners<'a>(
        &'a self,
        _plan_set_id: Uuid,
        _root_digest: &'a str,
        children: &'a [NativeHistoryChild],
    ) -> NativeFuture<'a, Vec<NativeObservation>> {
        Box::pin(async move {
            Ok(children
                .iter()
                .map(|child| NativeObservation::Unknown {
                    source_id: child.source_id,
                })
                .collect())
        })
    }

    /// Explicit execution/retry only. Authenticate the ORIGINAL retained source
    /// and capture, optionally reacquiring read-only provider access. Never
    /// submit, retry, recapture, or acknowledge a tracker baseline here.
    ///
    /// Polling must use `authenticate`, which cannot acquire provider secrets.
    /// Unsupported implementations fail closed rather than projecting guessed
    /// verified state from matching IDs or serialized source status.
    fn reauthenticate_existing<'a>(
        &'a self,
        _parent: &'a FrozenPlanSet,
        _plan: &'a FrozenNativePlan,
        _capture: &'a FrozenCaptureBinding,
    ) -> NativeFuture<'a, VerifiedSourceOperation> {
        Box::pin(async {
            bail!("Explicit original-source reauthentication is unavailable; no native source work was resubmitted")
        })
    }
}

/// Optional production optimization: verify one frozen snapshot with one native
/// store/grant frame, transiently pinning roots as needed. No JSON response can
/// implement this capability. Without it the correct (but more expensive)
/// per-instance native pin/verification path is used.
pub trait BatchRootVerifier: Send + Sync + 'static {
    fn verify_roots<'a>(&'a self, provider: &'a str, records: &'a [Value]) -> NativeFuture<'a, ()>;
}

#[derive(Clone, Debug)]
pub struct DirtyBaselineReceipt {
    pub software_id: String,
    pub root_authority_revision: String,
    pub proof_digest: String,
}

pub trait BatchRecovery: Send + Sync + 'static {
    /// Restore ONLY original work/generation/receipt into Tracker/source native
    /// controllers. NEVER obtain a fresh begin_upload/prepare_upload_scope here.
    fn recover_original_work<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        plan: &'a FrozenNativePlan,
        capture: &'a FrozenCaptureBinding,
        source: &'a VerifiedSourceOperation,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value>;
    /// Durably mark CURRENT data dirty/unknown only if the exact frozen software
    /// authority still matches. Preserve the prior authenticated baseline and
    /// physical version history; invalidate current confirmation/reuse instead.
    /// Return actual native persistence evidence.
    fn mark_unknown_dirty<'a>(
        &'a self,
        plan: &'a FrozenNativePlan,
        capture: Option<&'a FrozenCaptureBinding>,
        reason: ReconciliationGapKind,
    ) -> NativeFuture<'a, DirtyBaselineReceipt>;
}

/// Explicit unsupported recovery, never a pretend receipt or dirty-state ack.
#[allow(
    dead_code,
    reason = "retained fail-closed adapter for unsupported native implementations"
)]
pub struct UnavailableBatchRecovery;
impl BatchRecovery for UnavailableBatchRecovery {
    fn recover_original_work<'a>(
        &'a self,
        _: &'a FrozenPlanSet,
        _: &'a FrozenNativePlan,
        _: &'a FrozenCaptureBinding,
        _: &'a VerifiedSourceOperation,
        _: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async {
            bail!("Original native capture/receipt reattachment is not implemented; no source work was resubmitted")
        })
    }
    fn mark_unknown_dirty<'a>(
        &'a self,
        _: &'a FrozenNativePlan,
        _: Option<&'a FrozenCaptureBinding>,
        _: ReconciliationGapKind,
    ) -> NativeFuture<'a, DirtyBaselineReceipt> {
        Box::pin(async {
            bail!("Native tracker dirty/unknown reconciliation is unavailable; keep the workspace open")
        })
    }
}

#[derive(Debug)]
struct BatchGapError {
    baseline_dirty: bool,
}
impl std::fmt::Display for BatchGapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The original native capture needs authenticated reconciliation; it was not recaptured, resubmitted or acknowledged saved")
    }
}
impl std::error::Error for BatchGapError {}

struct ChildAttempt {
    parent: FrozenPlanSet,
    native_plan_id: Uuid,
    guard: PublicationGuard,
    running: AtomicBool,
    requires_service_admission: bool,
}

struct AttemptLease(Arc<ChildAttempt>, Arc<WorkspaceService>);

impl Drop for AttemptLease {
    fn drop(&mut self) {
        self.0.running.store(false, Ordering::Release);
        self.1.lifetime.changed.notify_waiters();
    }
}

pub struct WorkingNativeBatchBackend {
    service: Weak<WorkspaceService>,
    plans: Arc<FrozenNativePlanStore>,
    source: Arc<dyn BatchSourceVerifier>,
    recovery: Arc<dyn BatchRecovery>,
    attempts: Mutex<BTreeMap<Uuid, Arc<ChildAttempt>>>,
    operations: quicksave_noland::OperationManager,
    hooks_ready: AtomicBool,
}

pub struct NativeBatchRuntime {
    service: Weak<WorkspaceService>,
    pub(crate) plans: Arc<FrozenNativePlanStore>,
    pub(crate) ledger: Arc<OperationBindings>,
    backend: Arc<WorkingNativeBatchBackend>,
    coordinator: Arc<OperationCoordinator>,
    groups: Mutex<BTreeSet<Uuid>>,
    root_verifier: Mutex<Option<Arc<dyn BatchRootVerifier>>>,
    history_sources: Mutex<(BTreeSet<Uuid>, BTreeSet<Uuid>)>,
}

impl NativeBatchRuntime {
    pub fn open(
        service: &Arc<WorkspaceService>,
        path: &Path,
        signer: Arc<dyn StoreSigner>,
        group_store: quicksave_noland::NativeGroupStore,
        source: Arc<dyn BatchSourceVerifier>,
        recovery: Arc<dyn BatchRecovery>,
    ) -> Result<Arc<Self>> {
        quicksave_platform::ensure_private_directory(path)?;
        let root = quicksave_platform::SafeRoot::open(path)?;
        root.create_dir("native-plans")?;
        root.create_dir("operation-bindings")?;
        let plans = Arc::new(FrozenNativePlanStore::open(
            &path.join("native-plans"),
            signer.clone(),
        )?);
        let ledger = Arc::new(
            OperationBindings::open(&path.join("operation-bindings"), signer, group_store)?
                .with_history(plans.clone()),
        );
        plans.attach_history_ledger(&path.join("operation-bindings"))?;
        Self::with_stores(service, plans, ledger, source, recovery)
    }
    pub fn with_stores(
        service: &Arc<WorkspaceService>,
        plans: Arc<FrozenNativePlanStore>,
        ledger: Arc<OperationBindings>,
        source: Arc<dyn BatchSourceVerifier>,
        recovery: Arc<dyn BatchRecovery>,
    ) -> Result<Arc<Self>> {
        let service_weak = Arc::downgrade(service);
        let backend = Arc::new(WorkingNativeBatchBackend {
            service: service_weak.clone(),
            plans: plans.clone(),
            operations: source.operation_manager(),
            source,
            recovery,
            attempts: Mutex::new(BTreeMap::new()),
            hooks_ready: AtomicBool::new(false),
        });
        let coordinator = Arc::new(OperationCoordinator::new(ledger.clone(), backend.clone()));
        // IDs are hints until their device MAC is read, never execution authority.
        let groups = Mutex::new(ledger.list_ids()?.into_iter().collect());
        Ok(Arc::new(Self {
            service: service_weak,
            plans,
            ledger,
            backend,
            coordinator,
            groups,
            root_verifier: Mutex::new(None),
            history_sources: Mutex::new((BTreeSet::new(), BTreeSet::new())),
        }))
    }

    /// Native setup only: parent has installed BOTH documented core hooks.
    /// No frontend parameter can enable these capabilities.
    pub fn confirm_core_hooks_installed(&self) {
        self.backend.hooks_ready.store(true, Ordering::Release);
    }
    #[allow(
        dead_code,
        reason = "native-only verifier installation hook; not renderer authority"
    )]
    pub fn set_root_verifier(&self, verifier: Arc<dyn BatchRootVerifier>) -> Result<()> {
        *self
            .root_verifier
            .lock()
            .map_err(|_| anyhow::anyhow!("Native root verifier lock failed"))? = Some(verifier);
        Ok(())
    }

    pub fn has_batch(&self, id: &str) -> bool {
        let Ok(id) = Uuid::parse_str(id) else {
            return false;
        };
        // Routing only. The executing action loads the signed plan once.
        self.groups
            .lock()
            .map(|groups| groups.contains(&id))
            .unwrap_or(false)
    }

    pub async fn preview_upload_all(self: &Arc<Self>, params: Value) -> Result<Value> {
        dto::validate_action("preview_upload_all", &params)?;
        self.backend.require_ready()?;
        let service = self.service()?;
        ensure!(
            !service.inventory_scanning()?,
            "Wait for the native application inventory before planning a batch upload"
        );
        let _active = Active::acquire(&service.lifetime, false)?;
        let provider = dto::id(&params, "providerId")?.to_owned();
        let mut snapshot = service.snapshot()?;
        let provider_record = dto::provider_record(&snapshot, &provider)?.clone();
        ensure!(
            provider_record["status"] != "disconnected" && provider_record["readOnly"] != true,
            "Choose a connected writable provider before planning an all-app upload"
        );
        let selected = selected_instances(&params)?;
        let mut available = BTreeMap::new();
        for record in snapshot["software"]
            .as_array_mut()
            .context("Native software snapshot missing")?
        {
            if FrozenNativePlan::is_scope_candidate(record, &provider) {
                let id = dto::id(record, "id")?.to_owned();
                ensure!(
                    available.insert(id, record.take()).is_none(),
                    "Duplicate native software instance ID"
                );
            }
        }
        let records = match selected {
            Some(ids) => ids.into_iter().map(|id| available.remove(&id).context(
                "Select tracked applications or approved whole folders bound to this provider. File-only sources require an explicit file selection."
            )).collect::<Result<Vec<_>>>()?,
            None => available.into_values().collect(),
        };
        ensure!(
            !records.is_empty() && records.len() <= MAX_APPS_PER_PLAN,
            "Select 1–4096 tracked applications bound to this provider"
        );
        let id = Uuid::new_v4();
        let mut plans = Vec::with_capacity(records.len());
        let verifier = self
            .root_verifier
            .lock()
            .map_err(|_| anyhow::anyhow!("Native root verifier lock failed"))?
            .clone();
        if let Some(verifier) = &verifier {
            verifier.verify_roots(&provider, &records).await?;
        }
        for record in &records {
            // Real tracker grant/native-handle verification; no content read or
            // directory discovery is performed by this planner.
            if verifier.is_none() {
                let pin = service.pin(record.clone()).await?;
                service.verify_pin(&pin).await?;
            }
            plans.push(FrozenNativePlan::from_record(id, &provider_record, record)?);
        }
        ensure!(
            !service.inventory_scanning()?,
            "The native application inventory changed; review a new batch preview when it finishes"
        );
        let current = service.snapshot()?;
        if params.get("softwareIds").is_none() {
            let current_ids = current["software"]
                .as_array()
                .context("Native software snapshot missing")?
                .iter()
                .filter(|record| FrozenNativePlan::is_scope_candidate(record, &provider))
                .map(|record| dto::id(record, "id"))
                .collect::<Result<BTreeSet<_>>>()?;
            ensure!(
                current_ids
                    .into_iter()
                    .eq(plans.iter().map(|plan| plan.software_id.as_str())),
                "The native-approved inventory changed; review a new all-app preview"
            );
        }
        let current = crate::native_plans::GroupSnapshot::new(&current, &provider)?;
        for plan in &plans {
            current.verify(plan)?;
        }
        let intent = if params.get("softwareIds").is_some() {
            SelectionIntent::SelectedApps
        } else {
            SelectionIntent::AllApprovedApps
        };
        let native_store = self.plans.clone();
        let ledger = self.ledger.clone();
        let provider_for_write = provider.clone();
        let summary = tokio::task::spawn_blocking(move || {
            let (frozen, summary) = native_store.freeze(id, &provider_for_write, intent, &plans)?;
            ledger.freeze(frozen)?;
            Ok::<_, anyhow::Error>(summary)
        })
        .await
        .map_err(|_| anyhow::anyhow!("Native batch plan persistence worker failed"))??;
        self.groups
            .lock()
            .map_err(|_| anyhow::anyhow!("Batch state lock failed"))?
            .insert(id);
        Self::describe_summary(summary)
    }

    pub fn public_summary(&self, id: Uuid) -> Result<Value> {
        Self::describe_summary(self.plans.summary(id)?)
    }

    fn describe_summary(mut summary: Value) -> Result<Value> {
        let count = summary["softwareCount"]
            .as_u64()
            .context("Native batch count missing")?;
        summary["summary"]=json!(format!(
            "Save {count} approved software instance(s) to this provider. The exact software identities and native roots are frozen; each child's file metadata is captured when it starts. Local data and cloud history are kept."
        ));
        dto::bounded(&summary, 32 * 1024)?;
        Ok(summary)
    }

    /// Discover retained groups without JS storage, source reauthentication,
    /// execution/retry/recovery, software enumeration, or provider credentials.
    /// Corrupt native journals are explicit errors, never skipped activities.
    pub async fn recent_activity(&self, limit: usize) -> Result<Vec<Value>> {
        let limit = limit.min(dto::MAX_ACTIVITY);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let ids = self
            .groups
            .lock()
            .map_err(|_| anyhow::anyhow!("Batch state lock failed"))?
            .iter()
            .copied()
            .collect::<Vec<_>>();
        ensure!(
            ids.len() <= crate::operations::MAX_STORED_PLANS,
            "Native batch history exceeds its retained-group bound"
        );
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut activities = Vec::new();
        for id in ids {
            // Retain one group's compact ownership keys at a time, not 64
            // copies of a 4096-child plan or any node/capture inventories.
            let plans = self.plans.clone();
            let ledger = self.ledger.clone();
            let metadata =
                tokio::task::spawn_blocking(move || plans.history_metadata(ledger.as_ref(), id))
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("Native batch history metadata worker failed")
                    })??;
            if metadata.admitted_at.is_none() {
                continue;
            }
            {
                let mut known = self
                    .history_sources
                    .lock()
                    .map_err(|_| anyhow::anyhow!("Native history source-membership lock failed"))?;
                if known.0.insert(metadata.plan_set_id) {
                    for child in &metadata.children {
                        known.1.insert(child.source_id);
                    }
                    ensure!(
                        known.0.len() <= crate::operations::MAX_STORED_PLANS
                            && known.1.len()
                                <= crate::operations::MAX_STORED_PLANS * MAX_APPS_PER_PLAN,
                        "Native group source-membership cache exceeds its bound"
                    );
                }
            }
            let live = self.live_activity(metadata.plan_set_id)?;
            let mut activity = if let Some(live) = live {
                live
            } else {
                self.restored_history_activity(&metadata).await?
            };
            activity["id"] = json!(metadata.plan_set_id);
            activity["operationId"] = json!(metadata.plan_set_id);
            activity["planSetId"] = json!(metadata.plan_set_id);
            activity["providerId"] = json!(metadata.provider_id);
            activity["createdAt"] = json!(metadata.created_at);
            // A timestamp from the signed original header, never "now" at
            // restart or a guessed timestamp from a source row.
            activity["startedAt"] = json!(metadata.created_at);
            activity["admittedAt"] = json!(metadata.admitted_at);
            if !activity["batch"].is_object() {
                activity["batch"] = json!({});
            }
            let apps = metadata
                .children
                .iter()
                .map(|child| child.app_id.as_str())
                .collect::<BTreeSet<_>>();
            activity["batch"]["softwareCount"] = json!(metadata.children.len());
            activity["batch"]["jobCount"] = json!(metadata.job_count);
            activity["batch"]["sourceAppCount"] = json!(apps.len());
            activity["batch"]["sampleSourceAppIds"] = json!(apps
                .into_iter()
                .filter(|id| !id.starts_with("windows-registry:"))
                .take(16)
                .collect::<Vec<_>>());
            activity["batch"]["historicalCompleted"] = json!(metadata.completed);
            activity["batch"]["rootDigest"] = json!(metadata.root_digest);
            activity["batch"]["selection"] = json!(metadata.selection);
            activity["batch"]["cancelRequested"] = json!(metadata.cancel_requested);
            activity["batch"]["currentDataStatus"] = json!("not_evaluated");
            dto::bounded(&activity, 32 * 1024)?;
            activities.push(activity);
        }
        activities.sort_by(|left, right| {
            right["startedAt"]
                .as_str()
                .cmp(&left["startedAt"].as_str())
                .then_with(|| left["id"].as_str().cmp(&right["id"].as_str()))
        });
        activities.truncate(limit);
        dto::bounded(&json!(activities), dto::MAX_OUTPUT_BYTES)?;
        Ok(activities)
    }

    /// Optional native-only footer/deduplication helper. Call recent_activity
    /// first; only device-MAC-verified ADMITTED membership enters this cache.
    /// This is display grouping, never source authentication or write authority.
    #[cfg(test)]
    pub fn is_group_source(&self, source_id: &str) -> bool {
        let Ok(id) = Uuid::parse_str(source_id) else {
            return false;
        };
        self.history_sources
            .lock()
            .map(|known| known.1.contains(&id))
            .unwrap_or(false)
    }

    async fn restored_history_activity(&self, metadata: &NativeHistoryMetadata) -> Result<Value> {
        let mut unknown = 0usize;
        let mut owner_unknown = 0usize;
        let mut active = 0usize;
        let mut failed = 0usize;
        let mut cancelled = 0usize;
        let mut interrupted = 0usize;
        let mut completed_known_drained = 0usize;
        let mut awaiting_finalization = 0usize;
        let mut all_absent = true;
        for page in metadata.children.chunks(MAX_CHILDREN_PER_JOB) {
            let observed = match self
                .backend
                .source
                .history_owners(metadata.plan_set_id, &metadata.root_digest, page)
                .await
            {
                Ok(observed) => observed,
                Err(_) => page
                    .iter()
                    .map(|child| NativeObservation::Unknown {
                        source_id: child.source_id,
                    })
                    .collect(),
            };
            ensure!(
                observed.len() == page.len(),
                "Native history ownership page changed its fixed child count"
            );
            let mut expected = page
                .iter()
                .map(|child| (child.source_id, child))
                .collect::<BTreeMap<_, _>>();
            for observation in observed {
                let child = expected.remove(&observation.source_id())
                    .context("Native history ownership added or duplicated a source outside its signed group")?;
                match observation {
                    NativeObservation::Absent { .. } => {
                        if child.completed {
                            completed_known_drained += 1;
                        }
                        if child.captured && !child.completed {
                            unknown += 1;
                        }
                    }
                    NativeObservation::Unknown { .. } => {
                        all_absent = false;
                        owner_unknown += 1;
                        unknown += 1;
                    }
                    NativeObservation::Present { status } => {
                        all_absent = false;
                        if status.worker_running {
                            active += 1;
                            if status.state == ChildState::Unknown {
                                unknown += 1;
                            }
                        } else if !status.state.terminal() {
                            if status.state == ChildState::Unknown {
                                owner_unknown += 1;
                                unknown += 1;
                            } else {
                                active += 1;
                            }
                        } else {
                            match status.state {
                                ChildState::Completed if child.completed => {
                                    completed_known_drained += 1
                                }
                                ChildState::Completed => awaiting_finalization += 1,
                                ChildState::Failed => failed += 1,
                                ChildState::Cancelled => cancelled += 1,
                                ChildState::Interrupted => interrupted += 1,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        let total = metadata.children.len();
        let unresolved_capture = metadata.captured > metadata.completed
            && (metadata.reconciliation_gaps == 0
                || metadata.reconciliation_gaps != metadata.settled_reconciliation_gaps);
        let close_blocked = owner_unknown > 0 || active > 0 || unresolved_capture;
        let completed = completed_known_drained == total && metadata.reconciliation_gaps == 0;
        let (state, phase) = if active > 0 {
            ("running", "native_operation")
        } else if metadata.reconciliation_gaps > 0 {
            ("interrupted", "durable_finalization_required")
        } else if completed && owner_unknown == 0 {
            ("completed", "finalized")
        } else {
            ("interrupted", "needs_native_reattachment")
        };
        // The only restart retry advertised without an original-work recovery
        // capability is genuinely never-captured work with authoritative source
        // absence. Its existing explicit retry path prepares inside frozen roots.
        let can_retry = all_absent
            && metadata.captured == 0
            && metadata.reconciliation_gaps == 0
            && !close_blocked
            && self.backend.require_ready().is_ok();
        Ok(json!({
            "id":metadata.plan_set_id,"operationId":metadata.plan_set_id,"planSetId":metadata.plan_set_id,
            "kind":"upload","name":"Save approved software group","providerId":metadata.provider_id,
            "state":state,"phase":phase,"canCancel":close_blocked,"canRetry":can_retry,
            "error":if phase == "needs_native_reattachment" || phase == "durable_finalization_required" {
                json!("This original native upload group needs explicit source reattachment or reconciliation. No source job was started and no current data was acknowledged saved.")
            } else { Value::Null },
            "batch":{
                "softwareCount":total,"jobCount":metadata.job_count,
                "completed":completed_known_drained,"failed":failed,"cancelled":cancelled,
                "interrupted":interrupted,"active":active,
                "notStarted":total-metadata.captured,
                "unknown":unknown,"awaitingFinalization":awaiting_finalization,
                "reconciliationRequired":metadata.reconciliation_gaps > 0,
                "reconciliationGapCount":metadata.reconciliation_gaps,
                "needsNativeReattachment":phase == "needs_native_reattachment",
                "historical":true,"closeBlocked":close_blocked,
            },
        }))
    }

    /// Called by the native upload_all dialog scope; no file list or private
    /// root/provider reference is exposed as incoming approval authority.
    pub fn approval_scope(&self, id: &str) -> Result<Value> {
        let id = parse_id(id)?;
        let frozen = self.ledger.load(id)?;
        let service = self.service()?;
        ensure!(
            !service.inventory_scanning()?,
            "Wait for the native application inventory before approving a batch upload"
        );
        let snapshot = service.snapshot()?;
        self.plans.verify_snapshot(&frozen, &snapshot)?;
        let mut summary = self.public_summary(id)?;
        summary["scopeFingerprint"] = json!(dto::fingerprint(&json!({
            "action":"upload_all","planSetId":id,"rootDigest":frozen.authority_revision,
            "providerScope":frozen.provider_scope,
        }))?);
        Ok(summary)
    }

    pub fn execute(self: &Arc<Self>, id: &str) -> Result<Value> {
        self.start_group(parse_id(id)?, false)
    }
    pub fn retry(self: &Arc<Self>, id: &str) -> Result<Value> {
        self.start_group(parse_id(id)?, true)
    }

    fn start_group(self: &Arc<Self>, id: Uuid, retry: bool) -> Result<Value> {
        self.backend.require_ready()?;
        let service = self.service()?;
        ensure!(
            retry || !service.inventory_scanning()?,
            "Wait for the native application inventory before starting a batch upload"
        );
        let frozen = self.ledger.load(id)?;
        let snapshot = service.snapshot()?;
        self.plans.verify_snapshot(&frozen, &snapshot)?;
        let active = Active::acquire(&service.lifetime, true)?;
        if retry {
            ensure!(
                self.plans.admission(id)?.is_some(),
                "A preview is not an executed upload; obtain upload_all confirmation first"
            );
        } else {
            self.plans.admit(&frozen)?;
        }
        {
            let mut operations = service
                .operations
                .lock()
                .map_err(|_| anyhow::anyhow!("Operation state lock failed"))?;
            if let Some(existing) = operations.get_mut(&id.to_string()) {
                ensure!(
                    retry || existing.activity["state"] != "completed",
                    "This completed group cannot be submitted again; inspect its history"
                );
                existing.cancelled = false;
                existing.activity = group_activity(id, json!(frozen.provider_id), None);
            } else {
                ensure!(
                    operations.len() < dto::MAX_ACTIVITY,
                    "Active operation history is full"
                );
                operations.insert(
                    id.to_string(),
                    Operation {
                        activity: group_activity(id, json!(frozen.provider_id), None),
                        native_id: None,
                        cancelled: false,
                        retry: None,
                    },
                );
            }
        }
        let runtime = self.clone();
        let lifetime = service.lifetime.clone();
        let accepted = self.backend.operations.spawn(
            id,
            async move {
                // Cancellation must drain the exact child and its receipt handoff
                // before the source releases this parent lease.
                let _drain = runtime.backend.operations.finalization_scope(id);
                let guard = OperationGuard {
                    active,
                    finalized: false,
                };
                runtime.run_group(frozen, retry, guard).await;
            },
            move |_| {
                lifetime.finalization_blocked.store(true, Ordering::Release);
            },
        );
        ensure!(accepted, "This source group is already running");
        Ok(json!({"operationId":id,"planSetId":id}))
    }

    async fn run_group(
        self: Arc<Self>,
        frozen: FrozenPlanSet,
        retry: bool,
        mut guard: OperationGuard,
    ) {
        let id = frozen.operation_id;
        let result = async {
            if self.backend.operations.cancel_requested(id) {
                let summary = self.coordinator.cancel(&frozen).await?;
                self.store_activity(
                    id,
                    group_activity(id, json!(frozen.provider_id), Some(&summary)),
                );
                return Ok(summary);
            }
            let runtime = self.as_ref();
            let provider = &frozen.provider_id;
            let summary = self
                .coordinator
                .run(
                    &frozen,
                    retry,
                    Some(&self.backend.operations),
                    |summary, existing| {
                        runtime
                            .store_activity(id, group_activity(id, json!(provider), Some(summary)));
                        let known = summary.unknown == 0;
                        async move {
                            if let Some(child) = existing {
                                if let Some(attempt) = runtime.backend.attempt(child)? {
                                    runtime.backend.wait_handoff(&attempt).await?;
                                } else if known {
                                    runtime.backend.source.wait_stopped(child).await?;
                                } else {
                                    bail!("The native source could not confirm child ownership");
                                }
                            }
                            Ok(())
                        }
                    },
                )
                .await?;
            self.store_activity(
                id,
                group_activity(id, json!(frozen.provider_id), Some(&summary)),
            );
            Ok::<_, anyhow::Error>(summary)
        }
        .await;
        match result {
            Ok(summary) => {
                guard.finalized = !summary.shutdown_blocked;
            }
            Err(error) => {
                // Failed attestation is NOT terminal success/failure of the
                // native worker. Try every exact source cancellation capability
                // before deciding that a reconciled gap may release ownership.
                let drained = match self.backend.cancel_local_flags(id) {
                    Ok(()) => self.coordinator.drain(&frozen).await,
                    Err(error) => Err(error),
                };
                let gap_persisted = error
                    .downcast_ref::<BatchGapError>()
                    .is_none_or(|gap| gap.baseline_dirty);
                let settled = if drained.is_ok() && gap_persisted {
                    self.backend.settle_error_dirty(&frozen).await.ok()
                } else {
                    None
                };
                let safe_gap = settled.is_some();
                let had_capture = settled.unwrap_or(true);
                let activity = json!({
                    "id":id,"kind":"upload","name":"Save approved software group",
                    "state":if safe_gap {if had_capture {"interrupted"} else {"failed"}} else {"running"},
                    "phase":if safe_gap && !had_capture {"failed"} else {"durable_finalization_required"},
                    "canCancel":!safe_gap,"canRetry":safe_gap && !had_capture,
                    "error":if safe_gap && !had_capture {dto::engine_error(&error)}
                        else {"The original native source/capture requires reconciliation. No captured source was recaptured or acknowledged saved."},
                });
                self.store_activity(id, activity);
                guard.finalized = safe_gap;
                if !safe_gap {
                    if let Some(service) = self.service.upgrade() {
                        service
                            .lifetime
                            .finalization_blocked
                            .store(true, Ordering::Release);
                    }
                }
            }
        }
    }

    pub async fn cancel(&self, id: &str) -> Result<Value> {
        let id = parse_id(id)?;
        let parent = self.ledger.load(id)?;
        self.backend.require_admitted(&parent)?;
        // Do this BEFORE waiting on coordinator.serial / metadata preparation.
        self.backend.cancel_local_flags(id)?;
        let summary = self.coordinator.cancel(&parent).await?;
        let activity = group_activity(id, json!(parent.provider_id), Some(&summary));
        self.store_activity(id, activity.clone());
        Ok(activity)
    }

    pub async fn operation(&self, id: &str) -> Result<Value> {
        let id = parse_id(id)?;
        ensure!(
            self.has_batch(&id.to_string()),
            "Unknown native batch group"
        );
        if let Some(activity) = self.live_activity(id)? {
            return Ok(activity);
        }
        if self.plans.admission(id)?.is_none() {
            let summary = self.public_summary(id)?;
            return Ok(json!({
                "id":id,"operationId":id,"planSetId":id,"kind":"upload","name":"Preview approved software group",
                "providerId":summary["providerId"],"state":"queued","phase":"preparing",
                "canCancel":false,"canRetry":false,"error":Value::Null,
                "batch":{"softwareCount":summary["softwareCount"],"previewOnly":true,"closeBlocked":false},
            }));
        }
        let parent = self.ledger.load(id)?;
        let reconciliation = self.backend.reconciliation_status(&parent).await?;
        let mut activity = match self.coordinator.status(&parent).await {
            Ok(summary) => group_activity(id, json!(parent.provider_id), Some(&summary)),
            Err(_) if reconciliation.is_some() => {
                let mut activity = group_activity(id, json!(parent.provider_id), None);
                activity["batch"] = json!({
                    "softwareCount":parent.child_count(),"jobCount":parent.jobs.len(),
                    "closeBlocked":true,
                });
                activity
            }
            Err(error) => return Err(error),
        };
        if let Some((count, settled)) = reconciliation {
            activity["state"] = json!(if settled { "interrupted" } else { "running" });
            activity["phase"] = json!("durable_finalization_required");
            activity["canCancel"] = json!(!settled);
            activity["canRetry"] = json!(false);
            activity["error"] = json!("The original native source/capture requires reconciliation. No captured source was recaptured or acknowledged saved.");
            activity["batch"]["reconciliationRequired"] = json!(true);
            activity["batch"]["reconciliationGapCount"] = json!(count);
            activity["batch"]["closeBlocked"] = json!(
                !settled
                    || self
                        .service()?
                        .lifetime
                        .finalization_blocked
                        .load(Ordering::Acquire)
            );
        }
        self.store_activity(id, activity.clone());
        Ok(activity)
    }
    pub async fn batch_status(&self, params: &Value) -> Result<Value> {
        self.operation(dto::id(params, "planSetId")?).await
    }

    pub fn check_child_publication(&self, source_id: &str, native_plan_id: &str) -> Result<()> {
        self.backend
            .check_child_publication(parse_id(source_id)?, parse_id(native_plan_id)?)
    }
    /// Native run_transfer validation for a zero-node full-root snapshot. This
    /// does not accept a JSON approval flag: the live exact child owner and its
    /// device-MAC-authenticated capture must already hold verified native proof.
    pub fn check_empty_child_work(&self, source_id: &str, work: &Value) -> Result<()> {
        let source_id = parse_id(source_id)?;
        let attempt = self
            .backend
            .attempt(source_id)?
            .context("Empty native capture has no original batch child owner")?;
        self.backend
            .check_child_publication(source_id, attempt.native_plan_id)?;
        let parent = &attempt.parent;
        let child = WorkingNativeBatchBackend::child_for_source(parent, source_id)?;
        let plan = self.plans.plan(parent.operation_id, child)?;
        let capture = self
            .plans
            .capture(&plan)?
            .context("Original empty capture binding is missing")?;
        ensure!(
            capture.file_count == 0
                && capture.empty_full_scope_proof_digest.is_some()
                && capture.matches_work(&plan, work)?,
            "Zero-node native work lacks its original verified full-snapshot grant"
        );
        Ok(())
    }
    pub async fn finalize_child(&self, source_id: &str, work: &Value, success: bool) -> Result<()> {
        self.backend
            .finalize_child(parse_id(source_id)?, work, success)
            .await
    }
    fn service(&self) -> Result<Arc<WorkspaceService>> {
        self.service
            .upgrade()
            .context("Native batch workspace is unavailable")
    }
    fn live_activity(&self, id: Uuid) -> Result<Option<Value>> {
        if !self.backend.operations.is_running(id) {
            return Ok(None);
        }
        Ok(self
            .service()?
            .operations
            .lock()
            .map_err(|_| anyhow::anyhow!("Operation state lock failed"))?
            .get(&id.to_string())
            .map(|operation| operation.activity.clone()))
    }
    fn store_activity(&self, id: Uuid, activity: Value) {
        if let Some(service) = self.service.upgrade() {
            service.patch_operation(&id.to_string(), activity);
        }
    }
}

impl WorkingNativeBatchBackend {
    fn require_ready(&self) -> Result<()> {
        ensure!(
            self.hooks_ready.load(Ordering::Acquire),
            "Native batch publication and pre-finalization hooks are not installed"
        );
        self.source.require_supported()?;
        ensure!(
            self.service()?.engine.native_capture_supported(),
            "Actual native source capture is unavailable for batch uploads"
        );
        Ok(())
    }
    fn require_admitted(&self, parent: &FrozenPlanSet) -> Result<()> {
        let admission = self
            .plans
            .admission(parent.operation_id)?
            .context("A signed preview is not native upload admission")?;
        ensure!(
            admission.root_digest == parent.authority_revision
                && admission.provider_digest == parent.provider_scope,
            "Original native group admission scope changed"
        );
        Ok(())
    }
    fn service(&self) -> Result<Arc<WorkspaceService>> {
        self.service
            .upgrade()
            .context("Native batch workspace is unavailable")
    }
    fn attempt(&self, id: Uuid) -> Result<Option<Arc<ChildAttempt>>> {
        Ok(self
            .attempts
            .lock()
            .map_err(|_| anyhow::anyhow!("Batch child owner lock failed"))?
            .get(&id)
            .cloned())
    }
    async fn wait_handoff(&self, attempt: &ChildAttempt) -> Result<()> {
        let service = self.service()?;
        loop {
            let changed = service.lifetime.changed.notified();
            if !attempt.running.load(Ordering::Acquire) {
                return Ok(());
            }
            changed.await;
        }
    }
    fn cancel_local_flags(&self, parent: Uuid) -> Result<()> {
        self.operations.cancel(parent);
        let ids = self
            .attempts
            .lock()
            .map_err(|_| anyhow::anyhow!("Batch child owner lock failed"))?
            .iter()
            .filter(|(_, attempt)| {
                attempt.parent.operation_id == parent && attempt.running.load(Ordering::Acquire)
            })
            .map(|(id, _)| id.to_string())
            .collect::<Vec<_>>();
        let service = self.service()?;
        let mut operations = service
            .operations
            .lock()
            .map_err(|_| anyhow::anyhow!("Operation state lock failed"))?;
        for id in ids {
            if let Some(operation) = operations.get_mut(&id) {
                operation.cancelled = true;
            }
        }
        Ok(())
    }
    fn check_child_publication(&self, source: Uuid, plan_id: Uuid) -> Result<()> {
        self.require_ready()?;
        let attempt = self
            .attempt(source)?
            .context("This batch child has no native publication owner")?;
        ensure!(
            attempt.native_plan_id == plan_id && attempt.running.load(Ordering::Acquire),
            "Batch publication belongs to an ended or different child attempt"
        );
        (attempt.guard)()
    }
    async fn authenticated(
        &self,
        parent: &FrozenPlanSet,
        plan: &FrozenNativePlan,
        capture: Option<&FrozenCaptureBinding>,
        purpose: SourceProofPurpose,
    ) -> Result<VerifiedSourceOperation> {
        self.require_admitted(parent)?;
        self.source.require_supported()?;
        let result = self
            .source
            .authenticate(parent, plan, capture, purpose)
            .await
            .map_err(|_| {
                anyhow::anyhow!("Actual native source binding authentication is unavailable")
            })?;
        result.validate(plan, capture, purpose)?;
        Ok(result)
    }
    fn child_for_source(parent: &FrozenPlanSet, id: Uuid) -> Result<&FrozenChildPlan> {
        parent
            .children()
            .find(|child| child.source_id == id)
            .context("Source child is not in this frozen group")
    }

    async fn finalize_child(&self, id: Uuid, work: &Value, success: bool) -> Result<()> {
        self.require_ready()?;
        let attempt = self
            .attempt(id)?
            .context("Native batch finalization owner is missing")?;
        let parent = &attempt.parent;
        let child = Self::child_for_source(parent, id)?;
        let plan = self.plans.plan(parent.operation_id, child)?;
        let capture = self
            .plans
            .capture(&plan)?
            .context("Native batch capture binding is missing")?;
        ensure!(
            capture.matches_work(&plan, work)?,
            "Tracker finalization changed its original source capture/work/generation"
        );
        if !success {
            return Ok(());
        }
        if attempt.requires_service_admission {
            let admitted_id = self
                .service()?
                .operations
                .lock()
                .map_err(|_| anyhow::anyhow!("Operation state lock failed"))?
                .get(&id.to_string())
                .and_then(|operation| operation.native_id.clone());
            ensure!(
                admitted_id.as_deref() == Some(id.to_string().as_str()),
                "Actual native admission changed the frozen batch source ID"
            );
        }
        let source = match self
            .authenticated(
                parent,
                &plan,
                Some(&capture),
                SourceProofPurpose::Observation,
            )
            .await
        {
            Ok(source) => source,
            Err(_) => {
                return Err(self
                    .reconciliation_gap(
                        &plan,
                        Some(&capture),
                        ReconciliationGapKind::SourceAuthentication,
                        false,
                    )
                    .await);
            }
        };
        ensure!(
            matches!(&source.observation,NativeObservation::Present {status}
            if status.state==ChildState::Completed && !status.worker_running),
            "Actual source worker/commit is not authenticated terminal completion"
        );
        // This is the actual Tracker API, whose production implementation
        // verifies the prepared native receipt/grants, not incoming JSON.
        let receipt = self
            .service()?
            .tracking_call("verify_capture_receipt", json!({"workId":capture.work_id}))
            .await?;
        ensure!(
            receipt["verified"] == true
                && receipt["workId"] == capture.work_id
                && receipt["generation"].as_u64() == Some(capture.generation)
                && receipt["sourceExpectedManifestAuthPreserved"] == true,
            "Actual tracker source receipt did not verify the original work"
        );
        let capture_digest = capture.digest()?;
        let tracker_receipt_digest = native_plans::fingerprint(&json!({
            "capture":capture_digest,"source":source.completion_digest,"receipt":receipt,
        }))?;
        let proof = FinalizedNativeChild {
            source_id: id,
            native_plan_digest: child.native_plan_digest.clone(),
            capture_digest,
            source_proof_digest: source
                .completion_digest
                .context("Actual committed source proof missing")?,
            tracker_receipt_digest,
            generation: capture.generation,
        };
        self.service()?.finalize_work(work, true).await?;
        if self.plans.finalize(&plan, &proof).is_err() {
            return Err(self
                .reconciliation_gap(
                    &plan,
                    Some(&capture),
                    ReconciliationGapKind::TrackerFinalization,
                    true,
                )
                .await);
        }
        Ok(())
    }

    async fn reconciliation_gap(
        &self,
        plan: &FrozenNativePlan,
        capture: Option<&FrozenCaptureBinding>,
        kind: ReconciliationGapKind,
        known_drained: bool,
    ) -> anyhow::Error {
        let dirty = self.recovery.mark_unknown_dirty(plan, capture, kind).await;
        let baseline_dirty = match dirty {
            Ok(receipt) => {
                receipt.software_id == plan.software_id
                    && receipt.root_authority_revision == plan.root_authority_revision
                    && native_plans::checked_digest(&receipt.proof_digest).is_ok()
            }
            Err(_) => false,
        };
        let recorded = self
            .plans
            .record_gap(
                plan,
                &ReconciliationGap {
                    source_id: plan.source_id,
                    native_plan_digest: plan.digest().unwrap_or_default(),
                    kind,
                    baseline_marked_dirty: baseline_dirty,
                    source_known_drained: known_drained,
                },
            )
            .is_ok();
        anyhow::Error::new(BatchGapError {
            baseline_dirty: baseline_dirty && recorded,
        })
    }

    async fn prepare_original_or_fail(
        &self,
        parent: &FrozenPlanSet,
        plan: &FrozenNativePlan,
        capture: &FrozenCaptureBinding,
        source: &VerifiedSourceOperation,
        guard: PublishGuard,
    ) -> Result<Value> {
        match self
            .recovery
            .recover_original_work(parent, plan, capture, source, guard)
            .await
        {
            Ok(work) => {
                ensure!(capture.matches_work(plan,&work)?,
                    "Recovered work is not the original authenticated capture; no recapture is allowed");
                Ok(work)
            }
            Err(_) => {
                let drained = matches!(&source.observation, NativeObservation::Absent { .. })
                    || matches!(&source.observation,
                    NativeObservation::Present {status} if status.terminal_and_drained());
                Err(self
                    .reconciliation_gap(
                        plan,
                        Some(capture),
                        ReconciliationGapKind::MissingOriginalWork,
                        drained,
                    )
                    .await)
            }
        }
    }

    fn install_attempt(
        &self,
        parent: &FrozenPlanSet,
        plan: &FrozenNativePlan,
        guard: PublicationGuard,
        requires_service_admission: bool,
    ) -> Result<Arc<ChildAttempt>> {
        let mut attempts = self
            .attempts
            .lock()
            .map_err(|_| anyhow::anyhow!("Batch child owner lock failed"))?;
        ensure!(
            attempts
                .get(&plan.source_id)
                .is_none_or(|attempt| !attempt.running.load(Ordering::Acquire)),
            "The same native source child is already owned by a running worker"
        );
        // Terminal attempts contain no inventories and need not accumulate. The
        // signed root/capture/finalization records remain durable on disk.
        attempts.retain(|_, attempt| attempt.running.load(Ordering::Acquire));
        ensure!(
            attempts.len() < MAX_CHILDREN_PER_JOB,
            "Native batch child-owner budget is full"
        );
        let attempt = Arc::new(ChildAttempt {
            parent: parent.clone(),
            native_plan_id: plan.native_plan_id,
            guard,
            running: AtomicBool::new(false),
            requires_service_admission,
        });
        attempts.insert(plan.source_id, attempt.clone());
        Ok(attempt)
    }

    fn launch(
        &self,
        parent: &FrozenPlanSet,
        plan: &FrozenNativePlan,
        work: Value,
        guard: PublicationGuard,
        retry: bool,
    ) -> Result<ChildDispatch> {
        self.require_ready()?;
        (guard)()?;
        let service = self.service()?;
        let attempt = self.install_attempt(parent, plan, guard, true)?;
        let active = Active::acquire(&service.lifetime, false)?; // group owns admission
        let id = plan.source_id.to_string();
        let mut params = json!({
            "softwareId":plan.software_id,"providerId":plan.provider_id,
            "_nativeBatchPlanId":plan.native_plan_id.to_string(),
        });
        if let Some(policy) = &plan.retry_storage_policy {
            params["_nativeRetryPolicy"] = policy.clone();
        }
        let scope = service.source_scope(&params)?;
        let retry_plan = RetryPlan {
            action: "upload".into(),
            params: params.clone(),
            captured: Some(crate::capture_summary(&work, &params)?),
            scope,
        };
        {
            let operations = service
                .operations
                .lock()
                .map_err(|_| anyhow::anyhow!("Operation state lock failed"))?;
            ensure!(
                operations
                    .get(&id)
                    .is_none_or(|operation| dto::terminal(&operation.activity)),
                "A fixed batch source ID already has a nonterminal service worker"
            );
        }
        service.insert_operation(
            &id,
            Operation {
                activity: json!({
                    "id":id,"kind":"upload","name":plan.name,"providerId":plan.provider_id,
                    "softwareId":plan.software_id,"state":"queued","phase":"preparing",
                    "canCancel":true,"canRetry":false,"startedAt":chrono::Utc::now().to_rfc3339(),
                    "error":Value::Null,
                }),
                native_id: None,
                cancelled: false,
                retry: None,
            },
        )?;
        attempt.running.store(true, Ordering::Release);
        let lease = AttemptLease(attempt, service.clone());
        Ok((
            plan.source_id,
            Box::pin(async move {
                let _lease = lease;
                let operation_guard = OperationGuard {
                    active,
                    finalized: false,
                };
                service
                    .run_transfer(
                        &id,
                        retry_plan,
                        Some(work),
                        retry.then(|| id.clone()),
                        operation_guard,
                    )
                    .await;
            }),
        ))
    }

    async fn settle_error_dirty(&self, parent: &FrozenPlanSet) -> Result<bool> {
        let id = parent.operation_id;
        let mut had_capture = false;
        for child in parent.children() {
            let plan = self.plans.plan(id, child)?;
            let Some(capture) = self.plans.capture(&plan)? else {
                continue;
            };
            had_capture = true;
            if self.plans.finalization(&plan)?.is_some()
                && self.plans.reconciliation(id, child)?.is_none()
            {
                continue;
            }
            let receipt = self
                .recovery
                .mark_unknown_dirty(
                    &plan,
                    Some(&capture),
                    ReconciliationGapKind::TrackerFinalization,
                )
                .await?;
            ensure!(
                receipt.software_id == plan.software_id
                    && receipt.root_authority_revision == plan.root_authority_revision,
                "Native dirty reconciliation belongs to another software authority"
            );
            native_plans::checked_digest(&receipt.proof_digest)?;
            self.plans.record_gap(
                &plan,
                &ReconciliationGap {
                    source_id: plan.source_id,
                    native_plan_digest: child.native_plan_digest.clone(),
                    kind: ReconciliationGapKind::TrackerFinalization,
                    baseline_marked_dirty: true,
                    source_known_drained: true,
                },
            )?;
        }
        Ok(had_capture)
    }

    async fn reconciliation_status(&self, parent: &FrozenPlanSet) -> Result<Option<(usize, bool)>> {
        let (count, mut settled) = self.plans.group_reconciliation(parent)?;
        if count == 0 {
            return Ok(None);
        }
        if settled {
            // An old signed drained marker does not prove CURRENT native worker
            // ownership. Recheck exact-ID cancellation capabilities, without
            // credentials, provider I/O, reauthentication or tracker mutation.
            for child in parent.children() {
                let plan = self.plans.plan(parent.operation_id, child)?;
                let capture = self.plans.capture(&plan)?;
                let local = self
                    .attempt(child.source_id)?
                    .is_some_and(|attempt| attempt.running.load(Ordering::Acquire));
                let drained = match self
                    .authenticated(
                        parent,
                        &plan,
                        capture.as_ref(),
                        SourceProofPurpose::Cancellation,
                    )
                    .await
                {
                    Ok(source) => match source.observation {
                        NativeObservation::Absent { .. } => true,
                        NativeObservation::Present { status } => status.terminal_and_drained(),
                        NativeObservation::Unknown { .. } => false,
                    },
                    Err(_) => false,
                };
                settled &= drained && !local;
            }
        }
        Ok(Some((count, settled)))
    }
}

impl WorkingNativeBatchBackend {
    fn scoped_guard<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        child: &'a FrozenChildPlan,
        completed: bool,
    ) -> OperationFuture<'a, PublicationGuard> {
        Box::pin(async move {
            self.require_ready()?;
            let native = self.plans.plan(parent.operation_id, child)?;
            let service = self.service()?;
            native.verify_snapshot(&service.snapshot()?)?;
            let pin = service.pin(native.registration_record()).await?;
            service.verify_pin(&pin).await?;
            // Bind the callback to this execution, even if a later explicit
            // retry reuses the same durable parent ID.
            let cancellation = self.operations.cancellation_receiver(parent.operation_id);
            ensure!(
                completed || cancellation.is_some(),
                "Native group execution ended"
            );
            let weak = Arc::downgrade(&service);
            let guard: PublicationGuard = Arc::new(move || {
                ensure!(
                    cancellation
                        .as_ref()
                        .is_none_or(|signal| !*signal.borrow() && signal.has_changed().is_ok()),
                    "The native upload group was cancelled"
                );
                let service = weak.upgrade().context("Native group service ended")?;
                native.verify_snapshot(&service.snapshot()?)?;
                pin.verify()?;
                ensure!(
                    service.store.provider_writable(&native.provider_id)?,
                    "Native provider write authority was revoked"
                );
                Ok(())
            });
            Ok(guard)
        })
    }
}

impl NativeOperationBackend for WorkingNativeBatchBackend {
    fn publication_guard<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        child: &'a FrozenChildPlan,
    ) -> OperationFuture<'a, PublicationGuard> {
        self.scoped_guard(parent, child, false)
    }
    fn observe<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        children: &'a [FrozenChildPlan],
        starting: bool,
    ) -> OperationFuture<'a, Vec<NativeObservation>> {
        Box::pin(async move {
            self.require_ready()?;
            self.require_admitted(parent)?;
            let explicit = starting && self.operations.is_running(parent.operation_id);
            ensure!(
                !children.is_empty() && children.len() <= MAX_CHILDREN_PER_JOB,
                "Native batch observation pages contain 1–128 exact children"
            );
            let mut observations = Vec::with_capacity(children.len());
            for child in children {
                let plan = self.plans.plan(parent.operation_id, child)?;
                let capture = self.plans.capture(&plan)?;
                let attempt = self.attempt(child.source_id)?;
                let local_running = attempt
                    .as_ref()
                    .is_some_and(|attempt| attempt.running.load(Ordering::Acquire));
                // Reuse the explicit reattachment proof as the first observation.
                // Status, cancellation and fresh admissions never fetch access.
                let retained = capture
                    .as_ref()
                    .filter(|_| explicit && !self.operations.cancel_requested(parent.operation_id));
                let result = match retained {
                    Some(binding) => {
                        self.source
                            .reauthenticate_existing(parent, &plan, binding)
                            .await
                    }
                    None => {
                        self.source
                            .authenticate(
                                parent,
                                &plan,
                                capture.as_ref(),
                                SourceProofPurpose::Observation,
                            )
                            .await
                    }
                }
                .and_then(|source| {
                    source.validate(&plan, capture.as_ref(), SourceProofPurpose::Observation)?;
                    Ok(source)
                });
                let source = match result {
                    Err(_)
                    | Ok(VerifiedSourceOperation {
                        observation: NativeObservation::Unknown { .. },
                        ..
                    }) if retained.is_some() => {
                        return Err(self
                            .reconciliation_gap(
                                &plan,
                                capture.as_ref(),
                                ReconciliationGapKind::SourceAuthentication,
                                false,
                            )
                            .await);
                    }
                    Ok(source) => source,
                    Err(_) => {
                        if self.operations.is_running(parent.operation_id)
                            && !local_running
                            && capture.is_some()
                            && self.plans.finalization(&plan)?.is_none()
                        {
                            let known_drained = self
                                .authenticated(
                                    parent,
                                    &plan,
                                    capture.as_ref(),
                                    SourceProofPurpose::Cancellation,
                                )
                                .await
                                .is_ok_and(|source| match source.observation {
                                    NativeObservation::Absent { .. } => true,
                                    NativeObservation::Present { status } => {
                                        status.terminal_and_drained()
                                    }
                                    NativeObservation::Unknown { .. } => false,
                                });
                            return Err(self
                                .reconciliation_gap(
                                    &plan,
                                    capture.as_ref(),
                                    ReconciliationGapKind::SourceAuthentication,
                                    known_drained,
                                )
                                .await);
                        }
                        observations.push(NativeObservation::Unknown {
                            source_id: child.source_id,
                        });
                        continue;
                    }
                };
                // One desktop acknowledgement, matched directly to the source
                // commit. A missing/regressed source can never authorize replay.
                let finalized =
                    if local_running {
                        false
                    } else if let Some(proof) = self.plans.finalization(&plan)? {
                        ensure!(
                        matches!(&source.observation, NativeObservation::Present { status }
                            if status.state == ChildState::Completed && !status.worker_running)
                            && source.completion_digest.as_ref() == Some(&proof.source_proof_digest)
                            && source.capture_digest.as_ref() == Some(&proof.capture_digest)
                            && capture.as_ref().is_some_and(|c| c.generation == proof.generation),
                        "Authenticated source result differs from the durable tracker finalization"
                    );
                        true
                    } else {
                        false
                    };
                let observation = match source.observation {
                    NativeObservation::Absent { .. } if local_running => {
                        // Accepted local preparation/admission handoff, not a
                        // fabricated source DB row and not permission to submit twice.
                        NativeObservation::Unknown {
                            source_id: child.source_id,
                        }
                    }
                    NativeObservation::Absent { .. } if capture.is_some() => {
                        if !self.operations.is_running(parent.operation_id) {
                            observations.push(NativeObservation::Unknown {
                                source_id: child.source_id,
                            });
                            continue;
                        }
                        return Err(self
                            .reconciliation_gap(
                                &plan,
                                capture.as_ref(),
                                ReconciliationGapKind::MissingOriginalWork,
                                true,
                            )
                            .await);
                    }
                    NativeObservation::Present { mut status } => {
                        status.finalized = finalized;
                        if local_running {
                            status.worker_running = true;
                        }
                        NativeObservation::Present { status }
                    }
                    other => other,
                };
                observations.push(observation);
            }
            Ok(observations)
        })
    }
    fn submit<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        child: &'a FrozenChildPlan,
        guard: PublicationGuard,
    ) -> OperationFuture<'a, ChildDispatch> {
        Box::pin(async move {
            self.require_ready()?;
            guard()?;
            let plan = self.plans.plan(parent.operation_id, child)?;
            let old = self.plans.capture(&plan)?;
            let source = self
                .authenticated(parent, &plan, old.as_ref(), SourceProofPurpose::Observation)
                .await?;
            ensure!(
                matches!(source.observation, NativeObservation::Absent { .. }),
                "This source child already exists; only exact reattachment/retry is permitted"
            );
            if old.is_some() {
                return Err(self
                    .reconciliation_gap(
                        &plan,
                        old.as_ref(),
                        ReconciliationGapKind::MissingOriginalWork,
                        true,
                    )
                    .await);
            }
            let service = self.service()?;
            service.engine_call("preflight", None, json!({})).await?;
            // Only first execution may freeze current file metadata, within the
            // exact already-approved whole root set. No file IDs cross IPC.
            let work = service
                .tracking_call(
                    "prepare_upload_scope",
                    json!({
                        "softwareId":plan.software_id,"providerId":plan.provider_id,
                        "_freshUpload":plan.retry_storage_policy.is_none(),
                    }),
                )
                .await?;
            let binding = if work["fileIds"].as_array().is_some_and(Vec::is_empty) {
                let tracking = service.tracking.clone();
                let native_plan = plan.clone();
                let native_work = work.clone();
                tokio::task::spawn_blocking(move || {
                    FrozenCaptureBinding::from_native_work(
                        &native_plan,
                        &native_work,
                        tracking.as_ref(),
                    )
                })
                .await
                .map_err(|_| anyhow::anyhow!("Native empty full-snapshot authority worker failed"))
                .and_then(|binding| binding)
            } else {
                FrozenCaptureBinding::from_work(&plan, &work)
            };
            let prepared = (|| -> Result<FrozenCaptureBinding> {
                guard()?;
                binding
            })();
            let capture = match prepared {
                Ok(capture) => capture,
                Err(error) => {
                    if service.finalize_work(&work, false).await.is_err() {
                        service
                            .lifetime
                            .finalization_blocked
                            .store(true, Ordering::Release);
                    }
                    return Err(error);
                }
            };
            if let Err(error) = self.plans.bind_capture(&plan, &capture) {
                if service.finalize_work(&work, false).await.is_err() {
                    service
                        .lifetime
                        .finalization_blocked
                        .store(true, Ordering::Release);
                }
                return Err(error);
            }
            self.launch(parent, &plan, work, guard, false)
        })
    }
    fn retry<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        child: &'a FrozenChildPlan,
        guard: PublicationGuard,
    ) -> OperationFuture<'a, ChildDispatch> {
        Box::pin(async move {
            self.require_ready()?;
            guard()?;
            let plan = self.plans.plan(parent.operation_id, child)?;
            let capture = self
                .plans
                .capture(&plan)?
                .context("Original native capture is unavailable")?;
            let source = self
                .authenticated(
                    parent,
                    &plan,
                    Some(&capture),
                    SourceProofPurpose::Observation,
                )
                .await?;
            ensure!(
                matches!(&source.observation,NativeObservation::Present {status}
                if status.state.retryable() && !status.worker_running),
                "Retry requires the same authenticated failed/interrupted source child"
            );
            let work = self
                .prepare_original_or_fail(parent, &plan, &capture, &source, guard.clone())
                .await?;
            self.launch(parent, &plan, work, guard, true)
        })
    }
    fn cancel_and_drain<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        child: &'a FrozenChildPlan,
    ) -> OperationFuture<'a, NativeObservation> {
        Box::pin(async move {
            let plan = self.plans.plan(parent.operation_id, child)?;
            let capture = self.plans.capture(&plan)?;
            let service = self.service()?;
            if let Some(operation) = service
                .operations
                .lock()
                .map_err(|_| anyhow::anyhow!("Operation state lock failed"))?
                .get_mut(&child.source_id.to_string())
            {
                operation.cancelled = true;
            }
            let first = self
                .authenticated(
                    parent,
                    &plan,
                    capture.as_ref(),
                    SourceProofPurpose::Cancellation,
                )
                .await?;
            let running = matches!(&first.observation, NativeObservation::Present { status } if status.worker_running);
            let attempt = self.attempt(child.source_id)?;
            if !running
                && !attempt
                    .as_ref()
                    .is_some_and(|attempt| attempt.running.load(Ordering::Acquire))
            {
                return Ok(first.observation);
            }
            if running {
                // Failed cancellation RPC is not a completion signal; keep
                // observing the actual native owner until it really drains.
                let _ = service
                    .engine_call("cancel", None, json!({"operationId":child.source_id}))
                    .await;
            }
            tokio::time::timeout(Duration::from_secs(120), async {
                // Source running leases outlive terminal rows. Wait on the
                // source owner, then on the host's local receipt handoff.
                if running {
                    self.source.wait_stopped(child.source_id).await?;
                }
                if let Some(attempt) = attempt {
                    self.wait_handoff(&attempt).await?;
                }
                Ok::<_, anyhow::Error>(
                    self.authenticated(
                        parent,
                        &plan,
                        capture.as_ref(),
                        SourceProofPurpose::Cancellation,
                    )
                    .await?
                    .observation,
                )
            })
            .await
            .context("Actual source cancellation is still draining; retain native ownership")?
        })
    }
    fn finalize_completed<'a>(
        &'a self,
        parent: &'a FrozenPlanSet,
        child: &'a FrozenChildPlan,
    ) -> OperationFuture<'a, ()> {
        Box::pin(async move {
            let plan = self.plans.plan(parent.operation_id, child)?;
            let capture = self
                .plans
                .capture(&plan)?
                .context("Original captured source binding is unavailable")?;
            let source = self
                .authenticated(
                    parent,
                    &plan,
                    Some(&capture),
                    SourceProofPurpose::Observation,
                )
                .await?;
            ensure!(
                matches!(&source.observation,NativeObservation::Present {status}
                if status.state==ChildState::Completed && !status.worker_running),
                "Actual source operation is not authenticated durable joined completion"
            );
            let Some(finalized) = self.plans.finalization(&plan)? else {
                // No source resubmission, even if its tracker work was lost.
                // Native recovery must reinstall ONLY the original receipt.
                let _scope = self
                    .operations
                    .child_scope(parent.operation_id, child.source_id);
                let guard = self.scoped_guard(parent, child, true).await?;
                let work = self
                    .prepare_original_or_fail(parent, &plan, &capture, &source, guard.clone())
                    .await?;
                let attempt = self.install_attempt(parent, &plan, guard, false)?;
                attempt.running.store(true, Ordering::Release);
                let _lease = AttemptLease(attempt, self.service()?);
                let recovered = self.finalize_child(child.source_id, &work, true).await;
                if let Err(error) = recovered {
                    if error.is::<BatchGapError>() {
                        return Err(error);
                    }
                    return Err(self
                        .reconciliation_gap(
                            &plan,
                            Some(&capture),
                            ReconciliationGapKind::TrackerFinalization,
                            true,
                        )
                        .await);
                }
                return Ok(());
            };
            ensure!(
                finalized.capture_digest == capture.digest()?
                    && finalized.source_proof_digest
                        == source
                            .completion_digest
                            .context("Actual committed source proof missing")?
                    && finalized.generation == capture.generation,
                "Authenticated source result differs from the durable tracker finalization"
            );
            Ok(())
        })
    }
}

fn selected_instances(params: &Value) -> Result<Option<BTreeSet<String>>> {
    let Some(values) = params.get("softwareIds") else {
        return Ok(None);
    };
    let values = values
        .as_array()
        .context("Selected software instances must be an array")?;
    ensure!(
        !values.is_empty() && values.len() <= MAX_APPS_PER_PLAN,
        "Select 1–4096 exact software instances"
    );
    let mut selected = BTreeSet::new();
    for value in values {
        let id = value
            .as_str()
            .context("Software instance ID must be text")?;
        dto::id(&json!({"id":id}), "id")?;
        ensure!(
            selected.insert(id.to_owned()),
            "Duplicate software instance in native batch selection"
        );
    }
    Ok(Some(selected))
}
fn parse_id(value: &str) -> Result<Uuid> {
    let id = Uuid::parse_str(value).context("Invalid native batch/source ID")?;
    ensure!(
        id.to_string() == value,
        "Native batch/source ID is not canonical"
    );
    Ok(id)
}
fn group_activity(id: Uuid, provider: Value, summary: Option<&OperationSummary>) -> Value {
    let state = summary.map_or("queued", |summary| match summary.state {
        ParentState::Queued => "queued",
        ParentState::Running | ParentState::Finalizing | ParentState::Unknown => "running",
        ParentState::Completed => "completed",
        ParentState::Failed => "failed",
        ParentState::Cancelled => "cancelled",
        ParentState::Interrupted => "interrupted",
    });
    let phase = summary.map_or("preparing", |summary| match summary.state {
        ParentState::Unknown => "native_status_unavailable",
        ParentState::Finalizing => "finalizing",
        ParentState::Completed => "finalized",
        ParentState::Failed => "failed",
        ParentState::Cancelled => "cancelled",
        ParentState::Interrupted => "interrupted",
        _ => "native_operation",
    });
    json!({
        "id":id,"operationId":id,"planSetId":id,"kind":"upload","name":"Save approved software group",
        "providerId":provider,"state":state,"phase":phase,
        "canCancel":summary.is_none_or(|summary|summary.shutdown_blocked),
        "canRetry":summary.is_some_and(|summary|summary.can_retry),
        "error":Value::Null,
        "batch":summary.map(|summary|json!({
            "softwareCount":summary.child_count,"jobCount":summary.job_count,
            "completed":summary.completed,"failed":summary.failed,"cancelled":summary.cancelled,
            "interrupted":summary.interrupted,"active":summary.active,"notStarted":summary.not_started,
            "unknown":summary.unknown,"awaitingFinalization":summary.awaiting_finalization,
            "progress":summary.progress,"closeBlocked":summary.shutdown_blocked,
        })),
    })
}

#[cfg(test)]
#[path = "batch_tests.rs"]
mod tests;
