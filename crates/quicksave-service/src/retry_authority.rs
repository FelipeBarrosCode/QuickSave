// SPDX-License-Identifier: GPL-3.0-only
//! Production Unix retry consent: original authenticated Tracker work, the
//! service's provider/grant guard, held roots, and an operation-owned revocation lease.
use crate::{
    boundary as dto, capture,
    interfaces::{PublishGuard, ServiceTracking, SourceGuard},
};
use anyhow::{ensure, Context, Result};
use quicksave_noland::{
    capture_control::CaptureScope,
    retry_control::{
        supported_retry_policy, NativeRetryApproval, NativeRetryLease, RetryLimits,
        RetryProviderBinding, RetryScope,
    },
    NativeUploadFailure as Failure,
};
use quicksave_tracking::NativeFrozenWork;
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
};
use uuid::Uuid;

struct Lease {
    generation: u64,
    pack_target: u64,
    pin: Arc<dyn SourceGuard>,
    revoked: AtomicBool,
}
impl Lease {
    fn check_active(&self) -> Result<()> {
        ensure!(
            !self.revoked.load(Ordering::Acquire),
            Failure::RetryAuthorizationChanged
        );
        Ok(())
    }
}
impl NativeRetryLease for Lease {
    fn restart_only(&self) -> bool {
        // This authority is issued only for authenticated historical work.
        // Fresh uploads use source streaming without a retry-storage owner.
        false
    }
    fn revision(&self) -> u64 {
        self.generation
    }
    fn pack_target_bytes(&self) -> u64 {
        self.pack_target
    }
    fn revalidate(&self) -> Result<()> {
        self.check_active()?;
        self.pin
            .verify()
            .map_err(|error| Failure::RetryAuthorizationChanged.at_admission(&error))?;
        self.check_active()
    }
}

pub(super) struct Approval {
    operation: Uuid,
    app: String,
    provider: String,
    software: String,
    selection: String,
    binding: RetryProviderBinding,
    policy: Value,
    lease: Arc<Lease>,
}
impl NativeRetryApproval for Approval {
    fn approved_limits(&self) -> Result<RetryLimits> {
        Ok(serde_json::from_value(self.policy["limits"].clone())?)
    }
    fn approve(&self, scope: &RetryScope) -> Result<Arc<dyn NativeRetryLease>> {
        // The native caller revalidates the returned lease before using it.
        // Eligibility here only matches the approved immutable scope.
        self.lease.check_active()?;
        ensure!(
            scope.operation == self.operation
                && scope.app == self.app
                && scope.provider == self.provider
                && scope.repository == self.binding.repository
                && scope.provider_identity == self.binding.provider_identity
                && scope.key_binding == self.binding.key_binding
                && scope.policy_for_pack_target(self.lease.pack_target_bytes()) == self.policy
                && dto::fingerprint(&scope.native_selection)? == self.selection,
            Failure::RetryAuthorizationChanged
        );
        self.lease.check_active()?;
        Ok(self.lease.clone())
    }
}

#[derive(Default)]
struct RegistryState {
    epoch: u64,
    changing: usize,
    approvals: HashMap<Uuid, Weak<Approval>>,
}

/// Revocation is independent of source ownership. A mutation epoch also blocks
/// an approval prepared concurrently with a grant change from entering later.
#[derive(Clone, Default)]
pub(super) struct Registry(Arc<Mutex<RegistryState>>);
impl Registry {
    pub fn epoch(&self) -> Result<u64> {
        let state = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry registry lock failed"))?;
        ensure!(
            state.changing == 0,
            "Native grants are changing; retry admission is blocked"
        );
        Ok(state.epoch)
    }
    pub fn register(&self, epoch: u64, approval: &Arc<Approval>) -> Result<()> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry registry lock failed"))?;
        ensure!(
            state.epoch == epoch && state.changing == 0,
            "Native grants changed during retry admission"
        );
        state.approvals.retain(|_, owner| owner.strong_count() != 0);
        if let Some(current) = state
            .approvals
            .get(&approval.operation)
            .and_then(Weak::upgrade)
        {
            ensure!(
                Arc::ptr_eq(&current, approval) || current.lease.check_active().is_err(),
                "The original retry attempt still owns the revocation fence"
            );
        }
        ensure!(
            state.approvals.len() < 64 || state.approvals.contains_key(&approval.operation),
            "Retry revocation registry is full"
        );
        state
            .approvals
            .insert(approval.operation, Arc::downgrade(approval));
        Ok(())
    }
    pub fn revoke_operation(&self, operation: Uuid) -> Result<()> {
        let state = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry registry lock failed"))?;
        if let Some(approval) = state.approvals.get(&operation).and_then(Weak::upgrade) {
            approval.lease.revoked.store(true, Ordering::Release);
        }
        Ok(())
    }
    pub fn changing(&self, software: Option<&str>, provider: Option<&str>) -> Result<GrantChange> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry registry lock failed"))?;
        state.epoch = state
            .epoch
            .checked_add(1)
            .context("Retry grant epoch exhausted")?;
        state.changing = state
            .changing
            .checked_add(1)
            .context("Retry mutation count exhausted")?;
        state.approvals.retain(|_, owner| {
            let Some(approval) = owner.upgrade() else {
                return false;
            };
            if software.is_none_or(|id| id == approval.software)
                && provider.is_none_or(|id| id == approval.provider)
            {
                approval.lease.revoked.store(true, Ordering::Release);
            }
            true
        });
        Ok(GrantChange(self.clone()))
    }
}
pub(super) struct GrantChange(Registry);
impl Drop for GrantChange {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0 .0.lock() {
            state.changing -= 1;
        }
    }
}

/// Drop revokes permission; it NEVER releases native files/locks. The caller
/// releases the engine owner only after its source worker has joined.
pub(super) struct Attempt {
    pub approval: Arc<Approval>,
    pub original: Arc<NativeFrozenWork>,
}
impl Attempt {
    pub(super) fn new(approval: Arc<Approval>, original: Arc<NativeFrozenWork>) -> Self {
        Self { approval, original }
    }

    #[cfg(test)]
    pub fn is_revoked(&self) -> bool {
        self.approval.lease.check_active().is_err()
    }

    /// Keep in-flight grant changes visible even when their durable state write
    /// has not completed. This wraps, never replaces, the fresh boundary checks.
    pub fn guard(&self, check: PublishGuard) -> PublishGuard {
        let lease = Arc::downgrade(&self.approval.lease);
        Arc::new(move || {
            let lease = lease.upgrade().ok_or(Failure::RetryAuthorizationChanged)?;
            lease.check_active()?;
            check()?;
            lease.check_active()
        })
    }

    pub fn revoke(&self) {
        self.approval.lease.revoked.store(true, Ordering::Release);
    }

    pub fn stop(&self) -> bool {
        let valid = self.approval.lease.revalidate().is_ok();
        let already_revoked = self.approval.lease.revoked.swap(true, Ordering::AcqRel);
        valid && !already_revoked
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        self.revoke();
    }
}

fn trace_step<T>(
    operation: Uuid,
    stage: &'static str,
    check: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let started = std::time::Instant::now();
    let result = check();
    if result.is_err()
        || std::env::var_os("QUICKSAVE_DEV_UPLOAD_TIMING").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    {
        use std::io::Write;
        let outcome = if result.is_ok() { "ok" } else { "failed" };
        let _ = writeln!(
            std::io::stderr().lock(),
            "[QuickSave retry authority] operation={operation} stage={stage} outcome={outcome} elapsed_ms={}",
            started.elapsed().as_millis(),
        );
    }
    result
}

/// `record` and `work` come from the approved service operation, not IPC. Fetch
/// and authenticate the actual original frame before issuing the hot lease.
#[allow(
    clippy::too_many_arguments,
    reason = "keep the independent retry authority inputs explicit at admission"
)]
pub(super) async fn prepare(
    tracking: Arc<dyn ServiceTracking>,
    record: Value,
    work: Value,
    operation: Uuid,
    roots_fingerprint: String,
    binding: RetryProviderBinding,
    policy: Value,
    pin: Arc<dyn SourceGuard>,
) -> Result<Attempt> {
    tokio::task::spawn_blocking(move || -> Result<_> {
        ensure!(
            supported_retry_policy(&policy),
            "Native operation has no matching frozen replay policy approval"
        );
        let generation = work["generation"]
            .as_u64()
            .context("Original retry generation missing")?;
        let original = trace_step(operation, "open_original_frame", || {
            tracking.original_work(&record, dto::id(&work, "workId")?, generation)
        })?;
        trace_step(operation, "compare_original_work", || {
            ensure!(
                original.work()? == work,
                "Retry work differs from its device-authenticated original frame"
            );
            Ok(())
        })?;
        let approval = trace_step(operation, "build_replay_approval", || {
            from_original(
                original.as_ref(),
                operation,
                roots_fingerprint,
                binding,
                policy,
                pin,
            )
        })?;
        Ok(Attempt::new(Arc::new(approval), original))
    })
    .await
    .context("Native retry approval worker did not join")?
}

pub(super) fn from_original(
    original: &NativeFrozenWork,
    operation: Uuid,
    roots_fingerprint: String,
    binding: RetryProviderBinding,
    policy: Value,
    pin: Arc<dyn SourceGuard>,
) -> Result<Approval> {
    ensure!(
        supported_retry_policy(&policy),
        "Unsupported native retry consent policy"
    );
    let work = original.work()?;
    dto::bounded(&work, dto::MAX_WORK_BYTES)?;
    let app = capture::source_app_key(&work)?.to_owned();
    let provider = dto::id(&work, "providerId")?.to_owned();
    let generation = work["generation"]
        .as_u64()
        .context("Original capture generation missing")?;
    let metadata = &work["captureSource"]["metadataSelection"];
    ensure!(
        work["captureSource"]["stage"] == "awaiting_native_capture_receipt",
        "Retry must retain its original native metadata capture"
    );
    let count = metadata["nodeCount"]
        .as_u64()
        .context("Original node count missing")?;
    ensure!(
        count <= 250_000,
        "Original retry selection exceeds its bound"
    );
    let full = work["captureSource"]["selectionKind"] == "full_scope";
    let scope = CaptureScope {
        version: 1,
        work_id: dto::id(&work, "workId")?.into(),
        metadata_identity: dto::text(metadata, "metadataIdentity", 512)?.into(),
        node_count: count as usize,
        full_scope: if full {
            Some(quicksave_noland::capture_control::full_scope_from_evidence(
                &original.full_scope_evidence()?,
            )?)
        } else {
            None
        },
    };
    ensure!(
        metadata["workId"] == scope.work_id
            && work["captureSource"]["snapshotIdentity"] == scope.metadata_identity,
        "Original retry metadata identity changed"
    );
    // Read only authenticated frozen metadata, never source content. Compare
    // the complete ordered selection, not merely a hash supplied by the caller.
    let mut keys = BTreeSet::new();
    let mut path_bytes = 0usize;
    original.visit_selected_paths(|root, path| {
        let root = quicksave_noland::native_capture_root_token(&app, root)?;
        let path = path.to_owned();
        path_bytes = path_bytes
            .checked_add(root.len() + path.len())
            .context("Retry selection size overflow")?;
        ensure!(
            path_bytes <= 64 << 20 && keys.insert((root, path)),
            "Retry selection exceeds bounds or duplicates a node"
        );
        Ok(())
    })?;
    ensure!(
        keys.len() == scope.node_count,
        "Original retry selection count changed"
    );
    let keys: Vec<_> = keys
        .into_iter()
        .map(|(root, path)| json!({"logical_root":root,"relative_path":path}))
        .collect();
    let selection = json!({"version":1,"file_keys":keys,"roots_fingerprint":roots_fingerprint,
        "destination":null,"destination_identity":null,"snapshot_identity":scope.metadata_identity,
        "expected_files":null,"capture_scope":scope,
        "coverage":if full {"full_approved_scope"} else {"selected_nodes"},
        "software_instance_id":work["appId"]});
    let pack_target = policy["packTargetBytes"]
        .as_u64()
        .context("Original pack policy missing")?;
    Ok(Approval {
        operation,
        app,
        provider,
        software: dto::id(&work, "softwareId")?.to_owned(),
        selection: dto::fingerprint(&selection)?,
        binding,
        policy,
        lease: Arc::new(Lease {
            generation,
            pack_target,
            pin,
            revoked: AtomicBool::new(false),
        }),
    })
}
