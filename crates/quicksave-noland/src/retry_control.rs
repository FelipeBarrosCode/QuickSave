// SPDX-License-Identifier: GPL-3.0-only
//! Device-owned Unix retry persistence. No repository key signs local authority.
//! Source format/binding oracle: active fork native_retry and storage_scope.
use super::{batch_control, NativeEngine, PrivateAccess, MAX_PRIVATE_ACCESS};
use anyhow::{ensure, Context, Result};
use noland_cas::native::{observe_file, verify_file, PrivateRoot};
use noland_crypto::MasterKey;
use noland_snapshot::{native_metadata, NativeIdentity, SourceMetadata, SourcePath};
use noland_state_agent::{native_host::NativeSelection, native_retry::NativeRetryAuthority};
use noland_state_core::{AppId, StateError};
use noland_storage::retry_storage as rs;
use serde::Serialize;
use std::{
    collections::HashMap,
    ffi::CString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

const MAX_CHECKPOINT: u64 = 16 << 20;
const MAX_HEADER: u64 = 16 << 10;
const OVERHEAD: u64 = 64 << 10;
const ENVELOPE_OVERHEAD: u64 = 44;
#[path = "retry_checkpoint.rs"]
mod checkpoint_encoding;
type Signer = Arc<dyn Fn([&[u8]; 4]) -> Result<[[u8; 32]; 4]> + Send + Sync>;

/// Passed only over the trusted Rust boundary, never accepted from IPC as consent.
/// The approving owner must authenticate the original selection/root/provider
/// grants and explicitly approve the replay/network/disk policy below.
#[derive(Clone, Serialize)]
pub struct RetryScope {
    pub operation: Uuid,
    pub app: String,
    pub provider: String,
    pub native_selection: serde_json::Value,
    pub repository: rs::Digest,
    pub provider_identity: rs::Digest,
    pub key_binding: rs::Digest,
    pub replay_policy: rs::ReplayPolicy,
    pub limits: rs::Limits,
}

/// Original device-authenticated operation owner, not a publication callback.
/// Returning a lease is explicit policy approval, including potential replay
/// egress. No default-success implementation or repository-key fallback exists.
pub use rs::Limits as RetryLimits;
pub trait NativeRetryApproval: Send + Sync + 'static {
    /// Old native embedders remain one-reader approvals. Production service
    /// returns the ceiling from the ORIGINAL signed operation policy.
    fn approved_limits(&self) -> Result<RetryLimits> {
        Ok(historical_limits())
    }
    fn approve(&self, scope: &RetryScope) -> Result<Arc<dyn NativeRetryLease>>;
}

/// Retain native grants/epochs, not an incoming JSON revision. Revalidation is a
/// hot-path check: no vault/config reads, source scans, or retry-owner reentry.
pub trait NativeRetryLease: Send + Sync + 'static {
    fn restart_only(&self) -> bool {
        false
    }
    fn revision(&self) -> u64;
    /// Exact original signed policy, not today's source default. Kept outside
    /// RetryScope serialization to preserve already-issued authority key bindings.
    fn pack_target_bytes(&self) -> u64 {
        noland_state_core::constants::PACK_TARGET
    }
    fn revalidate(&self) -> Result<()>;
}

#[derive(Default)]
pub(super) struct EngineRetryState {
    signer: Option<Signer>,
    approval: Option<Arc<dyn NativeRetryApproval>>,
    operation_approvals: HashMap<Uuid, Arc<dyn NativeRetryApproval>>,
    owners: HashMap<Uuid, Arc<DeviceRetryAuthority>>,
    pending: HashMap<
        Uuid,
        (
            String,
            Arc<dyn crate::capture_control::NativeCaptureController>,
        ),
    >,
    captures: HashMap<
        Uuid,
        (
            String,
            std::sync::Weak<dyn crate::capture_control::NativeCaptureController>,
        ),
    >,
}

impl NativeEngine {
    /// Install the authenticated service work owner for one drained operation.
    pub fn set_retry_operation_authority(
        &self,
        operation: Uuid,
        approval: Arc<dyn NativeRetryApproval>,
    ) -> Result<()> {
        ensure!(
            !self.agent.operations.is_running(operation),
            "Retry workers have not drained"
        );
        let mut state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        ensure!(
            state.operation_approvals.len() < MAX_PRIVATE_ACCESS
                || state.operation_approvals.contains_key(&operation),
            "Retry approval capacity reached"
        );
        state.operation_approvals.insert(operation, approval);
        Ok(())
    }

    pub fn release_retry_operation_authority(&self, operation: Uuid) -> Result<()> {
        self.clear_native_retry(operation)
    }

    pub(super) fn stage_pending_capture(
        &self,
        operation: Uuid,
        native: &NativeSelection,
        controller: Arc<dyn crate::capture_control::NativeCaptureController>,
    ) -> Result<()> {
        controller.revalidate_pending()?;
        let digest = batch_control::hash_serialized(native, 64 << 20)?;
        let mut state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        ensure!(
            state.pending.len() < MAX_PRIVATE_ACCESS || state.pending.contains_key(&operation),
            "Pending restart owner capacity reached"
        );
        state.pending.insert(operation, (digest, controller));
        Ok(())
    }

    pub(super) fn remember_retry_capture(
        &self,
        operation: Uuid,
        native: &NativeSelection,
        controller: &Arc<dyn crate::capture_control::NativeCaptureController>,
    ) -> Result<()> {
        let mut state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        state
            .captures
            .retain(|_, (_, owner)| owner.strong_count() != 0);
        ensure!(
            state.captures.len() < MAX_PRIVATE_ACCESS || state.captures.contains_key(&operation),
            "Retained retry capture capacity reached"
        );
        state.captures.insert(
            operation,
            (
                batch_control::hash_serialized(native, 64 << 20)?,
                Arc::downgrade(controller),
            ),
        );
        Ok(())
    }

    pub(super) async fn retry_retained_capture_guarded(
        &self,
        operation: Uuid,
        guard: Arc<dyn Fn() -> Result<()> + Send + Sync>,
        reconcile_missing_catalog: bool,
    ) -> Result<Option<serde_json::Value>> {
        let _submission = self.submission.lock().await;
        let (retained, pending) = {
            let state = self
                .retry_storage
                .lock()
                .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
            (
                state.captures.get(&operation).cloned(),
                state.pending.get(&operation).cloned(),
            )
        };
        let restarting = pending.is_some();
        ensure!(
            !reconcile_missing_catalog || restarting,
            "Missing-catalog reconciliation requires authenticated original-work reattachment"
        );
        let (digest, controller) = if let Some(pending) = pending {
            pending
        } else if let Some((digest, controller)) = retained {
            (
                digest,
                controller
                    .upgrade()
                    .context("Original in-session capture owner ended")?,
            )
        } else {
            return Ok(None);
        };
        self.preflight().await?;
        guard()?;
        ensure!(
            !self.agent.operations.is_running(operation),
            "Original capture workers have not drained"
        );
        let record = self
            .agent
            .db
            .get_operation(operation)
            .map_err(super::public_source_error)?
            .context("Original retry operation missing")?;
        ensure!(
            record.kind == "backup"
                && noland_state_agent::rpc_handler::is_capture_retry_state(&record.state),
            "Original capture is not retryable"
        );
        let native = NativeSelection::parse(&record.detail_json["native_selection"])
            .map_err(super::public_source_error)?;
        ensure!(
            batch_control::hash_serialized(&native, 64 << 20)? == digest
                && (restarting
                    || noland_state_agent::native_capture::is_installed(&self.agent, operation)),
            "Original retained capture selection/owner changed"
        );
        let private = self
            .access
            .lock()
            .map_err(|_| anyhow::anyhow!("Native access lock failed"))?
            .get(&operation)
            .cloned()
            .context("Original retry provider access missing")?;
        ensure!(
            !private.read_only,
            "Original retry provider access is read-only"
        );
        let app = record
            .app_id
            .as_ref()
            .context("Original retry app missing")?;
        self.install_native_retry(operation, app, &native, &private, false)?;

        let mut installed = false;
        let submitted = async {
            use noland_state_agent::native_capture::resume;

            if restarting {
                controller.revalidate_pending()?;
                // The original device authority, not missing files or a failed
                // reattach, is the only basis for using the original pages anew.
                if reconcile_missing_catalog {
                    let repository =
                        noland_state_agent::bound_session_identity(&private.session, &private.master);
                    resume::reattach_first_repository_retry(
                        &self.agent,
                        operation,
                        &native,
                        &repository.cache_key(),
                        &private.master,
                        Arc::new(crate::capture_control::Sink {
                            controller: controller.clone(),
                        }),
                    )
                    .map_err(|_| crate::NativeUploadFailure::RetryCatalogReconciliationUnavailable)?;
                } else if resume::pending_capture_never_prepared(&self.agent, operation, &native)? {
                    crate::capture_control::install_pending_never_prepared(
                        &self.agent,
                        operation,
                        app,
                        &native,
                        controller.clone(),
                    )?;
                    installed = true;
                    resume::arm_never_prepared_retry(&self.agent, operation, &native)?;
                } else {
                    let repository =
                        noland_state_agent::bound_session_identity(&private.session, &private.master);
                    resume::reattach_pending_prepared_capture(
                        &self.agent,
                        operation,
                        &native,
                        &repository.cache_key(),
                        &private.master,
                        Arc::new(crate::capture_control::Sink {
                            controller: controller.clone(),
                        }),
                    )
                    .map_err(super::public_source_error)?;
                }
                installed = true;
                controller.revalidate_pending()?;
                guard()?;
            }
            let lifecycle = private.lifecycle.clone();
            let publication_owner = Arc::downgrade(&controller);
            self.agent
                .native_set_publication_guard(
                    operation,
                    Arc::new(move || {
                        if let Some(lifecycle) = &lifecycle {
                            lifecycle.checkpoint().map_err(|_| StateError::Conflict(
                                "Native credential refresh could not be durably finalized".into(),
                            ))?;
                        }
                        // A partial retry needs no invented accepted receipt. The original
                        // controller checks the real receipt at publication, as on first run.
                        publication_owner
                            .upgrade()
                            .context("Original retry capture owner ended")
                            .and_then(|owner| owner.verify_publication())
                            .map_err(|_| StateError::Conflict(
                                "Native tracking authority refused the actual source capture receipt".into(),
                            ))?;
                        guard().map_err(source_error)
                    }),
                )
                .map_err(super::public_source_error)?;
            if restarting {
                self.remember_retry_capture(operation, &native, &controller)?;
            }
            self.rpc_private(
                "RetryOperation",
                &private,
                serde_json::json!({"operation_id":operation}),
            )
            .await
        }
        .await;
        if submitted.is_err() && installed && !self.agent.operations.is_running(operation) {
            // This attempt owns only the in-memory coordinator. Leave durable
            // authority, journal and prepared artifacts to the existing retry flow.
            noland_state_agent::native_capture::remove(&self.agent, operation)
                .map_err(super::public_source_error)?;
        }
        let result = submitted?;
        ensure!(
            result["operation_id"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
                == Some(operation),
            "Source retry changed operation identity"
        );
        if restarting {
            self.retry_storage
                .lock()
                .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?
                .pending
                .remove(&operation);
        }
        Ok(Some(serde_json::json!({"operationId":operation})))
    }

    pub fn retry_roots_fingerprint(&self, app: &str) -> Result<String> {
        self.agent
            .native_binding_fingerprint(&AppId(app.into()))
            .map_err(super::public_source_error)
    }

    pub(super) fn revoke_native_retry(&self, operation: Uuid) -> Result<()> {
        let state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        if let Some(owner) = state.owners.get(&operation) {
            owner
                .revoked
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    /// Native composition only. The service supplies its actual approved work
    /// owner; a general upload/publication grant does not imply replay consent.
    pub fn with_retry_storage_authority(
        self,
        approval: Arc<dyn NativeRetryApproval>,
    ) -> Result<Self> {
        {
            let mut state = self
                .retry_storage
                .lock()
                .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
            ensure!(
                state.approval.is_none() && state.owners.is_empty(),
                "Retry approval owner already installed"
            );
            state.approval = Some(approval);
        }
        Ok(self)
    }

    pub(super) fn bind_retry_workspace(
        &self,
        store: quicksave_state::WorkspaceStore,
    ) -> Result<()> {
        let mut state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        ensure!(
            state.signer.is_none(),
            "Retry device signer already installed"
        );
        // Lazy existing-only access: construction does not acquire/create keys.
        state.signer = Some(Arc::new(move |messages| {
            store.retry_owner_macs_existing(messages)
        }));
        Ok(())
    }

    pub(super) fn install_native_retry(
        &self,
        operation: Uuid,
        app: &AppId,
        native: &NativeSelection,
        private: &PrivateAccess,
        fresh: bool,
    ) -> Result<()> {
        self._data.identity()?;
        let fresh = fresh
            && self
                .agent
                .db
                .get_operation(operation)
                .map_err(super::public_source_error)?
                .is_none();
        let base = self
            .agent
            .config
            .paths
            .state_root
            .parent()
            .context("Native storage root missing")?;
        let parent = PrivateRoot::open(base)?;
        // Do not create a new-format owner for legacy pending operations. If a
        // v4 owner was deleted, the source's mandatory-authority lookup fails.
        let parent_exists = exists(&parent, "retry-authority-v1")?;
        if !fresh && !parent_exists {
            return Ok(());
        }
        let root = parent.subdirectory("retry-authority-v1", fresh)?;
        if !parent_exists {
            root.flush()?;
            parent.flush()?;
        }
        let name = operation.to_string();
        if !fresh && !exists(&root, &name)? {
            return Ok(());
        }
        ensure!(
            !self.agent.operations.is_running(operation),
            "Retry owner cannot change before workers drain"
        );
        ensure!(
            !private.read_only,
            "Retry storage requires original provider write authority"
        );
        let identity =
            noland_state_agent::bound_session_identity(&private.session, &private.master);
        let identity_bytes = serde_json::to_vec(&identity)?;
        let repository = noland_state_agent::repository_cache_digest(&identity, &private.master)?;
        batch_control::hash_serialized(native, 64 << 20)?;
        let (signer, approval) = {
            let state = self
                .retry_storage
                .lock()
                .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
            (state.signer.clone().context("Retry requires the existing workspace device signer")?,
             state.operation_approvals.get(&operation).cloned().or_else(|| state.approval.clone())
                .context("Retry requires explicit native replay-policy approval and an original revision lease")?)
        };
        let scope = RetryScope {
            operation,
            app: app.as_str().into(),
            provider: private.provider_id.clone(),
            native_selection: serde_json::to_value(native)?,
            repository: hash(repository.as_bytes()),
            provider_identity: hash(&identity_bytes),
            key_binding: rs::replay_key_binding(&private.master),
            replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
            limits: approval.approved_limits()?,
        };
        let scope_digest = batch_control::hash_serialized(&scope, 64 << 20)?;
        let lease = approval.approve(&scope)?;
        let binding = hash(&serde_json::to_vec(&(scope_digest, lease.revision()))?);
        let mut state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        if let Some(owner) = state.owners.get(&operation) {
            ensure!(
                owner.binding == binding,
                "Original retry operation/revision/scope changed"
            );
            owner.replace_lease(lease)?;
            return Ok(());
        }
        if state.owners.len() >= MAX_PRIVATE_ACCESS {
            let mut drained = Vec::new();
            for id in state.owners.keys() {
                if !self.agent.operations.is_running(*id)
                    && self
                        .agent
                        .db
                        .get_operation(*id)
                        .map_err(super::public_source_error)?
                        .is_some_and(|record| record.state == "COMPLETED")
                {
                    drained.push(*id);
                }
            }
            for id in drained {
                self.agent.native_clear_retry_authority(id);
                state.owners.remove(&id);
                state.operation_approvals.remove(&id);
            }
        }
        ensure!(
            state.owners.len() < MAX_PRIVATE_ACCESS,
            "Native retry owner capacity reached; drain completed operations"
        );
        let owner = Arc::new(DeviceRetryAuthority::open(
            &root, scope, binding, signer, lease, fresh,
        )?);
        self.agent
            .native_set_retry_authority(owner.clone())
            .map_err(super::public_source_error)?;
        state.owners.insert(operation, owner);
        Ok(())
    }

    pub(super) fn retry_storage_operations(&self) -> Result<Vec<Uuid>> {
        let state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        Ok(state
            .owners
            .keys()
            .chain(state.operation_approvals.keys())
            .chain(state.pending.keys())
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect())
    }

    pub(super) fn clear_native_retry(&self, operation: Uuid) -> Result<()> {
        ensure!(
            !self.agent.operations.is_running(operation),
            "Retry workers must drain before owner release"
        );
        self.agent.native_clear_retry_authority(operation);
        let completed = self
            .agent
            .db
            .get_operation(operation)
            .map_err(super::public_source_error)?
            .is_none_or(|record| record.state == "COMPLETED");
        let mut state = self
            .retry_storage
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry owner lock failed"))?;
        state.owners.remove(&operation);
        state.operation_approvals.remove(&operation);
        if completed {
            state.captures.remove(&operation);
        }
        // Deferred owners have no workers. A later signed retry can reacquire
        // the same durable locator; cancellation must not retain their frames.
        state.pending.remove(&operation);
        Ok(())
    }
}

/// Frozen native policy shown at approval and retained by each new operation.
pub fn native_retry_policy() -> serde_json::Value {
    serde_json::json!({"format":"quicksave-unix-capture-v4",
        "replayPolicy":rs::ReplayPolicy::VerifiedRemotePrefix,"limits":reader_ceiling_limits(),
        "checkpointBytes":MAX_CHECKPOINT,"packTargetBytes":noland_state_core::constants::PACK_TARGET,"mayReadRemotePacks":true,
        "mayIncurProviderRequestOrEgressCharges":true})
}

/// Match complete issued policies without normalizing their serialized bindings
/// or enlarging prior consent. Historical budgets may still fail replay closed.
pub fn supported_retry_policy(policy: &serde_json::Value) -> bool {
    let current = native_retry_policy();
    if *policy == current {
        return true;
    }
    for limits in [historical_limits(), historical_reader_ceiling_limits()] {
        for target in [32_u64 << 20, 512_u64 << 20] {
            let mut previous = current.clone();
            previous["limits"] = serde_json::json!(limits);
            previous["packTargetBytes"] = serde_json::json!(target);
            if *policy == previous {
                return true;
            }
        }
    }
    false
}

fn reader_ceiling_limits() -> rs::Limits {
    let mut value = limits();
    value.workers = noland_cas::held::MAX_READERS as u32;
    while value.workers > 1
        && value
            .core_memory_bound()
            .is_none_or(|n| n > value.memory_bytes)
    {
        value.workers -= 1;
    }
    value.queued_requests = value.workers;
    value
}

impl RetryScope {
    pub fn policy(&self) -> serde_json::Value {
        self.policy_for_pack_target(noland_state_core::constants::PACK_TARGET)
    }

    pub fn policy_for_pack_target(&self, pack_target: u64) -> serde_json::Value {
        let mut policy = native_retry_policy();
        policy["replayPolicy"] = serde_json::json!(self.replay_policy);
        policy["limits"] = serde_json::json!(self.limits);
        policy["packTargetBytes"] = serde_json::json!(pack_target);
        policy
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RetryProviderBinding {
    pub repository: rs::Digest,
    pub provider_identity: rs::Digest,
    pub key_binding: rs::Digest,
}

/// Bind the non-secret provider profile and write authority generation.
pub fn ordinary_retry_provider_digest(profile: &serde_json::Value) -> Result<String> {
    batch_control::batch_provider_digest(profile)
}

/// Derive only non-secret binding digests from already acquired operation access.
/// No provider call, configuration write or credential acquisition occurs here.
pub fn retry_provider_binding(
    access: &quicksave_state::ProviderAccess,
) -> Result<RetryProviderBinding> {
    batch_control::hash_serialized(&access.session, super::MAX_SESSION)?;
    let session = serde_json::from_value(access.session.clone())?;
    let master = MasterKey::from_bytes(access.repository_key);
    let identity = noland_state_agent::bound_session_identity(&session, &master);
    let bytes = serde_json::to_vec(&identity)?;
    let repository = noland_state_agent::repository_cache_digest(&identity, &master)?;
    Ok(RetryProviderBinding {
        repository: hash(repository.as_bytes()),
        provider_identity: hash(&bytes),
        key_binding: rs::replay_key_binding(&master),
    })
}

/// Trusted native host composition for a directly embedded StateAgent. This is
/// the same device store used by NativeEngine, not a test-only persistence stub.
/// The root must be the host's approved private authority directory, not IPC.
pub use noland_cas::native::PrivateRoot as RetryAuthorityRoot;
pub fn open_device_retry_authority(
    root: &RetryAuthorityRoot,
    store: quicksave_state::WorkspaceStore,
    scope: RetryScope,
    approval: Arc<dyn NativeRetryApproval>,
    fresh: bool,
) -> Result<Arc<dyn NativeRetryAuthority>> {
    let lease = approval.approve(&scope)?;
    lease.revalidate()?;
    let binding = hash(&serde_json::to_vec(&(
        batch_control::hash_serialized(&scope, 64 << 20)?,
        lease.revision(),
    ))?);
    Ok(Arc::new(DeviceRetryAuthority::open(
        root,
        scope,
        binding,
        Arc::new(move |messages| store.retry_owner_macs_existing(messages)),
        lease,
        fresh,
    )?))
}

fn limits() -> rs::Limits {
    rs::Limits {
        disk_bytes: 4_u64 << 30,
        cache_bytes: 2 * (noland_state_core::constants::PACK_MAX + (64 << 10)),
        ..historical_limits()
    }
}

// Issued v4 budgets are authority, not defaults to migrate on reopening.
fn historical_reader_ceiling_limits() -> rs::Limits {
    rs::Limits {
        // The original 256 MiB core-memory admission admitted exactly ten readers.
        // Do not recompute this issued ceiling from future engine constants.
        workers: 10,
        queued_requests: 10,
        ..historical_limits()
    }
}

fn historical_limits() -> rs::Limits {
    rs::Limits {
        disk_bytes: 384 << 20,
        memory_bytes: 256 << 20,
        cache_bytes: 128 << 20,
        cache_packs: 2,
        workers: 1,
        queued_requests: 1,
        max_references: 32768,
        max_artifacts: 65536,
        remote_bytes: 16 << 30,
    }
}
fn hash(bytes: &[u8]) -> rs::Digest {
    *blake3::hash(bytes).as_bytes()
}
fn source_error(_: anyhow::Error) -> StateError {
    StateError::Conflict(
        "Native retry authority unavailable, changed, or requires explicit recovery".into(),
    )
}
fn exists(root: &PrivateRoot, name: &str) -> Result<bool> {
    match root.metadata(name) {
        Ok(_) => Ok(true),
        Err(StateError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

struct Held {
    root: PrivateRoot,
    name: String,
    file: File,
    stamp: SourceMetadata,
    id: NativeIdentity,
}
impl Held {
    fn open(root: &PrivateRoot, name: &str) -> Result<Self> {
        Self::from_file(root, name, root.read(name)?)
    }
    fn from_file(root: &PrivateRoot, name: &str, file: File) -> Result<Self> {
        native_metadata::verify_private_file(&file)?;
        let stamp = observe_file(&file)?;
        let id = native_metadata::identity_from_file(&file)?;
        let held = Self {
            root: root.clone(),
            name: name.into(),
            file,
            stamp,
            id,
        };
        held.check()?;
        Ok(held)
    }
    fn create(root: &PrivateRoot, name: &str, bytes: &[u8]) -> Result<Self> {
        let held = Self::create_staged(root, name, bytes)?;
        root.flush()?;
        Ok(held)
    }
    /// File contents are durable; the caller must publish the directory entry.
    /// Used for anchor.next, whose name is replaced before the commit flush.
    fn create_staged(root: &PrivateRoot, name: &str, bytes: &[u8]) -> Result<Self> {
        let mut file = root.create_file(name)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let mut held = Self::from_file(root, name, file)?;
        held.verify_bytes(bytes)?;
        Ok(held)
    }
    fn verify_bytes(&mut self, expected: &[u8]) -> Result<()> {
        self.check()?;
        ensure!(
            self.file.metadata()?.len() == expected.len() as u64,
            "Retry sealed length changed"
        );
        self.file.seek(SeekFrom::Start(0))?;
        let mut reader = (&mut self.file).take(expected.len() as u64 + 1);
        let mut buffer = [0; 64 * 1024];
        let mut digest = blake3::Hasher::new();
        let mut count = 0u64;
        loop {
            let n = reader.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            count += n as u64;
            digest.update(&buffer[..n]);
        }
        ensure!(
            count == expected.len() as u64 && digest.finalize() == blake3::hash(expected),
            "Retry durable ciphertext readback changed"
        );
        self.check()
    }
    fn check(&self) -> Result<()> {
        self.root.check()?;
        native_metadata::verify_private_file(&self.file)?;
        verify_file(&self.file, &self.stamp)?;
        ensure!(
            self.root.source(&self.name)?.native_identity()? == self.id,
            "Retry object was replaced"
        );
        Ok(())
    }
    fn read(&mut self, bound: u64) -> Result<Vec<u8>> {
        self.check()?;
        let length = self.file.metadata()?.len();
        ensure!(
            length <= bound,
            "Native retry document exceeds allocation bound"
        );
        self.file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::with_capacity(length as usize);
        (&mut self.file).take(bound + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == length,
            "Native retry document changed length"
        );
        self.check()?;
        Ok(bytes)
    }
    fn remove(self) -> Result<()> {
        self.check()?;
        let root = self.root.clone();
        let result = root.remove_file(&self.name, self.id);
        drop(self); // Close the allocation-holding handle even when unlink failed.
        result?;
        root.flush()?;
        Ok(())
    }
}

struct OperationLock(Held);
impl OperationLock {
    fn acquire(root: &PrivateRoot, create: bool) -> Result<Self> {
        let file = if create {
            root.source(".cas.lock")?.open_or_create_private()?
        } else {
            root.read(".cas.lock")?
        };
        let held = Held::from_file(root, ".cas.lock", file)?;
        ensure!(
            unsafe { libc::flock(held.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "Another native retry owner holds this operation"
        );
        held.check()?;
        Ok(Self(held))
    }
    fn check(&self) -> Result<()> {
        self.0.check()
    }
}

struct Persistent {
    encoder: checkpoint_encoding::Encoder,
    anchor: Held,
    header_file: Option<Held>,
    header: Option<rs::Header>,
    checkpoint: Option<Held>,
    generation: u64,
    digest: Option<rs::Digest>,
    poisoned: bool,
}
// Retain only fixed-size bindings after admission, not another full file list.
struct HeaderScope {
    operation: Uuid,
    repository: rs::Digest,
    provider_identity: rs::Digest,
    key_binding: rs::Digest,
    replay_policy: rs::ReplayPolicy,
    limits: rs::Limits,
}
impl From<&RetryScope> for HeaderScope {
    fn from(scope: &RetryScope) -> Self {
        Self {
            operation: scope.operation,
            repository: scope.repository,
            provider_identity: scope.provider_identity,
            key_binding: scope.key_binding,
            replay_policy: scope.replay_policy,
            limits: scope.limits.clone(),
        }
    }
}
struct DeviceRetryAuthority {
    restart_marker: Option<Held>,
    scope: HeaderScope,
    binding: rs::Digest,
    revision: u64,
    capture_policy: rs::Digest,
    parent: PrivateRoot,
    root: PrivateRoot,
    data: PrivateRoot,
    receipts: PrivateRoot,
    lock: OperationLock,
    journal_secret: MasterKey,
    checkpoint_secret: MasterKey,
    anchor_secret: MasterKey,
    prepared_boundary_secret: MasterKey,
    lease: Mutex<Arc<dyn NativeRetryLease>>,
    revoked: std::sync::atomic::AtomicBool,
    persistent: Mutex<Persistent>,
    #[cfg(test)]
    fail_after_checkpoint: std::sync::atomic::AtomicBool,
}
impl DeviceRetryAuthority {
    fn open(
        parent: &PrivateRoot,
        scope: RetryScope,
        binding: rs::Digest,
        signer: Signer,
        lease: Arc<dyn NativeRetryLease>,
        fresh: bool,
    ) -> Result<Self> {
        lease.revalidate()?;
        let capture_policy = capture_policy_for(lease.pack_target_bytes())?;
        let name = scope.operation.to_string();
        let existed = exists(parent, &name)?;
        ensure!(fresh || existed, "Original retry owner is missing");
        let root = parent.subdirectory(&name, !existed)?;
        let lock = OperationLock::acquire(&root, !existed)?;
        // Only the process that created the operation directory initializes it.
        // Missing files in an existing directory are never reset to generation 0.
        let data = root.subdirectory("data", !existed)?;
        let receipts = root.subdirectory("receipts", !existed)?;
        let aad = serde_json::to_vec(&(
            "QuickSave/native-retry-authority/v1",
            scope.operation,
            binding,
            identity_tuple(&root),
            identity_tuple(&data),
            identity_tuple(&receipts),
            (lock.0.id.volume, lock.0.id.file_id),
        ))?;
        let encode = |domain: &str| -> Result<Vec<u8>> { Ok(serde_json::to_vec(&(domain, &aad))?) };
        let messages = [
            encode("QuickSave/native-retry-journal-key/v1")?,
            encode("QuickSave/native-retry-checkpoint-key/v1")?,
            encode("QuickSave/native-retry-anchor-key/v1")?,
            encode("QuickSave/native-retry-prepared-boundary-key/v1")?,
        ];
        let [journal_secret, checkpoint_secret, anchor_secret, prepared_boundary_secret] =
            signer(messages.each_ref().map(Vec::as_slice))?.map(MasterKey::from_bytes);
        if !existed && lease.restart_only() {
            let marker = noland_crypto::wrap_envelope(
                &anchor_secret.0,
                &binding,
                b"QuickSave/fresh-start-capture/v1",
            )?;
            Held::create(&receipts, "restart-only", &marker)?;
        }
        if !existed {
            let bytes = seal_anchor(&anchor_secret, &binding, 0, None)?;
            Held::create(&receipts, "anchor", &bytes)?;
            data.flush()?;
            root.flush()?;
            parent.flush()?;
        }
        let mut anchor = Held::open(&receipts, "anchor")?;
        let restart_marker = if exists(&receipts, "restart-only")? {
            let mut marker = Held::open(&receipts, "restart-only")?;
            ensure!(
                noland_crypto::unwrap_envelope(&anchor_secret.0, &binding, &marker.read(256)?)?
                    == b"QuickSave/fresh-start-capture/v1",
                "Fresh-start capture policy authentication failed"
            );
            Some(marker)
        } else {
            None
        };
        let (generation, digest) = open_anchor(&anchor_secret, &binding, &anchor.read(128)?)?;
        let mut header_file = if exists(&receipts, "header")? {
            Some(Held::open(&receipts, "header")?)
        } else {
            None
        };
        let header = header_file
            .as_mut()
            .map(|file| -> Result<rs::Header> {
                let bytes = noland_crypto::unwrap_envelope(
                    &anchor_secret.0,
                    &binding,
                    &file.read(MAX_HEADER)?,
                )?;
                Ok(serde_json::from_slice(&bytes)?)
            })
            .transpose()?;
        let checkpoint = digest
            .map(|_| Held::open(&receipts, &slot(generation)))
            .transpose()?;
        ensure!(
            digest.is_none() || header.is_some(),
            "Initialized retry owner lost its frozen header"
        );
        ensure!(
            header
                .as_ref()
                .is_none_or(|header| header.capture_policy_digest == capture_policy),
            "Original frozen pack policy changed"
        );
        let owner = Self {
            restart_marker,
            revision: lease.revision(),
            capture_policy,
            scope: (&scope).into(),
            binding,
            parent: parent.clone(),
            root,
            data,
            receipts,
            lock,
            journal_secret,
            checkpoint_secret,
            anchor_secret,
            prepared_boundary_secret,
            lease: Mutex::new(lease),
            revoked: std::sync::atomic::AtomicBool::new(false),
            persistent: Mutex::new(Persistent {
                encoder: checkpoint_encoding::Encoder::default(),
                anchor,
                header_file,
                header,
                checkpoint,
                generation,
                digest,
                poisoned: false,
            }),
            #[cfg(test)]
            fail_after_checkpoint: std::sync::atomic::AtomicBool::new(false),
        };
        {
            let mut state = owner.state()?;
            owner.check(&state)?;
            owner.read_checkpoint(&mut state)?;
        }
        Ok(owner)
    }
    fn revalidate_lease(&self) -> Result<()> {
        ensure!(
            !self.revoked.load(std::sync::atomic::Ordering::Acquire),
            "Retry operation was cancelled"
        );
        self.lease
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry lease lock failed"))?
            .revalidate()?;
        ensure!(
            !self.revoked.load(std::sync::atomic::Ordering::Acquire),
            "Retry operation was cancelled"
        );
        Ok(())
    }
    fn state(&self) -> Result<std::sync::MutexGuard<'_, Persistent>> {
        self.persistent
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry persistence lock failed"))
    }
    fn replace_lease(&self, lease: Arc<dyn NativeRetryLease>) -> Result<()> {
        ensure!(
            lease.revision() == self.revision
                && capture_policy_for(lease.pack_target_bytes())? == self.capture_policy,
            "Original retry revision or pack policy changed"
        );
        lease.revalidate()?;
        self.check(&*self.state()?)?;
        *self
            .lease
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry lease lock failed"))? = lease;
        self.revoked
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }
    fn check(&self, state: &Persistent) -> Result<()> {
        ensure!(
            !state.poisoned,
            "Retry checkpoint has an ambiguous write; explicit recovery required"
        );
        self.parent.check()?;
        self.root.check()?;
        self.data.check()?;
        self.receipts.check()?;
        self.lock.check()?;
        ensure!(
            self.root.names()? == [".cas.lock", "data", "receipts"],
            "Unknown retry owner artifact"
        );
        let mut expected = vec!["anchor".to_string()];
        if let Some(marker) = &self.restart_marker {
            marker.check()?;
            expected.push("restart-only".into());
        }
        if state.header.is_some() {
            expected.push("header".into());
        }
        if state.digest.is_some() {
            expected.push(slot(state.generation));
        }
        expected.sort();
        ensure!(
            self.receipts.names()? == expected,
            "Interrupted or foreign retry checkpoint artifact retained"
        );
        state.anchor.check()?;
        if let Some(file) = &state.header_file {
            file.check()?;
        }
        if let Some(file) = &state.checkpoint {
            file.check()?;
        }
        Ok(())
    }
    fn verify_never_prepared_inner(&self) -> Result<()> {
        self.revalidate_lease()?;
        // The operation flock is held for the owner's lifetime. Keep the same
        // persistence mutex as authorize/store through the entire proof.
        let mut state = self.state()?;
        self.check(&state)?;
        ensure!(
            state.generation == 0
                && state.digest.is_none()
                && state.header.is_none()
                && state.header_file.is_none()
                && state.checkpoint.is_none(),
            "Retry owner is not at the never-prepared boundary"
        );
        ensure!(
            open_anchor(&self.anchor_secret, &self.binding, &state.anchor.read(128)?)? == (0, None),
            "Retry anchor does not authenticate generation zero"
        );
        ensure!(
            self.lock.0.stamp.is_empty(),
            "Unexpected retry operation lock contents"
        );
        // The operation's lock is in the owner root. The streaming CAS has a
        // separate lock name in data/; only an empty, private lock is innocuous.
        match self.data.names()?.as_slice() {
            [] => {}
            [name] if name == ".cas.lock" => {
                let lock = Held::open(&self.data, name)?;
                ensure!(lock.stamp.is_empty(), "Unexpected retry data lock contents");
            }
            _ => anyhow::bail!("Retained or foreign retry data artifact"),
        }
        self.check(&state)?;
        self.revalidate_lease()
    }
    fn read_checkpoint(&self, state: &mut Persistent) -> Result<Option<Vec<u8>>> {
        self.check(state)?;
        let Some(file) = &mut state.checkpoint else {
            return Ok(None);
        };
        let aad = serde_json::to_vec(&(self.binding, state.generation))?;
        let bytes = file.read(MAX_CHECKPOINT + ENVELOPE_OVERHEAD)?;
        let plain = noland_crypto::unwrap_envelope_owned(&self.checkpoint_secret.0, &aad, bytes)?;
        let plain = checkpoint_encoding::decode(plain)?;
        ensure!(
            plain.len() as u64 <= MAX_CHECKPOINT && Some(hash(&plain)) == state.digest,
            "Retry checkpoint differs from independent current anchor"
        );
        Ok(Some(plain))
    }
    fn authorize_inner(&self, header: &rs::Header) -> Result<()> {
        ensure!(
            !self.revoked.load(std::sync::atomic::Ordering::Acquire),
            "Retry operation was cancelled"
        );
        header.validate()?;
        let mut admitted = self.scope.limits.clone();
        ensure!(
            header.limits.workers <= admitted.workers
                && header.limits.queued_requests <= admitted.queued_requests,
            "Retry reader count exceeds original native approval"
        );
        admitted.workers = header.limits.workers;
        admitted.queued_requests = header.limits.queued_requests;
        ensure!(
            header.operation == self.scope.operation
                && header.revision == self.revision
                && header.repository == self.scope.repository
                && header.provider_identity == self.scope.provider_identity
                && header.key_binding == self.scope.key_binding
                && header.replay_policy == self.scope.replay_policy
                && header.limits == admitted,
            "Retry header exceeds original native approval"
        );
        // Scope/ranges/parent are issued by the trusted source capture producer;
        // freeze the complete first header, not a projection that loses bindings.
        ensure!(
            header.capture_policy_digest == self.capture_policy,
            "Retry capture algorithm/policy changed"
        );
        self.lease
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry lease lock failed"))?
            .revalidate()?;
        let mut state = self.state()?;
        self.check(&state)?;
        if let Some(expected) = &state.header {
            ensure!(
                expected == header,
                "Frozen retry scope/parent/ranges changed"
            );
        } else {
            state.poisoned = true;
            let plain = serde_json::to_vec(header)?;
            ensure!(
                plain.len() as u64 + ENVELOPE_OVERHEAD <= MAX_HEADER,
                "Retry header too large"
            );
            let bytes = noland_crypto::wrap_envelope(&self.anchor_secret.0, &self.binding, &plain)?;
            let file = Held::create(&self.receipts, "header", &bytes)?;
            state.header_file = Some(file);
            state.header = Some(header.clone());
            state.poisoned = false;
        }
        Ok(())
    }
    fn store_inner(&self, previous: Option<rs::Digest>, bytes: &[u8]) -> Result<()> {
        let started = std::time::Instant::now();
        ensure!(
            !self.revoked.load(std::sync::atomic::Ordering::Acquire),
            "Retry operation was cancelled"
        );
        ensure!(
            bytes.len() as u64 <= MAX_CHECKPOINT,
            "Retry checkpoint exceeds 16 MiB"
        );
        self.lease
            .lock()
            .map_err(|_| anyhow::anyhow!("Retry lease lock failed"))?
            .revalidate()?;
        let mut state = self.state()?;
        self.check(&state)?;
        ensure!(
            state.header.is_some() && state.digest == previous,
            "Retry checkpoint CAS conflict"
        );
        let generation = state
            .generation
            .checked_add(1)
            .context("Retry generation exhausted")?;
        let digest = hash(bytes);
        let aad = serde_json::to_vec(&(self.binding, generation))?;
        let encoded = state.encoder.encode(bytes)?;
        let sealed = noland_crypto::wrap_envelope(&self.checkpoint_secret.0, &aad, &encoded)?;
        let anchor_bytes =
            seal_anchor(&self.anchor_secret, &self.binding, generation, Some(digest))?;
        state.poisoned = true;
        let checkpoint = Held::create(&self.receipts, &slot(generation), &sealed)?;
        #[cfg(test)]
        ensure!(
            !self
                .fail_after_checkpoint
                .load(std::sync::atomic::Ordering::Acquire),
            "Injected checkpoint barrier failure"
        );
        let mut next = Held::create_staged(&self.receipts, "anchor.next", &anchor_bytes)?;
        // Atomic replacement relative to the already held, no-follow directory.
        // Writers are excluded by the operation lock; both names/identities are
        // checked before and after. A failed barrier poisons rather than rebases.
        state.anchor.check()?;
        next.check()?;
        let directory = SourcePath::new(self.receipts.path())?.open_directory()?;
        ensure!(
            native_metadata::identity_from_file(&directory)? == self.receipts.native_identity(),
            "Retry receipt directory changed"
        );
        let from = CString::new("anchor.next")?;
        let to = CString::new("anchor")?;
        if unsafe {
            libc::renameat(
                directory.as_raw_fd(),
                from.as_ptr(),
                directory.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        next.name = "anchor".into();
        // Close the now-unlinked old anchor before any fallible observation, so
        // an error cannot leave hidden allocation outside directory accounting.
        let old_anchor = std::mem::replace(&mut state.anchor, next);
        drop(old_anchor);
        let anchor = &mut state.anchor;
        // rename changes ctime on some filesystems; retain exact inode identity.
        ensure!(
            native_metadata::identity_from_file(&anchor.file)? == anchor.id,
            "Retry anchor identity changed"
        );
        let renamed = observe_file(&anchor.file)?;
        ensure!(
            renamed.len() == anchor.stamp.len() && renamed.mtime_ns() == anchor.stamp.mtime_ns(),
            "Retry anchor changed during publication"
        );
        anchor.stamp = renamed;
        anchor.verify_bytes(&anchor_bytes)?;
        self.receipts.flush()?;
        let old = state.checkpoint.replace(checkpoint);
        state.generation = generation;
        state.digest = Some(digest);
        // At most current + staged ciphertext coexist; no accumulating history.
        // A crash before retirement is deliberately blocked, never swept on open.
        if let Some(old) = old {
            old.remove()?;
        }
        state.poisoned = false;
        if let Err(error) = self.check(&state) {
            state.poisoned = true;
            return Err(error);
        }
        if (generation == 1 || generation % 128 == 0)
            && std::env::var_os("QUICKSAVE_DEV_UPLOAD_TIMING").as_deref()
                == Some(std::ffi::OsStr::new("1"))
        {
            eprintln!(
                "[QuickSave checkpoint] operation={} generation={generation} plain_bytes={} sealed_bytes={} elapsed_ms={}",
                self.scope.operation, bytes.len(), sealed.len(), started.elapsed().as_millis()
            );
        }
        Ok(())
    }
    fn allocated(&self) -> Result<u64> {
        // Do not require unpoisoned state: failures must remain fully charged.
        self.parent.check()?;
        let mut total = directory_bytes(&self.parent)?;
        let mut seen = std::collections::BTreeSet::new();
        for root in [&self.root, &self.receipts] {
            total = total
                .checked_add(directory_bytes(root)?)
                .context("Retry allocation overflow")?;
            for name in root.names()? {
                if root.path() == self.root.path() && (name == "data" || name == "receipts") {
                    continue;
                }
                let file = root.read(&name)?;
                native_metadata::verify_private_file(&file)?;
                let id = native_metadata::identity_from_file(&file)?;
                seen.insert((id.volume, id.file_id));
                let bytes = file
                    .metadata()?
                    .blocks()
                    .checked_mul(512)
                    .context("Retry allocation overflow")?;
                total = total
                    .checked_add(bytes)
                    .context("Retry allocation overflow")?;
            }
        }
        // Namespace mutation may unlink a held file. Its blocks remain live
        // until this owner drops the handle, including on a poisoned owner.
        let state = self.state()?;
        for held in [
            Some(&self.lock.0),
            Some(&state.anchor),
            state.header_file.as_ref(),
            state.checkpoint.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if seen.insert((held.id.volume, held.id.file_id)) {
                let bytes = held
                    .file
                    .metadata()?
                    .blocks()
                    .checked_mul(512)
                    .context("Held retry allocation overflow")?;
                total = total
                    .checked_add(bytes)
                    .context("Held retry allocation overflow")?;
            }
        }
        Ok(total)
    }
}
fn directory_bytes(root: &PrivateRoot) -> Result<u64> {
    root.check()?;
    let file = SourcePath::new(root.path())?.open_directory()?;
    ensure!(
        native_metadata::identity_from_file(&file)? == root.native_identity(),
        "Retry directory allocation identity changed"
    );
    file.metadata()?
        .blocks()
        .checked_mul(512)
        .context("Retry directory allocation overflow")
}
#[cfg(test)]
fn capture_policy() -> Result<rs::Digest> {
    capture_policy_for(noland_state_core::constants::PACK_TARGET)
}

fn capture_policy_for(pack_target: u64) -> Result<rs::Digest> {
    use noland_state_core::constants::{FASTCDC_AVG, FASTCDC_MAX, FASTCDC_MIN, PACK_TARGET};
    ensure!(
        pack_target == 32 << 20 || pack_target == PACK_TARGET,
        "Unsupported frozen native pack target"
    );
    Ok(hash(&serde_json::to_vec(&(
        FASTCDC_MIN,
        FASTCDC_AVG,
        FASTCDC_MAX,
        "blake3",
        "NLPK-v2-zstd1",
        pack_target,
        "quicksave-unix-capture-v4",
    ))?))
}
fn identity_tuple(root: &PrivateRoot) -> (u64, [u64; 2]) {
    let id = root.native_identity();
    (id.volume, id.file_id)
}
fn slot(generation: u64) -> String {
    format!("checkpoint.{}", generation % 2)
}
fn seal_anchor(
    key: &MasterKey,
    binding: &rs::Digest,
    generation: u64,
    digest: Option<rs::Digest>,
) -> Result<Vec<u8>> {
    let mut plain = Vec::with_capacity(41);
    plain.extend_from_slice(&generation.to_le_bytes());
    plain.push(u8::from(digest.is_some()));
    plain.extend_from_slice(&digest.unwrap_or([0; 32]));
    Ok(noland_crypto::wrap_envelope(&key.0, binding, &plain)?)
}
fn open_anchor(
    key: &MasterKey,
    binding: &rs::Digest,
    bytes: &[u8],
) -> Result<(u64, Option<rs::Digest>)> {
    let plain = noland_crypto::unwrap_envelope(&key.0, binding, bytes)?;
    ensure!(plain.len() == 41, "Invalid retry anchor size");
    let generation = u64::from_le_bytes(plain[..8].try_into()?);
    let digest: rs::Digest = plain[9..].try_into()?;
    ensure!(
        (plain[8] == 0 && generation == 0 && digest == [0; 32])
            || (plain[8] == 1 && generation > 0),
        "Invalid retry anchor generation"
    );
    Ok((generation, (plain[8] == 1).then_some(digest)))
}
impl NativeRetryAuthority for DeviceRetryAuthority {
    fn restart_only(&self) -> bool {
        self.restart_marker.is_some()
    }
    fn operation(&self) -> Uuid {
        self.scope.operation
    }
    fn revision(&self) -> u64 {
        self.revision
    }
    fn directory(&self) -> noland_state_core::Result<PrivateRoot> {
        (|| -> Result<_> {
            self.revalidate_lease()?;
            self.check(&*self.state()?)?;
            Ok(self.data.clone())
        })()
        .map_err(source_error)
    }
    fn journal_key(&self) -> noland_state_core::Result<rs::JournalKey> {
        self.revalidate_lease().map_err(source_error)?;
        Ok(rs::JournalKey::from_native_secret(&self.journal_secret.0))
    }
    fn authorize(&self, header: &rs::Header) -> noland_state_core::Result<()> {
        self.authorize_inner(header).map_err(source_error)
    }
    fn authorize_progress(&self, header: &rs::Header) -> noland_state_core::Result<()> {
        if self.restart_marker.is_none() {
            return self.authorize(header);
        }
        (|| -> Result<()> {
            self.revalidate_lease()?;
            let state = self.state()?;
            ensure!(
                !state.poisoned && state.header.as_ref() == Some(header),
                "Fresh-start progress lost its admitted owner or frozen scope"
            );
            // No persisted document is being accepted here. The caller checks
            // the held data root and each touched object. Full receipt-directory
            // inventory/anchor checks remain at every durable boundary.
            Ok(())
        })()
        .map_err(source_error)
    }
    fn load(&self) -> noland_state_core::Result<Option<Vec<u8>>> {
        (|| -> Result<_> {
            self.revalidate_lease()?;
            self.read_checkpoint(&mut *self.state()?)
        })()
        .map_err(source_error)
    }
    fn verify_never_prepared(&self) -> noland_state_core::Result<()> {
        self.verify_never_prepared_inner().map_err(source_error)
    }
    fn store(&self, previous: Option<rs::Digest>, bytes: &[u8]) -> noland_state_core::Result<()> {
        self.store_inner(previous, bytes).map_err(source_error)
    }
    fn checkpoint_allocation_bound(&self, bytes: u64) -> noland_state_core::Result<u64> {
        (|| -> Result<_> {
            ensure!(
                bytes <= MAX_CHECKPOINT,
                "Retry checkpoint allocation exceeds policy"
            );
            // Charge full-size current + staged receipt even for a shorter new
            // checkpoint, both anchors, header, lock and all owner directories.
            let bound = 2 * (MAX_CHECKPOINT + ENVELOPE_OVERHEAD + 4096) + OVERHEAD;
            Ok(bound.max(self.allocated()?))
        })()
        .map_err(source_error)
    }
    fn checkpoint_allocated_bytes(&self) -> noland_state_core::Result<u64> {
        self.allocated().map_err(source_error)
    }
    fn prepared_boundary_mac(
        &self,
        message: &[u8],
    ) -> noland_state_core::Result<Option<rs::Digest>> {
        (|| -> Result<_> {
            ensure!(
                message.len() <= 16 * 1024,
                "Native prepared-start authentication exceeds its bound"
            );
            self.revalidate_lease()?;
            self.check(&*self.state()?)?;
            Ok(Some(
                *blake3::keyed_hash(&self.prepared_boundary_secret.0, message).as_bytes(),
            ))
        })()
        .map_err(source_error)
    }
}

#[cfg(test)]
mod never_prepared_tests {
    use super::*;

    struct Lease;
    impl NativeRetryLease for Lease {
        fn revision(&self) -> u64 {
            1
        }
        fn revalidate(&self) -> Result<()> {
            Ok(())
        }
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        parent: PrivateRoot,
        scope: RetryScope,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let temp = tempfile::tempdir()?;
            let parent = PrivateRoot::create(&temp.path().canonicalize()?.join("owners"))?;
            Ok(Self {
                _temp: temp,
                parent,
                scope: RetryScope {
                    operation: Uuid::new_v4(),
                    app: "quicksave:synthetic".into(),
                    provider: "isolated".into(),
                    native_selection: serde_json::Value::Null,
                    repository: [1; 32],
                    provider_identity: [2; 32],
                    key_binding: [3; 32],
                    replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
                    limits: historical_limits(),
                },
            })
        }

        fn open(&self, fresh: bool) -> Result<DeviceRetryAuthority> {
            DeviceRetryAuthority::open(
                &self.parent,
                self.scope.clone(),
                [4; 32],
                Arc::new(|messages| {
                    Ok(messages.map(|message| *blake3::keyed_hash(&[5; 32], message).as_bytes()))
                }),
                Arc::new(Lease),
                fresh,
            )
        }
    }

    #[test]
    fn accepts_only_an_authentic_pristine_owner() -> Result<()> {
        let fixture = Fixture::new()?;
        assert!(fixture.open(false).is_err());
        let owner = fixture.open(true)?;
        owner.verify_never_prepared()?;
        assert!(owner.data.names()?.is_empty()); // The proof did not create a lock.
        assert!(fixture.open(false).is_err()); // The operation flock is still held.
        drop(owner.data.lock(true)?);
        owner.verify_never_prepared()?;
        drop(owner);
        let reopened = fixture.open(false)?;
        reopened.verify_never_prepared()?;
        reopened
            .revoked
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(reopened.verify_never_prepared().is_err());
        Ok(())
    }

    #[test]
    fn rejects_untracked_artifacts_and_unsafe_lock_names() -> Result<()> {
        let fixture = Fixture::new()?;
        let owner = fixture.open(true)?;
        for (root, name) in [
            (&owner.root, "unexpected"),
            (&owner.receipts, "anchor.next"),
            (&owner.receipts, "checkpoint.1"),
            (&owner.data, "retained.data"),
            (&owner.data, ".cas.lock"),
        ] {
            let artifact = Held::create(root, name, b"retained")?;
            assert!(owner.verify_never_prepared().is_err(), "{name}");
            artifact.remove()?;
        }
        std::os::unix::fs::symlink("missing", owner.data.path().join(".cas.lock"))?;
        assert!(owner.verify_never_prepared().is_err());
        Ok(())
    }

    #[test]
    fn rejects_header_without_checkpoint_and_nonzero_generation() -> Result<()> {
        let fixture = Fixture::new()?;
        let owner = fixture.open(true)?;
        owner.authorize(&rs::Header {
            format: rs::FORMAT.into(),
            operation: fixture.scope.operation,
            revision: 1,
            scope_digest: [6; 32],
            native_authority_digest: [7; 32],
            repository: fixture.scope.repository,
            provider_identity: fixture.scope.provider_identity,
            key_binding: fixture.scope.key_binding,
            parent: None,
            capture_policy_digest: owner.capture_policy,
            replay_policy: fixture.scope.replay_policy,
            limits: fixture.scope.limits.clone(),
        })?;
        assert!(owner.load()?.is_none());
        assert!(owner.verify_never_prepared().is_err());
        owner.store(None, b"checkpoint")?;
        drop(owner);
        assert!(fixture.open(false)?.verify_never_prepared().is_err());
        Ok(())
    }

    #[test]
    fn reauthenticates_the_held_anchor() -> Result<()> {
        let fixture = Fixture::new()?;
        let owner = fixture.open(true)?;
        let mut state = owner.state()?;
        let mut file = owner.receipts.source("anchor")?.open_or_create_private()?;
        file.write_all(&seal_anchor(&owner.anchor_secret, &[0; 32], 0, None)?)?;
        // Even with a valid held identity and stamp, the wrong binding must fail.
        state.anchor = Held::from_file(&owner.receipts, "anchor", file)?;
        drop(state);
        assert!(owner.verify_never_prepared().is_err());
        Ok(())
    }
}

#[cfg(test)]
pub(super) use tests::{install_local_fixture, rclone_fixture_engine};
#[cfg(test)]
#[path = "retry_control_tests.rs"]
mod tests;
