// SPDX-License-Identifier: GPL-3.0-only
//! Native-only retry authority. Repository credentials are deliberately insufficient.
use noland_cas::native::PrivateRoot;
use noland_state_core::{Result, StateError};
use noland_storage::retry_storage::{Digest, Header, JournalKey};
use std::sync::Arc;
use uuid::Uuid;

/// Implement in the same device-authenticated operation owner as the native
/// publication/original-capture callbacks. No method has a success default.
/// The owner must hold its exclusive operation lock for this capability's life.
/// Checkpoints are bounded opaque native state, NOT repository-key metadata.
pub trait NativeRetryAuthority: Send + Sync + 'static {
    /// Explicit operation-owned policy. In this mode intermediate capture state
    /// is process-local; durable checkpoints are ownership/publication barriers,
    /// never permission to resume an interrupted capture.
    fn restart_only(&self) -> bool {
        false
    }
    fn operation(&self) -> Uuid;
    fn revision(&self) -> u64;
    /// Already approved, private, operation-exclusive directory; never an IPC path.
    fn directory(&self) -> Result<PrivateRoot>;
    /// Must derive from the operation-native secret, never the repository key.
    fn journal_key(&self) -> Result<JournalKey>;
    /// Recheck original revision, selection, root grants and provider consent,
    /// including the frozen remote replay policy and its network/disk limits.
    fn authorize(&self, header: &Header) -> Result<()>;
    /// Process-local progress under an already admitted restart-only owner.
    /// Must still enforce revocation and frozen scope. Durable publication,
    /// allocation-batch admission and deletion intents use full `authorize`.
    /// Historical embedders retain the full check by default.
    fn authorize_progress(&self, header: &Header) -> Result<()> {
        self.authorize(header)
    }
    /// Return only the current device-authenticated authoritative checkpoint.
    /// Missing means never initialized, not permission to discard an old journal.
    fn load(&self) -> Result<Option<Vec<u8>>>;
    /// Atomic compare-and-swap against the digest of the previous checkpoint.
    /// Persist authentication, freshness anchor and directory durability before
    /// returning. This must reject rollback and concurrent owners. Include all
    /// staging/native receipt allocation in checkpoint_allocation_bound.
    fn store(&self, previous: Option<Digest>, checkpoint: &[u8]) -> Result<()>;
    fn checkpoint_allocation_bound(&self, bytes: u64) -> Result<u64>;
    fn checkpoint_allocated_bytes(&self) -> Result<u64>;
    /// Under the original exclusive owner lock, authenticate a generation-zero
    /// anchor and rule out a header, checkpoint, or retained retry artifacts.
    /// An absent checkpoint by itself is not evidence of a never-prepared job.
    fn verify_never_prepared(&self) -> Result<()> {
        Err(StateError::Conflict(
            "device cannot prove preparation never started".into(),
        ))
    }
    /// Device-key MAC for the bounded, domain-tagged source prepared-start
    /// ticket. Revalidate the original lease and held persistence boundary.
    /// Use an operation/revision-bound device secret, domain-separated from
    /// journal/checkpoint/anchor use; never use the repository key. None opts a
    /// legacy embedder out of the new prepared boundaries (not out of v4 CAS).
    fn prepared_boundary_mac(&self, _message: &[u8]) -> Result<Option<Digest>> {
        Ok(None)
    }
}

impl crate::StateAgent {
    pub fn native_set_retry_authority(
        &self,
        authority: Arc<dyn NativeRetryAuthority>,
    ) -> Result<()> {
        let operation = authority.operation();
        if operation.is_nil() || !self.config.native_host {
            return Err(StateError::Invalid(
                "retry authority requires a native operation".into(),
            ));
        }
        let mut bindings = self.native_bindings.lock();
        if bindings.retry.contains_key(&operation) {
            return Err(StateError::Conflict("retry owner already installed".into()));
        }
        bindings.retry.insert(operation, authority);
        Ok(())
    }
    pub fn native_clear_retry_authority(&self, operation: Uuid) {
        self.native_bindings.lock().retry.remove(&operation);
    }
    pub(crate) fn native_retry_authority(
        &self,
        operation: Uuid,
    ) -> Result<Arc<dyn NativeRetryAuthority>> {
        self.native_bindings.lock().retry.get(&operation).cloned().ok_or_else(||
            StateError::Conflict("native retry storage requires the original device-authenticated operation owner".into()))
    }
}
