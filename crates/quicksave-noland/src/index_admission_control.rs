// SPDX-License-Identifier: GPL-3.0-only
//! Borrowed commit-scoped authority. No writable secrets or lock acquisition.
use anyhow::Result;
use serde_json::Value;

/// Available only inside NativeIndexOwner::with_commit_admission. Implementors
/// must read through the held authority guard, never ordinary workspace APIs.
/// The view is borrowed for the callback and must not escape it.
pub trait NativeIndexCommitAuthority {
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool>;
    fn app_tracking_policy(&self) -> Result<Option<Value>>;
    #[cfg(windows)]
    fn locked_software_record(&self, _id: &str) -> Result<Value> {
        anyhow::bail!("native commit authority has no locked software record")
    }
}
impl NativeIndexCommitAuthority for quicksave_state::WorkspaceAdmission<'_> {
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        quicksave_state::WorkspaceAdmission::verify_grant(self, kind, scope, grant)
    }
    fn app_tracking_policy(&self) -> Result<Option<Value>> {
        quicksave_state::WorkspaceAdmission::app_tracking_policy(self)
    }
    #[cfg(windows)]
    fn locked_software_record(&self, id: &str) -> Result<Value> {
        self.software_record(id)
    }
}
