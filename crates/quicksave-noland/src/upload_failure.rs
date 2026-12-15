// SPDX-License-Identifier: GPL-3.0-only

/// Display diagnostics only. A category never carries journal text or grants
/// authority to publish, acknowledge a baseline, or retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeUploadFailure {
    ProviderAccessRejected,
    ProviderRateLimited,
    ProviderTemporaryFailure,
    ProviderDestinationMissing,
    ProviderObjectNotFound,
    ProviderImmutableConflict,
    ProviderOperationFailed,
    PersistentTransferFailed,
    TransferStagingBudgetExceeded,
    NativeAllocationExceeded,
    TransferStagingIntegrity,
    TransferFilesystemSetup,
    RepositoryBusy,
    RepositoryOtherOwner,
    SourceRootBindingChanged,
    CaptureReceiptRejected,
    CaptureSelectionUnverified,
    PublicationAuthorityUnverified,
    CredentialHandoffFailed,
    LocalStorageFull,
    /// Retained to display failures recorded by older builds; no live timer uses it.
    RetryAuditExpired,
    RetryAuthorizationChanged,
    RetryProviderBindingChanged,
    RetryProviderSessionChanged,
    RetryRepositoryKeyChanged,
    RetryCaptureUnverified,
    RetryCatalogReconciliationUnavailable,
    RetryRecordUnavailable,
    RetryStorageUnavailable,
    SubmissionUnverified,
    Unknown,
}

impl NativeUploadFailure {
    pub fn reason(self) -> &'static str {
        match self {
            Self::ProviderAccessRejected => "provider_access_rejected",
            Self::ProviderRateLimited => "provider_rate_limited",
            Self::ProviderTemporaryFailure => "provider_temporary_failure",
            Self::ProviderDestinationMissing => "provider_destination_missing",
            Self::ProviderObjectNotFound => "provider_object_not_found",
            Self::ProviderImmutableConflict => "provider_immutable_conflict",
            Self::ProviderOperationFailed => "provider_operation_failed",
            Self::PersistentTransferFailed => "persistent_transfer_failed",
            Self::TransferStagingBudgetExceeded => "transfer_staging_budget_exceeded",
            Self::NativeAllocationExceeded => "native_allocation_exceeded",
            Self::TransferStagingIntegrity => "transfer_staging_integrity",
            Self::TransferFilesystemSetup => "transfer_filesystem_setup",
            Self::RepositoryBusy => "repository_busy",
            Self::RepositoryOtherOwner => "repository_other_owner",
            Self::SourceRootBindingChanged => "source_root_binding_changed",
            Self::CaptureReceiptRejected => "capture_receipt_rejected",
            Self::CaptureSelectionUnverified => "capture_selection_unverified",
            Self::PublicationAuthorityUnverified => "publication_authority_unverified",
            Self::CredentialHandoffFailed => "credential_handoff_failed",
            Self::LocalStorageFull => "local_storage_full",
            Self::RetryAuditExpired => "retry_audit_expired",
            Self::RetryAuthorizationChanged => "retry_authorization_changed",
            Self::RetryProviderBindingChanged => "retry_provider_binding_changed",
            Self::RetryProviderSessionChanged => "retry_provider_session_changed",
            Self::RetryRepositoryKeyChanged => "retry_repository_key_changed",
            Self::RetryCaptureUnverified => "retry_capture_unverified",
            Self::RetryCatalogReconciliationUnavailable => {
                "retry_catalog_reconciliation_unavailable"
            }
            Self::RetryRecordUnavailable => "retry_record_unavailable",
            Self::RetryStorageUnavailable => "retry_storage_unavailable",
            Self::SubmissionUnverified => "submission_unverified",
            Self::Unknown => "unknown",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::ProviderAccessRejected => "The provider rejected authentication or access during the upload. Review access to the approved destination.",
            Self::ProviderRateLimited => "The provider rate-limited an operation during the upload.",
            Self::ProviderTemporaryFailure => "A provider operation failed temporarily during the upload.",
            Self::ProviderDestinationMissing => "The configured destination no longer exists. Create the destination explicitly or select an existing one before uploading.",
            Self::ProviderObjectNotFound => "The provider could not find a required location or object during the upload.",
            Self::ProviderImmutableConflict => "The provider reported a conflict with an immutable repository object during the upload.",
            Self::ProviderOperationFailed => "The transfer helper failed without confirming why. QuickSave did not acknowledge a saved baseline.",
            Self::PersistentTransferFailed => "The transfer helper could not confirm an upload group. QuickSave did not acknowledge a saved baseline.",
            Self::TransferStagingBudgetExceeded => "The filesystem allocated more space for a staged upload pack than QuickSave reserved. No saved baseline was acknowledged.",
            Self::NativeAllocationExceeded => "The filesystem allocated more space for a local backup artifact than QuickSave reserved. QuickSave stopped the upload without acknowledging a saved baseline.",
            Self::TransferStagingIntegrity => "A staged upload pack did not match the sealed backup data. QuickSave stopped the upload without acknowledging a saved baseline.",
            Self::TransferFilesystemSetup => "The transfer helper could not open its local staging filesystem or the configured cloud destination. QuickSave did not acknowledge a saved baseline.",
            Self::RepositoryBusy => "The repository already has active or unresolved Shared Storage work. Resolve that work before retrying.",
            Self::RepositoryOtherOwner => "Local storage is idle. Finish or resolve the active or interrupted operation on the device that started it before retrying.",
            Self::SourceRootBindingChanged => "The native worker could not verify the approved source root binding during the upload.",
            Self::CaptureReceiptRejected => "The native worker could not accept or verify the capture receipt before publication.",
            Self::CaptureSelectionUnverified => "QuickSave could not verify the approved database file selection before starting the upload.",
            Self::PublicationAuthorityUnverified => "The native worker could not confirm upload authority for publication.",
            Self::CredentialHandoffFailed => "The native worker could not safely finalize the provider credential handoff.",
            Self::LocalStorageFull => "QuickSave ran out of local disk space or reached a filesystem quota. Free space on the volume holding QuickSave’s data before retrying.",
            Self::RetryAuditExpired => "QuickSave stopped before uploading because it could not reverify local capture authorization in time. The provider connection does not need to be reset.",
            Self::RetryAuthorizationChanged => "The local capture authorization no longer matches the approved upload. Review the selected app and approve the upload again.",
            Self::RetryProviderBindingChanged => "The original upload's provider session, repository or encryption key no longer matches. QuickSave kept the original work and did not resume it with different access.",
            Self::RetryProviderSessionChanged => "The encryption key matches, but QuickSave could not match the current provider session to the original upload. The original work was retained.",
            Self::RetryRepositoryKeyChanged => "The encryption key does not match the original upload. The original work was retained.",
            Self::RetryCaptureUnverified => "QuickSave could not verify or reattach the original captured work. No replacement upload was started and the retained work was not deleted.",
            Self::RetryCatalogReconciliationUnavailable => "The destination contains backup objects but no committed catalog. This operation could not safely reconcile them using its original capture checkpoint.",
            Self::RetryRecordUnavailable => "QuickSave could not save or verify the local retry record. Check local disk space and permissions before trying again.",
            Self::RetryStorageUnavailable => "QuickSave could not open or verify the local retry storage. Check local disk space and permissions before trying again.",
            Self::SubmissionUnverified => "QuickSave could not confirm that the native worker accepted the upload. No saved baseline was acknowledged.",
            Self::Unknown => "The native upload failed without a specific diagnostic. No saved baseline was acknowledged.",
        }
    }

    pub fn from_message(message: &str) -> Option<Self> {
        if message == "A provider operation failed during the upload. Review access to the approved destination." {
            return Some(Self::ProviderOperationFailed);
        }
        [
            Self::ProviderAccessRejected,
            Self::ProviderRateLimited,
            Self::ProviderTemporaryFailure,
            Self::ProviderDestinationMissing,
            Self::ProviderObjectNotFound,
            Self::ProviderImmutableConflict,
            Self::ProviderOperationFailed,
            Self::PersistentTransferFailed,
            Self::TransferStagingBudgetExceeded,
            Self::NativeAllocationExceeded,
            Self::TransferStagingIntegrity,
            Self::TransferFilesystemSetup,
            Self::RepositoryBusy,
            Self::RepositoryOtherOwner,
            Self::SourceRootBindingChanged,
            Self::CaptureReceiptRejected,
            Self::CaptureSelectionUnverified,
            Self::PublicationAuthorityUnverified,
            Self::CredentialHandoffFailed,
            Self::LocalStorageFull,
            Self::RetryAuditExpired,
            Self::RetryAuthorizationChanged,
            Self::RetryProviderBindingChanged,
            Self::RetryProviderSessionChanged,
            Self::RetryRepositoryKeyChanged,
            Self::RetryCaptureUnverified,
            Self::RetryCatalogReconciliationUnavailable,
            Self::RetryRecordUnavailable,
            Self::RetryStorageUnavailable,
            Self::SubmissionUnverified,
            Self::Unknown,
        ]
        .into_iter()
        .find(|failure| failure.message() == message)
    }

    pub fn at_admission(self, error: &anyhow::Error) -> Self {
        if let Some(failure) = error.downcast_ref::<Self>() {
            return *failure;
        }
        if error.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
                )
            })
        }) {
            return Self::LocalStorageFull;
        }
        self
    }

    #[cfg(unix)]
    pub(crate) fn from_journal_error(error: Option<&str>) -> Self {
        // Match complete strings from known native producers, including their
        // StateError prefix. Arbitrary provider/worker text is not a diagnostic.
        match error.unwrap_or_default() {
            "integrity: retry storage: native allocation exceeded reservation" => {
                Self::NativeAllocationExceeded
            }
            "storage: rclone failed (Authentication); private provider output withheld" => {
                Self::ProviderAccessRejected
            }
            "storage: rclone failed (RateLimited); private provider output withheld" => {
                Self::ProviderRateLimited
            }
            "storage: rclone failed (Retryable); private provider output withheld" => {
                Self::ProviderTemporaryFailure
            }
            "not found: configured upload destination does not exist; create it explicitly before uploading" => {
                Self::ProviderDestinationMissing
            }
            "storage: rclone failed (NotFound); private provider output withheld" => {
                Self::ProviderObjectNotFound
            }
            "storage: rclone failed (ImmutableConflict); private provider output withheld" => {
                Self::ProviderImmutableConflict
            }
            "storage: rclone failed (Permanent); private provider output withheld" => {
                Self::ProviderOperationFailed
            }
            "storage: persistent rclone request failed; private output withheld"
            | "storage: persistent rclone upload failed (job_submission); private output withheld"
            | "storage: persistent rclone upload failed (job_status); private output withheld"
            | "storage: persistent rclone upload failed (job_rejected); private output withheld"
            | "storage: persistent rclone upload failed (idle_timeout); private output withheld" => {
                Self::PersistentTransferFailed
            }
            "integrity: Unix retry storage: upload snapshot exceeded its filesystem allocation reservation" => {
                Self::TransferStagingBudgetExceeded
            }
            "integrity: Unix retry storage: upload snapshot length differs from sealed ciphertext"
            | "integrity: Unix retry storage: upload snapshot checksum differs from sealed ciphertext" => {
                Self::TransferStagingIntegrity
            }
            "storage: rclone filesystem setup failed (filesystem_setup_failed); private provider output withheld"
            | "storage: rclone filesystem setup failed (remote_filesystem_setup_failed); private provider output withheld"
            | "storage: rclone filesystem setup failed (local_filesystem_setup_failed); private provider output withheld"
            | "storage: rclone filesystem setup failed (remote_config_missing); private provider output withheld"
            | "storage: rclone filesystem setup failed (drive_chunk_size_invalid); private provider output withheld"
            | "storage: rclone filesystem setup failed (drive_root_lookup_failed); private provider output withheld"
            | "storage: rclone filesystem setup failed (oauth_client_setup_failed); private provider output withheld"
            | "storage: rclone filesystem setup failed (invalid_arguments); private provider output withheld" => {
                Self::TransferFilesystemSetup
            }
            "conflict: another local execution owns repository admission"
            | "conflict: another PC has active or interrupted Shared Storage work; finish or resolve it before continuing" => {
                Self::RepositoryBusy
            }
            "conflict: approved native capture roots changed since submission"
            | "conflict: native capture root binding changed"
            | "conflict: full native root metadata changed before capture began"
            | "conflict: prepared native root-layout descriptor differs from actual held roots" => {
                Self::SourceRootBindingChanged
            }
            "conflict: tracker refused the actual source capture receipt before publication"
            | "conflict: native publication receipt verification failed"
            | "conflict: actual source capture receipt was not accepted before publication"
            | "conflict: native published manifest differs from accepted actual capture" => {
                Self::CaptureReceiptRejected
            }
            "conflict: native publication requires a fresh operation-bound authorization guard"
            | "conflict: native publication authorization was revoked or changed after capture" => {
                Self::PublicationAuthorityUnverified
            }
            "conflict: native publication credential checkpoint failed"
            | "conflict: native credential handoff failed; private session retained; reattach fresh access or reauthorize" => {
                Self::CredentialHandoffFailed
            }
            error if noland_state_core::disk::insufficient_storage_path(error).is_some() => {
                Self::LocalStorageFull
            }
            _ => Self::Unknown,
        }
    }
}

impl std::fmt::Display for NativeUploadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for NativeUploadFailure {}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn allocation_failure_has_an_exact_public_diagnostic() {
        let failure = NativeUploadFailure::from_journal_error(Some(
            "integrity: retry storage: native allocation exceeded reservation",
        ));
        assert_eq!(failure, NativeUploadFailure::NativeAllocationExceeded);
        assert_eq!(
            NativeUploadFailure::from_message(failure.message()),
            Some(failure)
        );
        assert_eq!(
            NativeUploadFailure::from_journal_error(Some(
                "provider says native allocation exceeded reservation",
            )),
            NativeUploadFailure::Unknown
        );
    }

    #[test]
    fn local_disk_admission_diagnostic_is_public_without_the_path() {
        let path = "/synthetic/private/snapshots";
        let failure = NativeUploadFailure::from_journal_error(Some(&format!(
            "storage: insufficient storage at {path}: 3473801216 bytes available, 4493314944 required plus 67108864 safety margin"
        )));
        assert_eq!(failure, NativeUploadFailure::LocalStorageFull);
        assert!(!failure.message().contains(path));
        assert_eq!(
            NativeUploadFailure::from_journal_error(Some(
                "storage: provider reports insufficient storage"
            )),
            NativeUploadFailure::Unknown
        );
    }
}
