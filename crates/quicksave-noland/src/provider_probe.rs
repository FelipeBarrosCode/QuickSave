// SPDX-License-Identifier: GPL-3.0-only
use std::fmt;

#[cfg(any(unix, windows))]
use noland_state_core::StateError;
#[cfg(any(unix, windows))]
use noland_storage::{CatalogEvidence, RemoteKey, SharedStorageProvider};

/// Native adaptation of No Land's prepare_shared_storage_destination.sh:
/// After the caller's destination listing/setup, write/read one unique probe,
/// then delete that probe. Does not repeat the caller's listing.
/// Source: cc405b1b8cb5b40e6bc18337f446015ba2d02624. No SSH/shell required.
#[cfg(any(unix, windows))]
pub(crate) async fn probe_writable_destination(
    provider: &dyn SharedStorageProvider,
    provider_id: &str,
) -> Result<serde_json::Value, ProviderProbeFailure> {
    let marker = format!("noland-{}", uuid::Uuid::new_v4());
    let key = RemoteKey::new(format!(".noland-healthcheck/{marker}.txt"));
    provider
        .put_small_versioned(marker.as_bytes().to_vec().into(), &key)
        .await
        .map_err(|_| ProviderProbeFailure::ReportedUnverified)?;
    let read = provider.read_small(&key, marker.len() as u64 + 1).await;
    let cleanup = provider.delete_object(&key).await;
    if cleanup.is_err()
        || !read
            .as_ref()
            .is_ok_and(|bytes| bytes.as_slice() == marker.as_bytes())
    {
        return Err(ProviderProbeFailure::ReportedUnverified);
    }
    Ok(serde_json::json!({
        "providerId":provider_id, "canList":true, "canRead":true, "canWrite":true,
        "connectionVerified":true, "repositoryAccessible":true,
        "repositoryEmpty":null, "keyVerified":false,
        "evidence":"destination_write_read_delete_probe",
        "observedAt":chrono::Utc::now().to_rfc3339(), "error":null,
    }))
}

/// Fixed, non-secret failure classes. None implies that a repository is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderProbeClass {
    Authentication,
    RateLimited,
    Retryable,
    NotFound,
    ImmutableConflict,
    Permanent,
    Conflict,
    InvalidResponse,
    Transport,
    Unknown,
}

impl ProviderProbeClass {
    const ALL: [Self; 10] = [
        Self::Authentication,
        Self::RateLimited,
        Self::Retryable,
        Self::NotFound,
        Self::ImmutableConflict,
        Self::Permanent,
        Self::Conflict,
        Self::InvalidResponse,
        Self::Transport,
        Self::Unknown,
    ];

    fn reason(self) -> &'static str {
        match self {
            Self::Authentication => "authentication",
            Self::RateLimited => "rate_limited",
            Self::Retryable => "retryable",
            Self::NotFound => "not_found",
            Self::ImmutableConflict => "immutable_conflict",
            Self::Permanent => "permanent",
            Self::Conflict => "conflict",
            Self::InvalidResponse => "invalid_response",
            Self::Transport => "transport",
            Self::Unknown => "unknown",
        }
    }

    fn listing_message(self) -> &'static str {
        match self {
            Self::Authentication => {
                "The provider rejected authentication or access. If this connection uses OAuth, choose Reauthorize and sign in to the same account."
            }
            Self::RateLimited => "The provider rate-limited the root listing. Try again later.",
            Self::Retryable => "The provider root listing failed temporarily. Try again.",
            Self::NotFound => "The configured provider root could not be found for listing.",
            Self::ImmutableConflict | Self::Permanent | Self::Unknown => {
                "QuickSave could not list the provider root."
            }
            Self::Conflict => {
                "Native authorization or storage state changed during the provider root listing."
            }
            Self::InvalidResponse => "The provider root listing returned invalid data.",
            Self::Transport => "The native transport could not complete the provider root listing.",
        }
    }

    #[cfg(any(unix, windows))]
    fn from_storage_message(text: &str) -> Self {
        match text {
            "Managed R2 access denied" => return Self::Authentication,
            "Managed R2 rate limited" => return Self::RateLimited,
            "Managed R2 temporary failure" => return Self::Retryable,
            "Managed R2 read unavailable" => return Self::Transport,
            _ => {}
        }
        // Match the full native-withheld strings only. Never classify raw stderr.
        let class = text
            .strip_prefix("rclone failed (")
            .and_then(|s| s.strip_suffix("); private provider output withheld"))
            .or_else(|| {
                text.strip_prefix("rclone metadata read failed (")
                    .and_then(|s| s.strip_suffix("); provider diagnostics withheld"))
            });
        match class {
            Some("Authentication") => Self::Authentication,
            Some("RateLimited") => Self::RateLimited,
            Some("Retryable") => Self::Retryable,
            Some("NotFound") => Self::NotFound,
            Some("ImmutableConflict") => Self::ImmutableConflict,
            Some("Permanent") => Self::Permanent,
            _ => Self::Unknown,
        }
    }

    #[cfg(any(unix, windows))]
    fn from_state_error(error: StateError) -> Self {
        match error {
            StateError::Storage(text) => Self::from_storage_message(&text),
            StateError::NotFound(_) => Self::NotFound,
            StateError::Conflict(_) => Self::Conflict,
            StateError::Integrity(_) | StateError::Json(_) => Self::InvalidResponse,
            StateError::Io(_) | StateError::UnsafePath(_) => Self::Transport,
            _ => Self::Unknown,
        }
    }
}

/// Safe diagnostics for native post-connect verification and health persistence.
/// No variant retains an underlying error, provider output, or account details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderProbeFailure {
    VaultAccess,
    FastStoreSignIn,
    FastStoreTemporaryAccess,
    FastStoreEnrolledKey,
    FastStoreTransferUnavailable,
    TransportSetup,
    RetainedCredentialInventory,
    RetainedCredentialRecovery,
    RootListing(ProviderProbeClass),
    CatalogHead(ProviderProbeClass),
    NamespaceInventory(ProviderProbeClass),
    MissingCatalogHead,
    CatalogAuthentication,
    CatalogInvalid,
    CatalogIncomplete,
    CatalogAccessDenied,
    CatalogRateLimited,
    CatalogTemporaryFailure,
    CatalogSessionUnavailable,
    CatalogTransport,
    CatalogReadFailed,
    CatalogVerification,
    TransportFinalization,
    PersistHealth,
    ReportedUnverified,
}

impl ProviderProbeFailure {
    const NEGATIVE_EVIDENCE: [Self; 11] = [
        Self::MissingCatalogHead,
        Self::CatalogAuthentication,
        Self::CatalogInvalid,
        Self::CatalogIncomplete,
        Self::CatalogAccessDenied,
        Self::CatalogRateLimited,
        Self::CatalogTemporaryFailure,
        Self::CatalogSessionUnavailable,
        Self::CatalogTransport,
        Self::CatalogReadFailed,
        Self::CatalogVerification,
    ];

    /// Decode only the probe's negative evidence, never a provider-supplied message.
    pub fn from_negative_evidence(evidence: &str) -> Self {
        Self::NEGATIVE_EVIDENCE
            .into_iter()
            .find(|failure| failure.reason() == evidence)
            .unwrap_or(Self::ReportedUnverified)
    }

    pub fn stage(&self) -> &'static str {
        match self {
            Self::VaultAccess => "vault_access",
            Self::FastStoreSignIn | Self::FastStoreTemporaryAccess | Self::FastStoreEnrolledKey => {
                "faststore_authorization"
            }
            Self::FastStoreTransferUnavailable => "transport_setup",
            Self::TransportSetup => "transport_setup",
            Self::RetainedCredentialInventory | Self::RetainedCredentialRecovery => {
                "credential_recovery"
            }
            Self::RootListing(_) => "root_listing",
            Self::CatalogHead(_) | Self::MissingCatalogHead => "catalog_head",
            Self::NamespaceInventory(_) => "namespace_inventory",
            Self::CatalogAccessDenied
            | Self::CatalogRateLimited
            | Self::CatalogTemporaryFailure
            | Self::CatalogSessionUnavailable
            | Self::CatalogTransport
            | Self::CatalogReadFailed => "catalog_read",
            Self::CatalogAuthentication
            | Self::CatalogInvalid
            | Self::CatalogIncomplete
            | Self::CatalogVerification => "catalog_verification",
            Self::TransportFinalization => "transport_finalization",
            Self::PersistHealth => "persist_health",
            Self::ReportedUnverified => "probe_report",
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::VaultAccess => "private_provider_access_failed",
            Self::FastStoreSignIn => "faststore_sign_in_unavailable",
            Self::FastStoreTemporaryAccess => "faststore_temporary_access_failed",
            Self::FastStoreEnrolledKey => "faststore_enrolled_key_unavailable",
            Self::FastStoreTransferUnavailable => "faststore_transfer_unavailable",
            Self::TransportSetup => "native_transport_setup_failed",
            Self::RetainedCredentialInventory => "retained_session_inventory_failed",
            Self::RetainedCredentialRecovery => "retained_session_recovery_failed",
            Self::RootListing(class)
            | Self::CatalogHead(class)
            | Self::NamespaceInventory(class) => class.reason(),
            Self::MissingCatalogHead => "missing_catalog_head_with_existing_repository_objects",
            Self::CatalogAuthentication => "catalog_metadata_authentication_failed",
            Self::CatalogInvalid => "catalog_metadata_invalid",
            Self::CatalogIncomplete => "catalog_history_incomplete",
            Self::CatalogAccessDenied => "catalog_access_denied",
            Self::CatalogRateLimited => "catalog_read_rate_limited",
            Self::CatalogTemporaryFailure => "catalog_read_retryable",
            Self::CatalogSessionUnavailable => "catalog_session_unavailable",
            Self::CatalogTransport => "catalog_read_transport_failed",
            Self::CatalogReadFailed => "catalog_read_failed",
            Self::CatalogVerification => "catalog_authentication_or_read_failed",
            Self::TransportFinalization => "native_transport_finalization_failed",
            Self::PersistHealth => "verified_health_persistence_failed",
            Self::ReportedUnverified => "reported_unverified",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::FastStoreSignIn => "FastStore sign-in could not be restored. Sign in again with the same account.",
            Self::FastStoreTemporaryAccess => "FastStore temporary repository access is unavailable. Check your connection and try again.",
            Self::FastStoreEnrolledKey => "FastStore requires a matching enrolled repository key on this device.",
            Self::FastStoreTransferUnavailable => "This managed FastStore operation is unavailable. Restore execution requires repository admission; writes are disabled.",
            Self::VaultAccess => {
                "QuickSave could not load the saved provider access from the native vault."
            }
            Self::TransportSetup => {
                "QuickSave could not prepare the native transport for provider verification."
            }
            Self::RetainedCredentialInventory => {
                "QuickSave could not verify an earlier local provider session. The saved connection was not reset."
            }
            Self::RetainedCredentialRecovery => {
                "QuickSave could not finish saving credentials from an earlier provider session. The saved connection was not reset."
            }
            Self::RootListing(class) => class.listing_message(),
            Self::CatalogHead(_) => "QuickSave could not check for the repository catalog head.",
            Self::NamespaceInventory(_) => {
                "QuickSave could not verify that the repository namespace is empty."
            }
            Self::MissingCatalogHead => {
                "Provider access worked, but backup files have no verified catalog. Recover the repository before uploading; signing in again will not repair it."
            }
            Self::CatalogAuthentication => {
                "QuickSave could not authenticate the encrypted repository metadata. This workspace may have a different key, or the data may be damaged. Signing in again will not change the key."
            }
            Self::CatalogInvalid => {
                "Repository metadata failed validation. Check the repository format and integrity before uploading."
            }
            Self::CatalogIncomplete => {
                "Repository history is incomplete. Check for missing backup metadata before uploading."
            }
            Self::CatalogAccessDenied => {
                "The provider allowed listing but denied access while QuickSave was reading repository metadata. Check read permissions."
            }
            Self::CatalogRateLimited => {
                "The provider rate-limited repository metadata reads. Try again later."
            }
            Self::CatalogTemporaryFailure => {
                "QuickSave could not read repository metadata due to a temporary error. Try again."
            }
            Self::CatalogSessionUnavailable => {
                "Temporary storage credentials were unavailable during the repository check. Check the connection again."
            }
            Self::CatalogTransport => {
                "The native storage transport could not safely read repository metadata."
            }
            Self::CatalogReadFailed => {
                "QuickSave could list the provider root but could not read repository metadata."
            }
            Self::CatalogVerification => {
                "QuickSave could not read and authenticate the existing repository catalog."
            }
            Self::TransportFinalization => {
                "QuickSave could not confirm that native provider verification finished safely."
            }
            Self::PersistHealth => {
                "QuickSave verified provider access but could not save the health result."
            }
            Self::ReportedUnverified => {
                "QuickSave could not verify access to an empty or authenticated repository."
            }
        }
    }

    /// Accept only complete messages generated by this type, after serialization.
    pub fn approved_message(text: &str) -> Option<&'static str> {
        [
            Self::VaultAccess,
            Self::FastStoreSignIn,
            Self::FastStoreTemporaryAccess,
            Self::FastStoreEnrolledKey,
            Self::FastStoreTransferUnavailable,
            Self::TransportSetup,
            Self::RetainedCredentialInventory,
            Self::RetainedCredentialRecovery,
            Self::TransportFinalization,
            Self::PersistHealth,
            Self::ReportedUnverified,
        ]
        .into_iter()
        .chain(Self::NEGATIVE_EVIDENCE)
        .chain(ProviderProbeClass::ALL.into_iter().flat_map(|class| {
            [
                Self::RootListing(class),
                Self::CatalogHead(class),
                Self::NamespaceInventory(class),
            ]
        }))
        .map(|failure| failure.message())
        .find(|message| *message == text)
    }
}

impl fmt::Display for ProviderProbeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ProviderProbeFailure {}

#[cfg(any(unix, windows))]
fn root_listing_failure(detail: &str) -> ProviderProbeFailure {
    // Health.detail uses StateError::Display, unlike the typed stat/list errors.
    let class = detail.strip_prefix("storage: ").map_or(
        ProviderProbeClass::Unknown,
        ProviderProbeClass::from_storage_message,
    );
    ProviderProbeFailure::RootListing(class)
}

#[cfg(any(unix, windows))]
fn catalog_failure(error: StateError) -> ProviderProbeFailure {
    use ProviderProbeClass as Class;
    use ProviderProbeFailure as Failure;

    // The loader has already handled authoritative absence and recovery. No
    // error here proves an empty namespace or authorizes head reconciliation.
    match error {
        StateError::Integrity(detail) if detail == "decrypt/authenticate failed" => {
            Failure::CatalogAuthentication
        }
        StateError::Integrity(_) | StateError::Json(_) => Failure::CatalogInvalid,
        StateError::IncompleteCommit | StateError::NotFound(_) => Failure::CatalogIncomplete,
        StateError::Conflict(detail)
            if detail == "temporary R2 storage credentials unavailable or stale" =>
        {
            Failure::CatalogSessionUnavailable
        }
        StateError::Io(_) | StateError::UnsafePath(_) => Failure::CatalogTransport,
        StateError::Storage(detail) => match Class::from_storage_message(&detail) {
            Class::Authentication => Failure::CatalogAccessDenied,
            Class::RateLimited => Failure::CatalogRateLimited,
            Class::Retryable => Failure::CatalogTemporaryFailure,
            Class::Transport => Failure::CatalogTransport,
            _ => Failure::CatalogReadFailed,
        },
        _ => Failure::CatalogVerification,
    }
}

#[cfg(any(unix, windows))]
pub(crate) async fn probe_repository(
    provider: &dyn SharedStorageProvider,
    master: &noland_crypto::MasterKey,
    provider_id: &str,
) -> Result<serde_json::Value, ProviderProbeFailure> {
    use serde_json::json;
    use ProviderProbeFailure as Failure;

    let observed = chrono::Utc::now();
    let root = provider
        .health_check()
        .await
        .map_err(|error| Failure::RootListing(ProviderProbeClass::from_state_error(error)))?;
    if !root.ok {
        return Err(root_listing_failure(&root.detail));
    }
    let verification = match noland_storage::load_catalog_with_evidence(provider, master).await {
        Ok(Some((_, CatalogEvidence::Published))) => Ok("authenticated_live_catalog"),
        Ok(Some((_, CatalogEvidence::RecoveredBundles))) => {
            Ok("authenticated_committed_bundle_recovery")
        }
        Err(error) => Err(catalog_failure(error)),
        Ok(None) => {
            // Missing catalog evidence does not prove absence of payloads.
            if !repository_namespace_has_payloads(provider).await? {
                return Ok(json!({
                    "providerId":provider_id,"canList":true,"canRead":false,
                    "repositoryAccessible":true,"repositoryEmpty":true,"keyVerified":false,
                    "observedAt":observed,"evidence":"provider_root_list_and_empty_repository_namespace_inventory",
                    "error":null,
                }));
            }
            Err(Failure::MissingCatalogHead)
        }
    };
    let (evidence, error) = match verification {
        Ok(evidence) => (evidence, None),
        Err(failure) => (failure.reason(), Some(failure.message())),
    };
    let verified = error.is_none();
    Ok(json!({
        "providerId":provider_id,"canList":true,"canRead":verified,
        "repositoryAccessible":verified,"repositoryEmpty":false,"keyVerified":verified,
        "observedAt":observed,"evidence":evidence,"error":error,
    }))
}

#[cfg(any(unix, windows))]
async fn repository_namespace_has_payloads(
    provider: &dyn SharedStorageProvider,
) -> Result<bool, ProviderProbeFailure> {
    const RESERVED: [&str; 9] = [
        "packs",
        "catalog",
        "bundles",
        "checkpoints",
        "instances",
        "maintenance",
        "deletions",
        "objects",
        "commits",
    ];
    let entries = provider
        .list_prefix(&RemoteKey::new(""))
        .await
        .map_err(|error| {
            ProviderProbeFailure::NamespaceInventory(ProviderProbeClass::from_state_error(error))
        })?;
    Ok(entries.iter().any(|entry| {
        let key = entry.key.as_str();
        let top = key.split_once('/').map_or(key, |(top, _)| top);
        // Some folder backends match names case-insensitively. Also treat a
        // file occupying the namespace itself as a conflict, not a scaffold.
        !entry.is_prefix && RESERVED.iter().any(|name| top.eq_ignore_ascii_case(name))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProviderProbeClass as Class;
    use ProviderProbeFailure as Failure;

    #[cfg(any(unix, windows))]
    mod repository {
        use super::*;
        use noland_crypto::MasterKey;
        use noland_state_core::{
            catalog_commit_key, catalog_latest_key, AppId, AppIdentity, BackupMode, BundleManifest,
            ManifestApp, ManifestSource, COMMITTED_MARKER,
        };
        use noland_storage::{commit_bundle, update_catalog_with_bundle, LocalStorage};
        use std::collections::BTreeMap;
        use std::fs;
        use std::path::{Path, PathBuf};
        use std::time::SystemTime;

        async fn commit_fixture_bundle(
            storage: &LocalStorage,
            master: &MasterKey,
        ) -> BundleManifest {
            storage.ensure_root().await.unwrap();
            let manifest = BundleManifest::new(
                ManifestApp::from(&AppIdentity::new(
                    AppId::desktop("probe-fixture"),
                    "Fixture",
                )),
                ManifestSource {
                    instance_id: uuid::Uuid::new_v4(),
                    image_id: "probe-fixture".into(),
                    captured_at: chrono::Utc::now(),
                },
                BackupMode::PersonalState,
            );
            commit_bundle(storage, master, &manifest, &[], None)
                .await
                .unwrap();
            manifest
        }

        #[tokio::test]
        async fn destination_probe_uses_source_roundtrip_without_catalog_or_key_claims() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("repository");
            let storage = LocalStorage::new(&root);
            storage.ensure_root().await.unwrap();
            let catalog = root.join("catalog/LATEST");
            fs::write(&catalog, b"not an authenticated catalog").unwrap();
            let report = probe_writable_destination(&storage, "fixture")
                .await
                .unwrap();
            assert_eq!(report["connectionVerified"], true);
            assert_eq!(report["keyVerified"], false);
            assert!(report["repositoryEmpty"].is_null());
            assert_eq!(fs::read(&catalog).unwrap(), b"not an authenticated catalog");
            assert_eq!(
                fs::read_dir(root.join(".noland-healthcheck"))
                    .unwrap()
                    .count(),
                0
            );
        }

        #[tokio::test]
        async fn published_catalog_distinguishes_authentication_from_invalid_metadata() {
            let temp = tempfile::tempdir().unwrap();
            let root = &temp.path().join("repository");
            let storage = LocalStorage::new(root);
            let master = MasterKey::generate();
            let other = MasterKey::generate();
            let manifest = commit_fixture_bundle(&storage, &master).await;
            let catalog = update_catalog_with_bundle(&storage, &master, &manifest, 0)
                .await
                .unwrap();
            let commit = root.join(catalog_commit_key(catalog.catalog_commit_id));
            let before = repository_snapshot(root);
            let report = probe_repository(&storage, &other, "fixture").await.unwrap();
            assert_unverified(&report, Failure::CatalogAuthentication);
            let report = probe_repository(&storage, &master, "fixture")
                .await
                .unwrap();
            assert_eq!(report["keyVerified"], true);
            assert_eq!(repository_snapshot(root), before);

            let mut damaged = fs::read(&commit).unwrap();
            *damaged.last_mut().unwrap() ^= 1;
            for (bytes, failure) in [
                (damaged, Failure::CatalogAuthentication),
                (b"invalid envelope".to_vec(), Failure::CatalogInvalid),
            ] {
                fs::write(&commit, bytes).unwrap();
                let before = repository_snapshot(root);
                let report = probe_repository(&storage, &master, "fixture")
                    .await
                    .unwrap();
                assert_unverified(&report, failure);
                assert_eq!(repository_snapshot(root), before);
            }
        }

        #[tokio::test]
        async fn unresolved_pointer_is_incomplete_not_an_empty_repository() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("repository");
            let storage = LocalStorage::new(&root);
            storage.ensure_root().await.unwrap();
            fs::write(root.join(catalog_latest_key()), "invalid pointer").unwrap();
            let before = repository_snapshot(temp.path());
            let report = probe_repository(&storage, &MasterKey::generate(), "fixture")
                .await
                .unwrap();
            assert_unverified(&report, Failure::CatalogIncomplete);
            assert_eq!(repository_snapshot(temp.path()), before);
        }

        #[tokio::test]
        async fn probe_authenticates_committed_history_without_republishing_latest() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("repository");
            let storage = LocalStorage::new(&root);
            let master = MasterKey::from_bytes([7; 32]);
            let manifest = commit_fixture_bundle(&storage, &master).await;
            let catalog = update_catalog_with_bundle(&storage, &master, &manifest, 0)
                .await
                .unwrap();
            let latest = root.join(catalog_latest_key());
            let commit = root.join(catalog_commit_key(catalog.catalog_commit_id));
            let marker = commit.with_extension(COMMITTED_MARKER);
            let commit_contents = fs::read(&commit).unwrap();
            let marker_contents = fs::read(&marker).unwrap();
            fs::remove_file(&latest).unwrap();

            let report = probe_repository(&storage, &master, "fixture")
                .await
                .unwrap();
            assert_eq!(report["providerId"], "fixture");
            assert_eq!(report["canList"], true);
            assert_eq!(report["canRead"], true);
            assert_eq!(report["repositoryAccessible"], true);
            assert_eq!(report["repositoryEmpty"], false);
            assert_eq!(report["keyVerified"], true);
            assert_eq!(report["evidence"], "authenticated_live_catalog");
            assert!(report["error"].is_null());

            let wrong_key = MasterKey::from_bytes([8; 32]);
            let report = probe_repository(&storage, &wrong_key, "fixture")
                .await
                .unwrap();
            assert_unverified(&report, Failure::CatalogAuthentication);

            assert!(!latest.try_exists().unwrap());
            assert_eq!(fs::read(commit).unwrap(), commit_contents);
            assert_eq!(fs::read(marker).unwrap(), marker_contents);
        }

        #[tokio::test]
        async fn probe_authenticates_committed_bundle_recovery_without_writes() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("repository");
            let storage = LocalStorage::new(&root);
            let master = MasterKey::from_bytes([7; 32]);
            commit_fixture_bundle(&storage, &master).await;
            assert!(fs::read_dir(root.join("catalog")).unwrap().next().is_none());
            let before = repository_snapshot(&root);

            let report = probe_repository(&storage, &master, "fixture")
                .await
                .unwrap();
            assert_eq!(report["providerId"], "fixture");
            assert_eq!(report["canList"], true);
            assert_eq!(report["canRead"], true);
            assert_eq!(report["repositoryAccessible"], true);
            assert_eq!(report["repositoryEmpty"], false);
            assert_eq!(report["keyVerified"], true);
            assert_eq!(
                report["evidence"],
                "authenticated_committed_bundle_recovery"
            );
            assert!(report["error"].is_null());
            assert_eq!(repository_snapshot(&root), before);

            let wrong_key = MasterKey::from_bytes([8; 32]);
            let report = probe_repository(&storage, &wrong_key, "fixture")
                .await
                .unwrap();
            assert_unverified(&report, Failure::CatalogAuthentication);
            assert_eq!(repository_snapshot(&root), before);
        }

        fn repository_snapshot(root: &Path) -> BTreeMap<PathBuf, (SystemTime, Option<Vec<u8>>)> {
            let mut snapshot = BTreeMap::new();
            for entry in fs::read_dir(root).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                // NTFS directory enumeration can return stale child timestamps
                // until the first handle is opened. Query the entry directly.
                #[cfg(windows)]
                let metadata = {
                    use std::os::windows::fs::OpenOptionsExt;
                    use windows_sys::Win32::Storage::FileSystem::{
                        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
                    };
                    fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(&path)
                        .unwrap()
                        .metadata()
                        .unwrap()
                };
                #[cfg(not(windows))]
                let metadata = fs::symlink_metadata(&path).unwrap();
                let contents = if metadata.is_dir() {
                    snapshot.extend(repository_snapshot(&path));
                    None
                } else {
                    assert!(metadata.is_file());
                    Some(fs::read(&path).unwrap())
                };
                snapshot.insert(path, (metadata.modified().unwrap(), contents));
            }
            snapshot
        }

        #[tokio::test]
        async fn probe_rejects_orphan_packs_and_foreign_repository_payloads() {
            let master = MasterKey::from_bytes([7; 32]);
            for key in [
                "packs/orphan.pack",
                "catalog/commits/staged.enc",
                "objects/foreign",
                "PACKS/orphan.pack",
                "maintenance",
            ] {
                let temp = tempfile::tempdir().unwrap();
                let storage = LocalStorage::new(temp.path());
                let path = temp.path().join(key);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(&path, b"synthetic payload").unwrap();

                let report = probe_repository(&storage, &master, "fixture")
                    .await
                    .unwrap();
                assert_unverified(&report, Failure::MissingCatalogHead);
                assert!(!temp.path().join(catalog_latest_key()).try_exists().unwrap());
                assert_eq!(fs::read(path).unwrap(), b"synthetic payload");
            }
        }

        #[tokio::test]
        async fn probe_accepts_a_genuinely_empty_root_without_verifying_the_key() {
            let temp = tempfile::tempdir().unwrap();
            let storage = LocalStorage::new(temp.path());
            let master = MasterKey::from_bytes([7; 32]);

            let report = probe_repository(&storage, &master, "fixture")
                .await
                .unwrap();
            assert_eq!(report["canList"], true);
            assert_eq!(report["canRead"], false);
            assert_eq!(report["repositoryAccessible"], true);
            assert_eq!(report["repositoryEmpty"], true);
            assert_eq!(report["keyVerified"], false);
            assert_eq!(
                report["evidence"],
                "provider_root_list_and_empty_repository_namespace_inventory"
            );
            assert!(report["error"].is_null());
            assert!(fs::read_dir(temp.path()).unwrap().next().is_none());
        }

        #[tokio::test]
        async fn probe_ignores_unreserved_entries_and_empty_scaffolding() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("repository");
            let storage = LocalStorage::new(&root);
            storage.ensure_root().await.unwrap();
            fs::create_dir_all(root.join("packs-not-reserved/nested")).unwrap();
            fs::write(root.join("packs-not-reserved/nested/file"), b"unrelated").unwrap();
            let before = repository_snapshot(temp.path());
            let master = MasterKey::from_bytes([7; 32]);

            let report = probe_repository(&storage, &master, "fixture")
                .await
                .unwrap();
            assert_eq!(report["repositoryEmpty"], true);
            assert_eq!(report["keyVerified"], false);
            assert_eq!(repository_snapshot(temp.path()), before);
        }

        #[tokio::test]
        async fn probe_never_reports_empty_when_catalog_reads_fail() {
            let temp = tempfile::tempdir().unwrap();
            let storage = LocalStorage::new(temp.path());
            fs::create_dir_all(temp.path().join(catalog_latest_key())).unwrap();
            let before = repository_snapshot(temp.path());
            let master = MasterKey::from_bytes([7; 32]);

            let report = probe_repository(&storage, &master, "fixture")
                .await
                .unwrap();
            assert_unverified(&report, Failure::CatalogTransport);
            assert_eq!(repository_snapshot(temp.path()), before);
        }

        #[cfg(unix)]
        #[tokio::test]
        async fn probe_fails_closed_when_root_inventory_cannot_establish_absence() {
            let temp = tempfile::tempdir().unwrap();
            let storage = LocalStorage::new(temp.path());
            let link = temp.path().join("unverified-entry");
            let target = temp.path().join("missing-target");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let master = MasterKey::from_bytes([7; 32]);

            assert_eq!(
                probe_repository(&storage, &master, "fixture").await,
                Err(Failure::NamespaceInventory(Class::Transport)),
            );
            assert_eq!(fs::read_link(link).unwrap(), target);
        }

        fn assert_unverified(report: &serde_json::Value, failure: Failure) {
            assert_eq!(report["canList"], true);
            assert_eq!(report["canRead"], false);
            assert_eq!(report["repositoryAccessible"], false);
            assert_eq!(report["repositoryEmpty"], false);
            assert_eq!(report["keyVerified"], false);
            assert_eq!(report["evidence"], failure.reason());
            assert_eq!(report["error"], failure.message());
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn catalog_read_failures_use_only_exact_native_categories() {
        for (class, expected) in [
            ("Authentication", Failure::CatalogAccessDenied),
            ("RateLimited", Failure::CatalogRateLimited),
            ("Retryable", Failure::CatalogTemporaryFailure),
            ("Permanent", Failure::CatalogReadFailed),
            ("Unknown", Failure::CatalogReadFailed),
        ] {
            for text in [
                format!("rclone metadata read failed ({class}); provider diagnostics withheld"),
                format!("rclone failed ({class}); private provider output withheld"),
            ] {
                assert_eq!(catalog_failure(StateError::Storage(text.clone())), expected);
                let private = StateError::Storage(format!("{text} token=secret"));
                let failure = catalog_failure(private);
                assert_eq!(failure, Failure::CatalogReadFailed);
                assert!(!format!("{failure}: {failure:?}").contains("secret"));
                assert!(std::error::Error::source(&failure).is_none());
            }
        }
        assert_eq!(
            catalog_failure(StateError::Conflict(
                "temporary R2 storage credentials unavailable or stale".into()
            )),
            Failure::CatalogSessionUnavailable
        );
        assert_eq!(
            catalog_failure(StateError::Integrity(
                "decrypt/authenticate failed secret".into()
            )),
            Failure::CatalogInvalid
        );
        assert_eq!(
            catalog_failure(StateError::Message("decrypt/authenticate failed".into())),
            Failure::CatalogVerification
        );
    }

    #[test]
    fn negative_evidence_round_trips_without_accepting_private_context() {
        for failure in Failure::NEGATIVE_EVIDENCE {
            assert_eq!(Failure::from_negative_evidence(failure.reason()), failure);
            assert_eq!(
                Failure::approved_message(failure.message()),
                Some(failure.message())
            );
            assert_eq!(
                Failure::from_negative_evidence(&format!("{} secret", failure.reason())),
                Failure::ReportedUnverified
            );
            assert!(Failure::approved_message(&format!("{} secret", failure.message())).is_none());
        }
    }

    #[test]
    fn probe_failure_stages_reasons_and_activity_allowlist_are_fixed() {
        let cases = [
            (
                Failure::FastStoreSignIn,
                "faststore_authorization",
                "faststore_sign_in_unavailable",
            ),
            (
                Failure::FastStoreTemporaryAccess,
                "faststore_authorization",
                "faststore_temporary_access_failed",
            ),
            (
                Failure::FastStoreEnrolledKey,
                "faststore_authorization",
                "faststore_enrolled_key_unavailable",
            ),
            (
                Failure::FastStoreTransferUnavailable,
                "transport_setup",
                "faststore_transfer_unavailable",
            ),
            (
                Failure::VaultAccess,
                "vault_access",
                "private_provider_access_failed",
            ),
            (
                Failure::TransportSetup,
                "transport_setup",
                "native_transport_setup_failed",
            ),
            (
                Failure::RetainedCredentialInventory,
                "credential_recovery",
                "retained_session_inventory_failed",
            ),
            (
                Failure::RetainedCredentialRecovery,
                "credential_recovery",
                "retained_session_recovery_failed",
            ),
            (
                Failure::RootListing(Class::Authentication),
                "root_listing",
                "authentication",
            ),
            (
                Failure::CatalogHead(Class::NotFound),
                "catalog_head",
                "not_found",
            ),
            (
                Failure::NamespaceInventory(Class::RateLimited),
                "namespace_inventory",
                "rate_limited",
            ),
            (
                Failure::MissingCatalogHead,
                "catalog_head",
                "missing_catalog_head_with_existing_repository_objects",
            ),
            (
                Failure::CatalogVerification,
                "catalog_verification",
                "catalog_authentication_or_read_failed",
            ),
            (
                Failure::TransportFinalization,
                "transport_finalization",
                "native_transport_finalization_failed",
            ),
            (
                Failure::PersistHealth,
                "persist_health",
                "verified_health_persistence_failed",
            ),
            (
                Failure::ReportedUnverified,
                "probe_report",
                "reported_unverified",
            ),
        ];
        for (failure, stage, reason) in cases {
            assert_eq!(failure.stage(), stage);
            assert_eq!(failure.reason(), reason);
            let serialized = failure.to_string();
            assert_eq!(
                Failure::approved_message(&serialized),
                Some(failure.message())
            );
            assert!(Failure::approved_message(&format!("{serialized} token=secret")).is_none());
            assert!(Failure::approved_message(&format!(" {serialized}")).is_none());
            assert!(Failure::approved_message(&format!("{serialized}\n")).is_none());
        }
        for class in Class::ALL {
            for failure in [
                Failure::RootListing(class),
                Failure::CatalogHead(class),
                Failure::NamespaceInventory(class),
            ] {
                assert_eq!(
                    Failure::approved_message(failure.message()),
                    Some(failure.message())
                );
            }
        }
        assert!(Failure::approved_message("").is_none());
        assert!(Failure::approved_message(
            "storage: rclone failed (Authentication); private provider output withheld"
        )
        .is_none());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn probe_classifies_only_exact_native_storage_text_or_typed_variants() {
        for (source, class) in [
            ("Authentication", Class::Authentication),
            ("RateLimited", Class::RateLimited),
            ("Retryable", Class::Retryable),
            ("NotFound", Class::NotFound),
            ("ImmutableConflict", Class::ImmutableConflict),
            ("Permanent", Class::Permanent),
        ] {
            let text = format!("rclone failed ({source}); private provider output withheld");
            assert_eq!(
                Class::from_state_error(StateError::Storage(text.clone())),
                class
            );
            assert_eq!(
                root_listing_failure(&format!("storage: {text}")),
                Failure::RootListing(class)
            );
            assert_eq!(
                Class::from_state_error(StateError::Message(text.clone())),
                Class::Unknown
            );
            assert_eq!(
                Class::from_state_error(StateError::Storage(format!("{text} token=secret"))),
                Class::Unknown
            );
            assert_eq!(
                root_listing_failure(&format!("storage: {text}\n")),
                Failure::RootListing(Class::Unknown)
            );
        }
        let private = "https://example.invalid/private-root?token=secret";
        assert_eq!(
            Class::from_state_error(StateError::Conflict(private.into())),
            Class::Conflict
        );
        assert_eq!(
            Class::from_state_error(StateError::Integrity(private.into())),
            Class::InvalidResponse
        );
        assert_eq!(
            Class::from_state_error(StateError::NotFound(private.into())),
            Class::NotFound
        );
        assert_eq!(
            Class::from_state_error(StateError::Io(std::io::Error::other(private))),
            Class::Transport
        );
        let failure = root_listing_failure(&format!(
            "storage: rclone failed (Authentication): {private}"
        ));
        assert_eq!(failure, Failure::RootListing(Class::Unknown));
        assert!(!format!("{failure}: {failure:?}").contains(private));
        assert!(std::error::Error::source(&failure).is_none());
    }
}
