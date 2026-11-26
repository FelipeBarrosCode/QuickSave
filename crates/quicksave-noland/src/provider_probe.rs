// SPDX-License-Identifier: GPL-3.0-only
use std::fmt;

#[cfg(any(unix, windows))]
use noland_state_core::StateError;
#[cfg(any(unix, windows))]
use noland_storage::{RemoteKey, SharedStorageProvider};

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
                "The provider rejected authentication or access to its root listing."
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
        // Match the full native-withheld strings only. Never classify raw stderr.
        match text {
            "rclone failed (Authentication); private provider output withheld" => {
                Self::Authentication
            }
            "rclone failed (RateLimited); private provider output withheld" => Self::RateLimited,
            "rclone failed (Retryable); private provider output withheld" => Self::Retryable,
            "rclone failed (NotFound); private provider output withheld" => Self::NotFound,
            "rclone failed (ImmutableConflict); private provider output withheld" => {
                Self::ImmutableConflict
            }
            "rclone failed (Permanent); private provider output withheld" => Self::Permanent,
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
    TransportSetup,
    RootListing(ProviderProbeClass),
    CatalogHead(ProviderProbeClass),
    NamespaceInventory(ProviderProbeClass),
    MissingCatalogHead,
    CatalogVerification,
    TransportFinalization,
    PersistHealth,
    ReportedUnverified,
}

impl ProviderProbeFailure {
    pub fn stage(&self) -> &'static str {
        match self {
            Self::VaultAccess => "vault_access",
            Self::TransportSetup => "transport_setup",
            Self::RootListing(_) => "root_listing",
            Self::CatalogHead(_) | Self::MissingCatalogHead => "catalog_head",
            Self::NamespaceInventory(_) => "namespace_inventory",
            Self::CatalogVerification => "catalog_verification",
            Self::TransportFinalization => "transport_finalization",
            Self::PersistHealth => "persist_health",
            Self::ReportedUnverified => "probe_report",
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            Self::VaultAccess => "private_provider_access_failed",
            Self::TransportSetup => "native_transport_setup_failed",
            Self::RootListing(class)
            | Self::CatalogHead(class)
            | Self::NamespaceInventory(class) => class.reason(),
            Self::MissingCatalogHead => "missing_catalog_head_with_existing_repository_objects",
            Self::CatalogVerification => "catalog_authentication_or_read_failed",
            Self::TransportFinalization => "native_transport_finalization_failed",
            Self::PersistHealth => "verified_health_persistence_failed",
            Self::ReportedUnverified => "reported_unverified",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::VaultAccess => {
                "QuickSave could not load the saved provider access from the native vault."
            }
            Self::TransportSetup => {
                "QuickSave could not prepare the native transport for provider verification."
            }
            Self::RootListing(class) => class.listing_message(),
            Self::CatalogHead(_) => "QuickSave could not check for the repository catalog head.",
            Self::NamespaceInventory(_) => {
                "QuickSave could not verify that the repository namespace is empty."
            }
            Self::MissingCatalogHead => {
                "Existing repository objects lack a verifiable catalog head; recovery is required."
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
            Self::TransportSetup,
            Self::MissingCatalogHead,
            Self::CatalogVerification,
            Self::TransportFinalization,
            Self::PersistHealth,
            Self::ReportedUnverified,
        ]
        .into_iter()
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
    let head = provider
        .stat(&RemoteKey::new(noland_state_core::catalog_latest_key()))
        .await
        .map_err(|error| Failure::CatalogHead(ProviderProbeClass::from_state_error(error)))?;
    if head.is_none() {
        // An absent head is not proof of an empty repository.
        for prefix in [
            "catalog",
            "bundles",
            "packs",
            "checkpoints",
            "instances",
            "maintenance",
            "deletions",
        ] {
            let entries = provider
                .list_prefix(&RemoteKey::new(prefix))
                .await
                .map_err(|error| {
                    Failure::NamespaceInventory(ProviderProbeClass::from_state_error(error))
                })?;
            if entries.iter().any(|entry| !entry.is_prefix) {
                return Ok(json!({
                    "providerId":provider_id,"canList":true,"canRead":false,
                    "repositoryAccessible":false,"repositoryEmpty":false,"keyVerified":false,
                    "observedAt":observed,"evidence":Failure::MissingCatalogHead.reason(),
                    "error":Failure::MissingCatalogHead.message(),
                }));
            }
        }
        return Ok(json!({
            "providerId":provider_id,"canList":true,"canRead":false,
            "repositoryAccessible":true,"repositoryEmpty":true,"keyVerified":false,
            "observedAt":observed,"evidence":"provider_root_list_and_empty_repository_namespace_inventory",
            "error":null,
        }));
    }

    let verified = match noland_storage::load_catalog(provider, master).await {
        Ok(catalog)
            if catalog.heads.is_empty()
                && catalog.apps.is_empty()
                && catalog.instances.is_empty() =>
        {
            // If LATEST vanished after stat, the loader can return a synthetic
            // empty document. Require a committed revision before reporting it
            // as an authenticated catalog, even if it has no visible contents.
            let marker = RemoteKey::new(format!(
                "catalog/commits/{}.{}",
                catalog.catalog_commit_id,
                noland_state_core::COMMITTED_MARKER
            ));
            matches!(provider.stat(&marker).await, Ok(Some(_)))
        }
        Ok(_) => true,
        Err(_) => false,
    };
    Ok(json!({
        "providerId":provider_id,"canList":true,"canRead":verified,
        "repositoryAccessible":verified,"repositoryEmpty":false,"keyVerified":verified,
        "observedAt":observed,
        "evidence":if verified {"authenticated_live_catalog"} else {Failure::CatalogVerification.reason()},
        "error":if verified {None} else {Some(Failure::CatalogVerification.message())},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProviderProbeClass as Class;
    use ProviderProbeFailure as Failure;

    #[test]
    fn probe_failure_stages_reasons_and_activity_allowlist_are_fixed() {
        let cases = [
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
