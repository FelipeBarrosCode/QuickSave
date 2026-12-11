// SPDX-License-Identifier: GPL-3.0-only
//! Exact native destination setup, not repository initialization or write verification.

use std::fmt;

/// Fixed public diagnostics; this type never retains rclone/provider output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderRootCreationFailure {
    InvalidScope,
    AuthorityChanged,
    Mkdir,
    RegionRequired,
    ProjectNumberRequired,
    UnsupportedCreation,
    UnsupportedPlatform,
}

impl ProviderRootCreationFailure {
    pub fn reason(self) -> &'static str {
        match self {
            Self::InvalidScope => "invalid_provider_setup_scope",
            Self::AuthorityChanged => "authority_changed",
            Self::Mkdir => "destination_creation_unconfirmed",
            Self::RegionRequired => "setup_region_required",
            Self::ProjectNumberRequired => "setup_project_number_required",
            Self::UnsupportedCreation => "destination_creation_unsupported",
            Self::UnsupportedPlatform => "unsupported_platform",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidScope => "Destination setup requires a writable QuickSave profile with an exact provider destination.",
            Self::AuthorityChanged => "Native authorization to prepare this provider destination changed.",
            Self::Mkdir => "QuickSave could not confirm creation of the configured destination. Verify the destination and creation permissions before trying again.",
            Self::RegionRequired => "Creating this bucket requires an explicitly configured provider region. Set it and approve the connection again, or use an existing bucket.",
            Self::ProjectNumberRequired => "Creating a Google Cloud Storage bucket requires the approved Google Cloud project number. Set it and approve the connection again, or use an existing bucket.",
            Self::UnsupportedCreation => "QuickSave cannot safely create this destination with the configured backend. Create it with the provider, then verify it in QuickSave.",
            Self::UnsupportedPlatform => "Native provider destination setup is unsupported on this platform.",
        }
    }
}

impl fmt::Display for ProviderRootCreationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for ProviderRootCreationFailure {}

#[cfg(any(unix, windows))]
mod supported {
    use super::ProviderRootCreationFailure as Creation;
    use crate::{ProviderProbeClass as Class, ProviderProbeFailure as Probe};
    use anyhow::{ensure, Result};
    use noland_rclone_adapter::ProviderKind;
    use noland_storage::{
        DestinationSetupError as Setup, DestinationSetupOptions, RemoteErrorClass,
    };
    use quicksave_state::{ProviderAccess, WorkspaceStore};
    use serde_json::Value;
    use std::future::Future;

    pub(crate) struct ApprovedSetupFields {
        region: Option<String>,
        project_number: Option<String>,
    }

    impl ApprovedSetupFields {
        pub(crate) fn options(&self) -> DestinationSetupOptions<'_> {
            DestinationSetupOptions {
                region: self.region.as_deref(),
                gcs_project_number: self.project_number.as_deref(),
            }
        }
    }

    pub(crate) fn authorize_scope(
        workspace: Option<&WorkspaceStore>,
        access: &ProviderAccess,
        guard: &dyn Fn() -> Result<()>,
    ) -> Result<ApprovedSetupFields> {
        let workspace = workspace.ok_or(Creation::InvalidScope)?;
        check_authority(guard)?;
        let kind = access.session["provider"]
            .as_str()
            .and_then(ProviderKind::parse)
            .ok_or(Creation::InvalidScope)?;
        let named = |path: &str| {
            !path
                .trim_matches(|c: char| c == '/' || c.is_whitespace())
                .is_empty()
        };
        ensure!(
            !access.read_only
                && kind != ProviderKind::Local
                && access.session["backend_type"] == kind.backend_type()
                && access.session["root"].as_str().is_some_and(named),
            Creation::InvalidScope
        );
        // The credential lifecycle also compares the exact current native-vault
        // scope against access before constructing any rclone session.
        let document = workspace.document().map_err(|_| Probe::VaultAccess)?;
        let record = document
            .providers
            .iter()
            .find(|record| {
                record.id == access.provider_id
                    && record.kind == kind.as_str()
                    && record.origin == "quicksave"
                    && record.source_profile_id.is_none()
                    && record.status != "disconnected"
                    && !record.read_only
                    && access.session["native_authority_revision"].as_u64()
                        == Some(record.authority_revision)
            })
            .ok_or(Creation::InvalidScope)?;
        if kind.uses_bucket_root() {
            let bucket = record
                .bucket
                .as_deref()
                .filter(|bucket| named(bucket))
                .ok_or(Creation::InvalidScope)?;
            ensure!(
                access.session["root"]
                    .as_str()
                    .and_then(|root| root.split('/').next())
                    == Some(bucket),
                Creation::InvalidScope
            );
        }
        Ok(ApprovedSetupFields {
            region: record.public_scope.get("region").cloned(),
            project_number: record.public_scope.get("project_number").cloned(),
        })
    }

    pub(crate) fn check_authority(check: &dyn Fn() -> Result<()>) -> Result<()> {
        check().map_err(|_| Creation::AuthorityChanged.into())
    }

    pub(crate) async fn prepare_setup<EnsureFuture, ProbeFuture, SetupFuture>(
        check: &(dyn Fn() -> Result<()> + Sync),
        ensure_destination: impl FnOnce() -> EnsureFuture,
        probe: impl Fn() -> ProbeFuture,
        empty_setup: impl FnOnce() -> SetupFuture,
    ) -> Result<Value>
    where
        EnsureFuture: Future<Output = Result<(), Setup>>,
        ProbeFuture: Future<Output = Result<Value, Probe>>,
        SetupFuture: Future<Output = Result<bool, Setup>>,
    {
        check_authority(check)?;
        let destination = ensure_destination().await;
        check_authority(check)?;
        destination.map_err(setup_error)?;
        let report = probe().await;
        check_authority(check)?;
        let report = verified_report(report?)?;
        if report["repositoryEmpty"] != true {
            return Ok(report);
        }
        let setup = empty_setup().await;
        check_authority(check)?;
        if setup.map_err(setup_error)? {
            let report = probe().await;
            check_authority(check)?;
            return verified_report(report?);
        }
        Ok(report)
    }

    fn setup_error(error: Setup) -> anyhow::Error {
        match error {
            Setup::InvalidScope => Creation::InvalidScope.into(),
            Setup::Revoked => Creation::AuthorityChanged.into(),
            Setup::Mkdir => Creation::Mkdir.into(),
            Setup::RegionRequired => Creation::RegionRequired.into(),
            Setup::ProjectNumberRequired => Creation::ProjectNumberRequired.into(),
            Setup::UnsupportedCreation => Creation::UnsupportedCreation.into(),
            Setup::Nonempty => Probe::MissingCatalogHead.into(),
            Setup::Unverified => Probe::ReportedUnverified.into(),
            Setup::Listing(class) => Probe::RootListing(match class {
                RemoteErrorClass::Authentication => Class::Authentication,
                RemoteErrorClass::RateLimited => Class::RateLimited,
                RemoteErrorClass::Retryable => Class::Retryable,
                RemoteErrorClass::NotFound => Class::NotFound,
                RemoteErrorClass::ImmutableConflict => Class::ImmutableConflict,
                RemoteErrorClass::Permanent => Class::Permanent,
            })
            .into(),
        }
    }

    fn verified_report(report: Value) -> Result<Value> {
        let verified = report["canList"] == true
            && report["repositoryAccessible"] == true
            && report["error"].is_null()
            && match report["repositoryEmpty"].as_bool() {
                Some(true) => report["canRead"] == false && report["keyVerified"] == false,
                Some(false) => report["canRead"] == true && report["keyVerified"] == true,
                None => false,
            };
        ensure!(
            verified,
            match report["evidence"].as_str() {
                Some("missing_catalog_head_with_existing_repository_objects") =>
                    Probe::MissingCatalogHead,
                Some("catalog_authentication_or_read_failed") => Probe::CatalogVerification,
                _ => Probe::ReportedUnverified,
            }
        );
        Ok(report)
    }
}

#[cfg(any(unix, windows))]
pub(crate) use supported::{authorize_scope, check_authority, prepare_setup};

#[cfg(all(test, any(unix, windows)))]
#[path = "drive_folder_tests.rs"]
mod tests;
