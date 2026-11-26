// SPDX-License-Identifier: GPL-3.0-only
//! Guarded native Drive verification and root creation, not repository initialization.

use std::fmt;

/// Fixed diagnostics for the folder action. Probe and credential-finalization
/// failures remain `ProviderProbeFailure`; neither type retains private output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderRootCreationFailure {
    InvalidScope,
    AuthorityChanged,

    Mkdir,
    UnsupportedPlatform,
}

impl ProviderRootCreationFailure {
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidScope => {
                "Creating a folder requires a native Google Drive profile with a writable configured folder."
            }
            Self::AuthorityChanged => "Native authorization to create the Drive folder changed.",

            Self::Mkdir => "QuickSave could not confirm creation of the configured Google Drive folder. Verify provider access before trying again.",
            Self::UnsupportedPlatform => "Native Google Drive folder creation is unsupported on this platform.",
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
    use crate::{ProviderProbeClass, ProviderProbeFailure as Probe};
    use anyhow::{ensure, Result};
    use quicksave_state::{ProviderAccess, WorkspaceStore};
    use serde_json::Value;
    use std::future::Future;

    pub(crate) fn authorize_scope(
        workspace: Option<&WorkspaceStore>,
        access: &ProviderAccess,
        guard: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let workspace = workspace.ok_or(Creation::InvalidScope)?;
        check_authority(guard)?;
        let named_folder = |path: &str| {
            !path
                .trim_matches(|c: char| c == '/' || c.is_whitespace())
                .is_empty()
        };
        ensure!(
            !access.read_only
                && access.session["provider"] == "google_drive"
                && access.session["backend_type"] == "drive"
                && access.session["root"].as_str().is_some_and(named_folder),
            Creation::InvalidScope
        );
        // No connected-status requirement here: the missing root prevents the
        // normal read-only health check from establishing that status. The
        // credential lifecycle rebinds the actual session to the native vault.
        let document = workspace.document().map_err(|_| Probe::VaultAccess)?;
        ensure!(
            document.providers.iter().any(|record| {
                record.id == access.provider_id
                    && record.kind == "google_drive"
                    && record.origin == "quicksave"
                    && record.status != "disconnected"
                    && !record.read_only
                    && record.prefix.as_deref().is_some_and(named_folder)
                    && access.session["native_authority_revision"].as_u64()
                        == Some(record.authority_revision)
            }),
            Creation::InvalidScope
        );
        Ok(())
    }

    pub(crate) fn check_authority(check: &dyn Fn() -> Result<()>) -> Result<()> {
        check().map_err(|_| Creation::AuthorityChanged.into())
    }

    pub(crate) async fn create_missing_root<ProbeFuture, MkdirFuture>(
        check: &(dyn Fn() -> Result<()> + Sync),
        probe: impl Fn() -> ProbeFuture,
        mkdir: impl FnOnce() -> MkdirFuture,
    ) -> Result<Value>
    where
        ProbeFuture: Future<Output = Result<Value, Probe>>,
        MkdirFuture: Future<Output = noland_state_core::Result<()>>,
    {
        check_authority(check)?;
        match probe().await {
            Err(Probe::RootListing(ProviderProbeClass::NotFound)) => {}
            Err(failure) => return Err(failure.into()),
            Ok(report) => return verified_report(report),
        }
        check_authority(check)?;
        let created = mkdir().await;
        check_authority(check)?;
        created.map_err(|_| Creation::Mkdir)?;
        verified_report(probe().await?)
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
pub(crate) use supported::{authorize_scope, check_authority, create_missing_root};

#[cfg(all(test, any(unix, windows)))]
#[path = "drive_folder_tests.rs"]
mod tests;
