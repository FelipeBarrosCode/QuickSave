// SPDX-License-Identifier: GPL-3.0-only
//! Native FastStore staging. See PROVENANCE.md for No Land sources and adaptations.
//! These calls block, including when called from an async runtime. Use a blocking
//! worker for UI or executor responsiveness. Never send a Grant to the webview.
#![forbid(unsafe_code)]

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Instant, SystemTime};
use zeroize::Zeroizing;
pub(crate) const ISSUER: &str = "https://quicksave-api-staging.no-land.net/auth";
const MAX_SAFE: u64 = 9_007_199_254_740_991;
mod freshness;

/// Selected once before desktop workers start; never accept a caller-supplied path or service.
#[derive(Debug)]
pub struct MacStagingProfile {
    pub directory: String,
    pub workspace_service: String,
    pub faststore_service: String,
}

static MAC_STAGING: std::sync::OnceLock<MacStagingProfile> = std::sync::OnceLock::new();

pub fn mac_staging_profile() -> Option<&'static MacStagingProfile> {
    MAC_STAGING.get()
}

#[cfg(all(target_os = "macos", debug_assertions, feature = "staging"))]
impl MacStagingProfile {
    fn new() -> Self {
        let id = uuid::Uuid::new_v4();
        Self {
            directory: format!("QuickSave FastStore Staging {id}"),
            workspace_service: format!("quicksave.desktop-secrets.staging-mac.v1.{id}"),
            faststore_service: format!("quicksave.faststore.staging.mac.{id}"),
        }
    }

    fn persistent() -> Self {
        Self {directory:"QuickSave FastStore Staging Persistent".into(),workspace_service:"quicksave.desktop-secrets.staging-mac.persistent.v1".into(),faststore_service:"quicksave.faststore.staging.mac.persistent.v1".into()}
    }
    pub fn install() -> Result<()> {
        ensure!(
            std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_none()
                && std::env::var_os("QUICKSAVE_DEV_FRESH_MAC_WORKSPACE").is_none(),
            "FastStore staging cannot be combined with isolated or Local workspaces"
        );
        MAC_STAGING
            .set(match std::env::var_os("QUICKSAVE_DEV_MAC_FASTSTORE_STAGING").as_deref() {
                Some(v) if v=="persistent"=>Self::persistent(),
                Some(v) if v=="1"=>Self::new(),
                _=>anyhow::bail!("Explicit staging profile required"),
            })
            .map_err(|_| anyhow::anyhow!("Staging profile already selected"))
    }
}

#[cfg(all(test, target_os = "macos", debug_assertions, feature = "staging"))]
#[test]
fn mac_staging_names_are_fresh_and_disjoint() {
    let a = MacStagingProfile::new();
    let b = MacStagingProfile::new();
    let persistent=MacStagingProfile::persistent();
    assert_eq!(persistent.directory,MacStagingProfile::persistent().directory);
    assert_ne!(persistent.directory,a.directory);
    assert_ne!(persistent.workspace_service,a.workspace_service);
    assert_ne!(persistent.faststore_service,a.faststore_service);
    assert_ne!(a.directory, b.directory);
    assert_ne!(a.workspace_service, b.workspace_service);
    assert_ne!(a.faststore_service, b.faststore_service);
    assert_ne!(a.workspace_service, a.faststore_service);
    assert_ne!(a.faststore_service, "quicksave.faststore.staging");
    assert!(a.directory.starts_with("QuickSave FastStore Staging "));
    assert!(a
        .workspace_service
        .starts_with("quicksave.desktop-secrets.staging-mac.v1."));
}

/// Only the failed phase crosses the native account boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantFailure {
    SignIn,
    EnrolledKey,
    TemporaryAccess,
}

impl std::fmt::Display for GrantFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SignIn => "FastStore sign-in could not be restored. Sign in again with the same account.",
            Self::EnrolledKey => "FastStore requires a matching enrolled repository key on this device.",
            Self::TemporaryAccess => "FastStore temporary repository access is unavailable. Check your connection and try again.",
        })
    }
}
impl std::error::Error for GrantFailure {}

/// Non-secret configuration. `account_id` is the FastStore user, not the R2 tenant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    pub account_id: String,
    pub device_id: String,
    pub bucket: String,
    pub bucket_id: String,
    pub generation: u64,
    pub configuration_version: u64,
    pub capabilities: Capabilities,
    pub endpoint: String,
}

impl Binding {
    /// Structural validation is also available when sign-in is disabled.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_id(&self.device_id),
            "Invalid FastStore device binding"
        );
        ensure!(
            valid_id(&self.account_id)
                && valid_id(&self.bucket_id)
                && (1..=MAX_SAFE).contains(&self.generation)
                && (1..=MAX_SAFE).contains(&self.configuration_version)
                && valid_bucket(&self.bucket)
                && valid_r2_endpoint(&self.endpoint),
            "Invalid managed FastStore repository"
        );
        Ok(())
    }
    pub fn master_slot(&self) -> String {
        let mut digest = Sha256::new();
        digest.update(b"quicksave:managed-local-master:v1\0");
        for part in [ISSUER, &self.account_id, &self.bucket_id] {
            digest.update((part.len() as u32).to_be_bytes());
            digest.update(part.as_bytes());
        }
        digest.update(self.generation.to_be_bytes());
        hex::encode(digest.finalize())
    }
    pub fn conditional_execution(&self, profile: &str) -> bool {
        cfg!(all(
            target_os = "macos",
            debug_assertions,
            feature = "staging"
        )) && self.capabilities.multipart
            && self.capabilities.cleanup
            && self.validate().is_ok()
            && self.profile_id() == profile
    }
    pub fn profile_id(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(self.master_slot());
        hash.update(self.configuration_version.to_be_bytes());
        hash.update(self.endpoint.as_bytes());
        hash.update(self.bucket.as_bytes());
        format!("faststore-{:x}", hash.finalize())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub multipart: bool,
    pub range_get: bool,
    pub cleanup: bool,
    pub conditional_writes: bool,
}

fn valid_id(value: &str) -> bool {
    value.len() <= 128
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub(crate) fn valid_r2_endpoint(endpoint: &str) -> bool {
    endpoint
        .strip_prefix("https://")
        .and_then(|host| host.strip_suffix(".r2.cloudflarestorage.com"))
        .is_some_and(|account| is_lower_hex(account, 32))
}

pub(crate) fn valid_bucket(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (3..=63).contains(&bytes.len())
        && alnum(bytes[0])
        && alnum(bytes[bytes.len() - 1])
        && bytes.iter().all(|&b| alnum(b) || b == b'-')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Operation {
    Get,
    Head,
    List,
    Put,
    CreateMultipart,
    UploadPart,
    CompleteMultipart,
    ListParts,
    AbortMultipart,
    Delete,
}

#[must_use]
pub struct Grant {
    session: std::sync::Weak<()>,
    binding: Binding,
    operations: Vec<Operation>,
    credentials: Credentials,
    freshness: freshness::Freshness,
}
struct Credentials {
    access_key_id: Zeroizing<String>,
    secret_access_key: Zeroizing<String>,
    session_token: Zeroizing<String>,
}
pub struct SignerInput<'a> {
    pub endpoint: &'a str,
    pub bucket: &'a str,
    pub region: &'static str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: &'a str,
    pub remaining: std::time::Duration,
}
impl Grant {
    /// Trusted in-process signer only. Never persist or forward signer inputs.
    pub fn with_credentials<T>(
        &self,
        binding: &Binding,
        op: Operation,
        sign: impl FnOnce(SignerInput<'_>) -> T,
    ) -> Result<T> {
        ensure!(
            &self.binding == binding && self.operations.contains(&op),
            GrantFailure::TemporaryAccess
        );
        ensure!(self.session.strong_count() != 0, GrantFailure::SignIn);
        let remaining = self
            .freshness
            .remaining(SystemTime::now(), Instant::now())?;
        Ok(sign(SignerInput {
            endpoint: &self.binding.endpoint,
            bucket: &self.binding.bucket,
            region: "auto",
            access_key_id: &self.credentials.access_key_id,
            secret_access_key: &self.credentials.secret_access_key,
            session_token: &self.credentials.session_token,
            remaining,
        }))
    }
}

#[cfg(any(
    test,
    all(
        debug_assertions,
        feature = "staging",
        any(target_os = "macos", target_os = "windows", target_os = "linux")
    )
))]
mod protocol;

#[cfg(all(
    debug_assertions,
    feature = "staging",
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]
mod native;

#[cfg(not(all(
    debug_assertions,
    feature = "staging",
    any(target_os = "macos", target_os = "windows", target_os = "linux")
)))]
mod native {
    use super::*;
    const DISABLED: &str = "FastStore requires a staging-enabled debug desktop build.";
    pub const fn available() -> bool {
        false
    }
    pub fn connect(
        _expected_profile: Option<String>,
        _open: impl FnOnce(&str) -> Result<()> + Send + 'static,
    ) -> Result<Binding> {
        anyhow::bail!(DISABLED)
    }
    pub fn grant(
        _binding: &Binding,
        _operations: &[Operation],
        _expected: Option<&[u8; 32]>,
    ) -> Result<(Grant, Zeroizing<[u8; 32]>)> {
        anyhow::bail!(DISABLED)
    }
    pub fn disconnect() -> Result<()> {
        anyhow::bail!(DISABLED)
    }

    #[test]
    fn disabled_build_never_opens_browser_or_reports_success() {
        assert!(connect(None, |_| panic!("browser opened")).is_err());
        assert!(disconnect().is_err());
    }
}

#[cfg(all(target_os = "macos", feature = "staging", debug_assertions))]
pub use native::{
    begin_key_setup, execution_available, KeySetup, ReadLease,
};

pub use native::{available, connect, disconnect, grant};

#[cfg(test)]
static_assertions::assert_not_impl_any!(Grant: std::fmt::Debug, Clone, Serialize, serde::de::DeserializeOwned);
