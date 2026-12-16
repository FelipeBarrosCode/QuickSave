// SPDX-License-Identifier: GPL-3.0-only
//! Native FastStore staging. See PROVENANCE.md for No Land sources and adaptations.
//! These calls block, including when called from an async runtime. Use a blocking
//! worker for UI or executor responsiveness. Never send a Grant to the webview.
#![forbid(unsafe_code)]

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::ZeroizeOnDrop;

/// Only the failed phase crosses the native account boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantFailure {
    SignIn,
    TemporaryAccess,
}

impl std::fmt::Display for GrantFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SignIn => "FastStore sign-in could not be restored. Sign in again with the same account.",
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
    pub prefix: String,
    pub endpoint: String,
}

impl Binding {
    /// Structural validation is also available when sign-in is disabled.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_id(&self.device_id),
            "Invalid FastStore device binding"
        );
        validate_repository(&self.account_id, &self.bucket, &self.prefix, &self.endpoint)
    }

    pub fn profile_id(&self) -> String {
        format!(
            "faststore-{}",
            hex::encode(Sha256::digest(self.account_id.as_bytes()))
        )
    }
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

fn validate_repository(account: &str, bucket: &str, prefix: &str, endpoint: &str) -> Result<()> {
    let tenant = endpoint
        .strip_prefix("https://")
        .and_then(|host| host.strip_suffix(".r2.cloudflarestorage.com"))
        .filter(|id| {
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
    ensure!(
        valid_id(account)
            && bucket == "faststore-staging-transfers"
            && prefix
                == format!(
                    "repositories/{}/v1",
                    hex::encode(Sha256::digest(account.as_bytes()))
                )
            && tenant.is_some(),
        "FastStore repository identity did not match this account."
    );
    Ok(())
}

/// Short-lived native R2 credentials. `expires_at` is in Unix seconds.
#[derive(ZeroizeOnDrop)]
pub struct Grant {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expires_at: i64,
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
    pub fn grant(_binding: &Binding, _read_only: bool) -> Result<Grant> {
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

pub use native::{available, connect, disconnect, grant};

#[cfg(test)]
static_assertions::assert_not_impl_any!(Grant: std::fmt::Debug, Clone, Serialize, serde::de::DeserializeOwned);
