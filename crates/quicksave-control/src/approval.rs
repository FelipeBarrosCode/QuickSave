// SPDX-License-Identifier: GPL-3.0-only
//! Shared native-dialog limits and IPC operation identifiers.

use std::time::Duration;
use uuid::Uuid;

pub const MAX_APPROVALS: usize = 32;
pub const APPROVAL_TTL: Duration = Duration::from_secs(10 * 60);

pub fn validate_uuid(value: &str, label: &str) -> Result<Uuid, String> {
    let id = Uuid::parse_str(value).map_err(|_| format!("{label} must be a UUID"))?;
    if id.is_nil() || id.hyphenated().to_string() != value {
        return Err(format!(
            "{label} must be a nonzero, lowercase hyphenated UUID"
        ));
    }
    Ok(id)
}
