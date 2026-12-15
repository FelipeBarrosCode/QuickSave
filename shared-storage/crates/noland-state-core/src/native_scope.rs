// SPDX-License-Identifier: GPL-3.0-only
//! Native approval namespace and observation policy. These rules identify a storage scope;
//! they never replace the caller's signed grants or pinned filesystem roots.
//! Manual-key parsing moved unchanged from quicksave-tracking/src/model.rs.

/// No Land docker_upload/tracking.rs, Watch::event. Descriptor loss takes
/// precedence over path filtering; subtree loss applies only inside scope.
#[cfg(target_os = "linux")]
pub const WATCH_LOST: u32 = libc::IN_Q_OVERFLOW
    | libc::IN_IGNORED
    | libc::IN_UNMOUNT
    | libc::IN_MOVE_SELF
    | libc::IN_DELETE_SELF;

#[cfg(target_os = "linux")]
pub fn subtree_changed(mask: u32) -> bool {
    mask & libc::IN_ISDIR != 0
        && mask & (libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM | libc::IN_DELETE) != 0
}

/// Capture::reusable_hash path exclusions, with case-insensitive desktop
/// extensions. This is only an exclusion rule, never proof of continuity.
pub fn reusable_installation_path(role: &str, relative: &str) -> bool {
    role == "installation"
        && !relative.split('/').any(|part| {
            let lower = part.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "save" | "saves" | "saved" | "savegames" | "config" | ".config"
            ) || lower.ends_with(".sav")
        })
}

pub fn is_manual_source_key(key: &str) -> bool {
    let Some(suffix) = key.strip_prefix("quicksave.manual.") else {
        return false;
    };
    let lowercase_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    match suffix.len() {
        64 => suffix.bytes().all(lowercase_hex),
        36 => suffix.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                lowercase_hex(byte)
            }
        }),
        _ => false,
    }
}

/// A manually approved source owns its own namespace, not an inferred app head.
/// Canonical app identities retain their original, separate installation ID.
pub fn native_source_identity_matches(
    storage_key: &str,
    instance: &str,
    source_identity: &serde_json::Value,
) -> bool {
    if source_identity.is_null() {
        storage_key == instance && is_manual_source_key(instance)
    } else {
        source_identity["app_id"].as_str() == Some(storage_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn manual_namespaces_cannot_be_rebound_to_application_heads() {
        let manual = "quicksave.manual.1e1051d9-7681-4d0d-b0a9-af76a20bc887";
        assert!(native_source_identity_matches(manual, manual, &json!(null)));
        assert!(!native_source_identity_matches(
            "steam:480",
            manual,
            &json!(null)
        ));
        assert!(!native_source_identity_matches(
            "steam:480",
            "steam:480",
            &json!(null)
        ));
        assert!(!native_source_identity_matches(manual, manual, &json!({})));
        assert!(native_source_identity_matches(
            "steam:480",
            "native-installation",
            &json!({"app_id":"steam:480"})
        ));
        assert!(!is_manual_source_key("quicksave.manual.../escape"));
    }
}
