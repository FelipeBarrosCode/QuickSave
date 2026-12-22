// SPDX-License-Identifier: GPL-3.0-only
//! Bounded input validation and allowlisted, non-secret UI projections.

use anyhow::{bail, ensure, Context, Result};
use quicksave_noland::NativeUploadFailure;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

pub const MAX_INPUT_BYTES: usize = 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_WORK_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_PAGE: usize = 500;
pub const MAX_ACTIVITY: usize = 128;
pub const MAX_SELECTION: usize = 4096;
pub const MISSING_RCLONE: &str =
    "QuickSave’s bundled rclone is missing. Reinstall QuickSave or rebuild it with the bundled helper; a separate rclone install is not required.";
pub const UNSUPPORTED_PLATFORM: &str =
    "Native storage operations are unsupported on this platform.";
pub const READ_ONLY_PROVIDER: &str =
    "This provider is read-only; explicitly enable uploads with native consent first.";
pub const NATIVE_FAILURE: &str =
    "The requested native engine operation is unavailable or failed safely.";
pub const UNVERIFIED_CAPTURE_COMPLETION: &str = "The native worker reported completion, but QuickSave could not verify the capture receipt. No saved baseline was acknowledged.";
pub const OAUTH_STORAGE_UNAVAILABLE: &str = "Native OAuth storage is unavailable until refreshed tokens can be durably persisted; no browser was opened and no credentials were stored.";
#[cfg(windows)]
pub const WINDOWS_RCLONE_PACKAGE_UNAVAILABLE: &str = "This Windows build cannot verify its packaged rclone. Use a QuickSave build with the verified rclone resource before connecting storage.";
pub const OAUTH_SIGN_IN_FAILED: &str = "OAuth sign-in did not complete. Check the browser result and the registered client credentials. For Google Drive, use a Desktop app client and an account allowed by its consent settings.";
pub const OAUTH_REFRESH_TOKEN_REQUIRED: &str = "The provider did not issue a refresh token. Approve offline access in a new sign-in; QuickSave has not saved the connection.";
pub const OAUTH_BROWSER_UNAVAILABLE: &str = "QuickSave could not open the default browser. Check your desktop's default browser and try again. No new credentials were saved.";

pub const FASTSTORE_SIGN_IN_FAILED: &str = "FastStore sign-in or vault storage failed. Use the existing staging tester account and sign in again.";

fn approved_oauth_message(error: &str) -> Option<&'static str> {
    [
        FASTSTORE_SIGN_IN_FAILED,
        OAUTH_REFRESH_TOKEN_REQUIRED,
        OAUTH_BROWSER_UNAVAILABLE,
        "OneDrive drive IDs and types must be discovered by QuickSave, not supplied manually.",
        "No accessible OneDrive drive was found; no provider was connected.",
        "Multiple OneDrive drives are available; native sign-in requires exactly one drive. No provider was connected.",
        "OneDrive returned an unsupported drive type.",
        "QuickSave could not verify the available OneDrive drives. No provider was connected.",
        "The signed-in OneDrive drive does not match this saved connection. No credentials were replaced.",
    ]
    .into_iter()
    .find(|message| *message == error)
}

pub fn oauth_connect_error(error: &anyhow::Error) -> &'static str {
    select_oauth_message(error).unwrap_or(OAUTH_SIGN_IN_FAILED)
}

fn select_oauth_message(error: &anyhow::Error) -> Option<&'static str> {
    // The exact allowlist is small. Bound formatting even for arbitrary errors.
    let mut text = BoundedError(String::new());
    std::fmt::write(&mut text, format_args!("{error}")).ok()?;
    approved_oauth_message(&text.0)
}

struct BoundedError(String);
impl std::fmt::Write for BoundedError {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let remaining = 4096usize.saturating_sub(self.0.len());
        let mut end = text.len().min(remaining);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.0.push_str(&text[..end]);
        if end != text.len() {
            return Err(std::fmt::Error);
        }
        Ok(())
    }
}

/// Inspect a bounded prefix only to select a fixed category. Source error text
/// is never returned, logged, attached to errors or retained in operation DTOs.
pub fn engine_error(error: &anyhow::Error) -> &'static str {
    if let Some(message) = crate::provider_health_diagnostic(error) {
        return message;
    }
    if let Some(failure) = error.downcast_ref::<quicksave_tracking::UploadPreparationFailure>() {
        return failure.message();
    }
    if let Some(failure) = error.downcast_ref::<NativeUploadFailure>() {
        return failure.message();
    }
    #[cfg(windows)]
    if error.is::<quicksave_noland::WindowsRclonePackageUnavailable>() {
        return WINDOWS_RCLONE_PACKAGE_UNAVAILABLE;
    }
    let mut prefix = BoundedError(String::new());
    let complete = std::fmt::write(&mut prefix, format_args!("{error}")).is_ok();
    if complete {
        if prefix.0 == MISSING_RCLONE {
            return MISSING_RCLONE;
        }
        if prefix.0 == UNVERIFIED_CAPTURE_COMPLETION {
            return UNVERIFIED_CAPTURE_COMPLETION;
        }
        if let Some(message) = approved_oauth_message(&prefix.0) {
            return message;
        }
    }
    #[cfg(windows)]
    if prefix.0 == WINDOWS_RCLONE_PACKAGE_UNAVAILABLE {
        return WINDOWS_RCLONE_PACKAGE_UNAVAILABLE;
    }
    let prefix = prefix.0.to_ascii_lowercase();
    if prefix.starts_with("restore placement could not be verified:") {
        if prefix.contains("ambiguous application path") || prefix.contains("select a single save")
        {
            return "Choose files from one save or settings folder and enter its subfolder in Restore options.";
        }
        if prefix.contains("root leaf collision") {
            return "Restore folders overlap. Select one folder at a time or choose another destination.";
        }
    }
    if prefix.contains("rclone is not installed") || prefix.contains("rclone executable is missing")
    {
        MISSING_RCLONE
    } else if prefix.contains("unsupported on this platform")
        || prefix.contains("unsupported platform")
    {
        UNSUPPORTED_PLATFORM
    } else if prefix.contains("provider is read-only") || prefix.contains("no native write grant") {
        READ_ONLY_PROVIDER
    } else {
        NATIVE_FAILURE
    }
}

fn public_activity_error(error: &str) -> &'static str {
    use quicksave_noland::ProviderRootCreationFailure as Creation;
    if let Some(message) = quicksave_noland::ProviderProbeFailure::approved_message(error)
        .or_else(|| NativeUploadFailure::from_message(error).map(NativeUploadFailure::message))
        .or_else(|| quicksave_tracking::UploadPreparationFailure::approved_message(error))
        .or_else(|| approved_oauth_message(error))
        .or_else(|| {
            [
                Creation::InvalidScope,
                Creation::AuthorityChanged,
                Creation::Mkdir,
                Creation::RegionRequired,
                Creation::ProjectNumberRequired,
                Creation::UnsupportedCreation,
                Creation::UnsupportedPlatform,
            ]
            .into_iter()
            .map(Creation::message)
            .find(|message| *message == error)
        })
    {
        return message;
    }
    match error {
        MISSING_RCLONE => MISSING_RCLONE,
        NATIVE_FAILURE => NATIVE_FAILURE,
        UNVERIFIED_CAPTURE_COMPLETION => UNVERIFIED_CAPTURE_COMPLETION,
        UNSUPPORTED_PLATFORM => UNSUPPORTED_PLATFORM,
        READ_ONLY_PROVIDER => READ_ONLY_PROVIDER,
        OAUTH_STORAGE_UNAVAILABLE => OAUTH_STORAGE_UNAVAILABLE,
        OAUTH_SIGN_IN_FAILED => OAUTH_SIGN_IN_FAILED,
        OAUTH_REFRESH_TOKEN_REQUIRED => OAUTH_REFRESH_TOKEN_REQUIRED,
        #[cfg(windows)]
        WINDOWS_RCLONE_PACKAGE_UNAVAILABLE => WINDOWS_RCLONE_PACKAGE_UNAVAILABLE,
        _ => "The native operation did not complete safely. Review access and retry the original plan.",
    }
}

pub fn bounded(value: &Value, limit: usize) -> Result<()> {
    bounded_size(value, limit).map(|_| ())
}

pub fn bounded_size(value: &Value, limit: usize) -> Result<usize> {
    fn visit(value: &Value, depth: usize, nodes: &mut usize) -> Result<()> {
        ensure!(
            depth <= 24 && *nodes > 0,
            "JSON structure exceeds its bounded limit"
        );
        *nodes -= 1;
        match value {
            Value::Array(values) => {
                ensure!(
                    values.len() <= 250_000,
                    "JSON array exceeds its entry limit"
                );
                for value in values {
                    visit(value, depth + 1, nodes)?;
                }
            }
            Value::Object(object) => {
                ensure!(object.len() <= 256, "JSON object exceeds its field limit");
                for (key, value) in object {
                    ensure!(key.len() <= 32_768, "JSON object key exceeds its bound");
                    visit(value, depth + 1, nodes)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut nodes = (limit / 2).clamp(100_000, 8_000_000);
    visit(value, 0, &mut nodes)?;
    struct Counter {
        size: usize,
        limit: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.size = self
                .size
                .checked_add(bytes.len())
                .filter(|size| *size <= self.limit)
                .ok_or_else(|| std::io::Error::other("JSON exceeds its bounded byte limit"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // Exact streaming size, no duplicate credential/document buffer and no
    // six-times overestimate that rejects legitimate large capture evidence.
    let mut counter = Counter { size: 0, limit };
    serde_json::to_writer(&mut counter, value)
        .map_err(|_| anyhow::anyhow!("JSON exceeds its bounded byte limit"))?;
    Ok(counter.size)
}

pub fn text<'a>(value: &'a Value, field: &str, max: usize) -> Result<&'a str> {
    let text = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("A required text field is missing"))?;
    ensure!(
        !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control),
        "A text field is invalid"
    );
    Ok(text)
}

pub fn id<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    let value = text(value, field, 512)?;
    ensure!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-@".contains(&byte)),
        "An identifier is invalid"
    );
    Ok(value)
}

pub(crate) fn canonical_operation_uuid(value: &str) -> Result<uuid::Uuid> {
    let id = uuid::Uuid::parse_str(value)
        .map_err(|_| anyhow::anyhow!("A canonical operation UUID is required"))?;
    ensure!(
        !id.is_nil() && id.hyphenated().to_string() == value,
        "A canonical operation UUID is required"
    );
    Ok(id)
}

pub(crate) fn deletion_dependencies(raw: &Value, selection: &Value) -> Result<Vec<Value>> {
    canonical_operation_uuid(id(raw, "previewId")?)?;
    let digest = text(raw, "planDigest", 64)?;
    let targets = raw["affectedBundles"]
        .as_array()
        .context("Missing deletion targets")?;
    let dependencies = raw["dependentBundles"]
        .as_array()
        .context("Missing deletion dependencies")?;
    ensure!(
        raw["fullDeletion"] == true
            && raw["providerId"] == selection["providerId"]
            && digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && !targets.is_empty()
            && targets.len() <= quicksave_noland::catalog_control::MAX_DELETION_TARGETS
            && raw["items"].as_u64() == Some(targets.len() as u64)
            && raw
                .get("targetCount")
                .is_none_or(|count| count == &raw["items"])
            && dependencies.len() <= 1024
            && raw["dependentBundleCount"].as_u64() == Some(dependencies.len() as u64)
            && raw["retainsSharedPacks"].is_boolean()
            && ["logicalBytes", "physicalBytes", "packCount"]
                .iter()
                .all(|key| raw[*key].is_u64()),
        "Incomplete or inconsistent native deletion preview"
    );
    let app = id(selection, "appId")?;
    let entire = selection["entireApplication"] == true;
    let mut ids = BTreeSet::new();
    let mut expected = BTreeSet::new();
    for target in targets {
        let bundle = id(target, "bundleId")?;
        let owner = id(target, "appId")?;
        let commit = id(target, "commitId")?;
        canonical_operation_uuid(bundle)?;
        canonical_operation_uuid(commit)?;
        ensure!(
            target.as_object().is_some_and(|obj| obj.len() == 3) && ids.insert(bundle),
            "Invalid or duplicate deletion target"
        );
        if entire {
            ensure!(
                owner == app,
                "Application deletion includes another application"
            );
        } else if bundle == selection["bundleId"] {
            ensure!(
                owner == app,
                "Selected backup belongs to another application"
            );
        } else {
            expected.insert((bundle, owner, commit));
        }
    }
    ensure!(
        entire || expected.len() + 1 == targets.len(),
        "Selected backup missing from deletion preview"
    );
    let mut summaries = Vec::with_capacity(dependencies.len());
    for dep in dependencies {
        ensure!(
            expected.remove(&(id(dep, "id")?, id(dep, "appId")?, id(dep, "commitId")?)),
            "Unexpected or duplicate deletion dependency"
        );
        summaries.push(copy_fields(dep, &["id", "appId", "commitId"]));
    }
    ensure!(expected.is_empty(), "Missing exact deletion dependencies");
    Ok(summaries)
}

pub fn boolean(value: &Value, field: &str) -> Result<bool> {
    value
        .get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| anyhow::anyhow!("A required boolean field is missing"))
}

pub fn limit(value: &Value) -> Result<usize> {
    let limit = match value.get("limit") {
        None => 100,
        Some(value) => value
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("Page limit must be an integer"))?,
    };
    ensure!(
        limit > 0 && limit <= MAX_PAGE as u64,
        "Page limit must be between 1 and 500"
    );
    Ok(limit as usize)
}

pub fn file_ids(value: &Value) -> Result<Option<Vec<String>>> {
    let Some(ids) = value.get("fileIds") else {
        return Ok(None);
    };
    let ids = ids
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("File selection must be an array"))?;
    ensure!(
        !ids.is_empty() && ids.len() <= MAX_SELECTION,
        "File selection must contain 1 to 4096 entries"
    );
    let mut seen = BTreeSet::new();
    for item in ids {
        let item = item
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid file identity"))?;
        ensure!(
            !item.is_empty() && item.len() <= 1024 && !item.chars().any(char::is_control),
            "Invalid file identity"
        );
        ensure!(seen.insert(item.to_owned()), "Duplicate file identity");
    }
    Ok(Some(seen.into_iter().collect()))
}

pub fn validate_action(action: &str, input: &Value) -> Result<()> {
    bounded(input, 8 * 1024 * 1024)?;
    bounded(&without_native_fingerprint(input), MAX_INPUT_BYTES)?;
    let fields: &[&str] = match action {
        "connect_provider" => &["kind", "name", "bucket", "prefix", "fields", "credentials"],
        "connect_oauth" => &["kind", "name", "clientId", "clientSecret", "fields"],
        "disconnect_provider"
        | "verify_provider"
        | "approve_provider_writes"
        | "authorize_provider_writes" => &["providerId"],
        "reauthorize_provider" => &["providerId", "credentials"],
        "use_faststore_key" => &["providerId", "sourceProviderId"],
        "export_recovery_key" => &["providerId", "destination"],
        "refresh_app_tracking" => &[],
        "enable_app_tracking" => &["enabled", "defaultProviderId", "roles"],
        "track_software" => &["softwareId", "appId", "name", "roots", "providerId"],
        "add_files" => &["softwareId", "name", "paths", "providerId"],
        "add_folder" => &["roots", "providerId"],
        "set_provider" => &["softwareId", "providerId"],
        "set_autosave" => &["softwareId", "providerId", "enabled"],
        "upload" => &["softwareId", "providerId", "fileIds"],
        "preview_upload_all" => &["providerId", "softwareIds"],
        "upload_all" => &["planSetId"],
        "preview_restore" => &[
            "providerId",
            "bundleId",
            "appId",
            "destination",
            "fileIds",
            "mode",
            "applyDeletionState",
            "restoreSubfolder",
            "restoreFilePath",
        ],
        "download" => &[
            "restorePreviewId",
            "overwriteAcknowledgement",
            "deletionAcknowledgement",
        ],
        "preview_delete" => &["providerId", "bundleId", "appId", "entireApplication"],
        "delete_cloud" => &["providerId", "previewId", "acknowledgeDependencies"],
        "cancel" | "retry" | "recover_restore" => &["operationId"],
        _ => bail!("This workspace action is not supported"),
    };
    let object = input
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Parameters must be a JSON object"))?;
    ensure!(
        object.keys().all(|key| fields.contains(&key.as_str())
            || key == "_scopeFingerprint"
            || (key == "_approvedPaths" && action != "retry")),
        "An unexpected action parameter was supplied"
    );
    if let Some(fingerprint) = object.get("_scopeFingerprint") {
        ensure!(
            fingerprint
                .as_str()
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "Invalid native scope fingerprint"
        );
    }
    if let Some(proofs) = object.get("_approvedPaths") {
        let proofs = proofs
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Invalid native approved-path proofs"))?;
        ensure!(
            !proofs.is_empty() && proofs.len() <= 4096,
            "Native approved-path proof count exceeds its bound"
        );
        for proof in proofs {
            absolute(text(proof, "path", 32_768)?)?;
            ensure!(
                matches!(proof["kind"].as_str(), Some("directory" | "file")),
                "Invalid native approved-path proof kind"
            );
            serde_json::from_value::<quicksave_state::NativeFileStampID>(proof["identity"].clone())
                .map_err(|_| anyhow::anyhow!("Native approved-path identity is invalid"))?;
            if proof["kind"] == "file" {
                serde_json::from_value::<quicksave_platform::FileStamp>(proof["stamp"].clone())
                    .map_err(|_| anyhow::anyhow!("Native approved-file stamp is invalid"))?;
                serde_json::from_value::<quicksave_state::NativeFileStampID>(
                    proof["parentIdentity"].clone(),
                )
                .map_err(|_| anyhow::anyhow!("Native approved-file parent identity is invalid"))?;
            }
        }
    }
    match action {
        "connect_provider" | "connect_oauth" => {
            if id(input, "kind")? == "faststore" {
                ensure!(
                    super::faststore_available()
                        && action == "connect_oauth"
                        && input.get("_approvedPaths").is_none()
                        && without_native_fingerprint(input)
                            == json!({"kind":"faststore","name":"FastStore (staging)"}),
                    "FastStore requires native staging sign-in without manual credentials"
                );
            }
            text(input, "name", 512)?;
        }
        "disconnect_provider"
        | "verify_provider"
        | "approve_provider_writes"
        | "authorize_provider_writes" => {
            id(input, "providerId")?;
        }
        "reauthorize_provider" => {
            id(input, "providerId")?;
            if let Some(credentials) = input.get("credentials") {
                ensure!(
                    credentials.is_object(),
                    "Provider credentials must be an object"
                );
                bounded(credentials, 128 * 1024)?;
            }
        }
        "use_faststore_key" => {
            ensure!(
                super::faststore_available(),
                "FastStore recovery unavailable"
            );
            let target = id(input, "providerId")?;
            ensure!(
                id(input, "sourceProviderId")? != target && !object.contains_key("_approvedPaths"),
                "Choose a distinct token-imported profile"
            );
        }
        "export_recovery_key" => {
            id(input, "providerId")?;
            absolute(text(input, "destination", 4096)?)?;
        }
        "track_software" => {
            text(input, "name", 512)?;
            let roots = input["roots"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("Approved source roots are required"))?;
            ensure!(
                !roots.is_empty() && roots.len() <= 16,
                "Track between 1 and 16 roots"
            );
            for root in roots {
                let root = root
                    .as_object()
                    .ok_or_else(|| anyhow::anyhow!("Invalid source root"))?;
                ensure!(
                    root.keys()
                        .all(|k| ["id", "path", "role", "source"].contains(&k.as_str())),
                    "Unexpected root authority field"
                );
                absolute(text(&Value::Object(root.clone()), "path", 32_768)?)?;
            }
        }
        "add_files" => {
            let paths = input["paths"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("Explicit file paths are required"))?;
            ensure!(
                !paths.is_empty() && paths.len() <= 4096,
                "Select between 1 and 4096 files"
            );
            for path in paths {
                absolute(
                    path.as_str()
                        .ok_or_else(|| anyhow::anyhow!("Invalid file path"))?,
                )?;
            }
        }
        "add_folder" => {
            let roots = input["roots"]
                .as_array()
                .filter(|roots| roots.len() == 1)
                .ok_or_else(|| {
                    anyhow::anyhow!("Folder tracking requires exactly one approved folder")
                })?;
            let root = &roots[0];
            ensure!(
                root.as_object()
                    .is_some_and(|root| root.len() == 1 && root.contains_key("path")),
                "Folder tracking accepts only a path in its root"
            );
            let path = text(root, "path", 4096)?;
            absolute(path)?;
            if input.get("providerId").is_some() {
                id(input, "providerId")?;
            }
            if let Some(proofs) = input["_approvedPaths"].as_array() {
                ensure!(
                    matches!(proofs.as_slice(), [proof] if proof["kind"] == "directory"
                        && proof["path"].as_str().is_some_and(|approved|
                            std::path::Path::new(approved) == std::path::Path::new(path))),
                    "Native folder approval must match the exact selected directory"
                );
            }
        }
        "set_provider" | "set_autosave" | "upload" => {
            id(input, "softwareId")?;
            id(input, "providerId")?;
            if action == "set_autosave" {
                boolean(input, "enabled")?;
            }
            if action == "upload" {
                file_ids(input)?;
            }
        }
        "preview_restore" | "preview_delete" => {
            id(input, "providerId")?;
            if action == "preview_delete" && input["entireApplication"] == true {
                ensure!(
                    input.get("bundleId").is_none(),
                    "Choose an application or an exact backup"
                );
            } else {
                id(input, "bundleId")?;
            }
            if action == "preview_delete" && input.get("entireApplication").is_some() {
                boolean(input, "entireApplication")?;
            }
            id(input, "appId")?;
            if action == "preview_restore" {
                absolute(text(input, "destination", 32_768)?)?;
                file_ids(input)?;
                for field in ["restoreSubfolder", "restoreFilePath"] {
                    if input.get(field).is_some() {
                        let relative = text(input, field, 2048)?;
                        ensure!(
                            !relative.contains([':', '\\'])
                                && !relative.chars().any(char::is_control)
                                && relative.split('/').all(|s| !matches!(s, "" | "." | "..")),
                            "Use a relative restore path within the chosen folder"
                        );
                    }
                }
                ensure!(
                    input.get("restoreFilePath").is_none()
                        || input["fileIds"]
                            .as_array()
                            .is_some_and(|ids| ids.len() == 1),
                    "Choose one file to rename"
                );
                if input.get("applyDeletionState").is_some() {
                    ensure!(
                        boolean(input, "applyDeletionState")?
                            && input["mode"] == "replace"
                            && input.get("fileIds").is_none(),
                        "Deletion state requires a whole-backup replace preview"
                    );
                }
                ensure!(
                    matches!(
                        input["mode"].as_str(),
                        Some("create_new" | "merge" | "replace")
                    ),
                    "Unknown native restore mode"
                );
            }
        }
        "download" => {
            id(input, "restorePreviewId")?;
            boolean(input, "overwriteAcknowledgement")?;
            if input.get("deletionAcknowledgement").is_some() {
                boolean(input, "deletionAcknowledgement")?;
            }
        }
        "preview_upload_all" => {
            id(input, "providerId")?;
            if let Some(ids) = input.get("softwareIds") {
                let ids = ids
                    .as_array()
                    .ok_or_else(|| anyhow::anyhow!("Invalid application selection"))?;
                ensure!(
                    !ids.is_empty() && ids.len() <= 4096,
                    "Invalid application selection size"
                );
                let mut unique = BTreeSet::new();
                for value in ids {
                    let value = value
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("Invalid application ID"))?;
                    id(&json!({"id":value}), "id")?;
                    ensure!(unique.insert(value), "Duplicate application selection");
                }
            }
        }
        "upload_all" => {
            id(input, "planSetId")?;
        }
        "enable_app_tracking" => {
            boolean(input, "enabled")?;
            if input.get("defaultProviderId").is_some() {
                id(input, "defaultProviderId")?;
            }
            if let Some(roles) = input.get("roles") {
                let roles = roles
                    .as_array()
                    .ok_or_else(|| anyhow::anyhow!("Invalid application role policy"))?;
                ensure!(
                    !roles.is_empty() && roles.len() <= 4,
                    "Invalid application role count"
                );
                let mut unique = BTreeSet::new();
                for role in roles {
                    let role = role
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("Invalid application role"))?;
                    ensure!(
                        ["installation", "save", "config", "runtime"].contains(&role)
                            && unique.insert(role),
                        "Unknown or duplicate application root role"
                    );
                }
            }
        }
        "delete_cloud" => {
            id(input, "providerId")?;
            id(input, "previewId")?;
            boolean(input, "acknowledgeDependencies")?;
        }
        "cancel" | "retry" => {
            canonical_operation_uuid(id(input, "operationId")?)?;
        }
        "recover_restore" => {
            id(input, "operationId")?;
        }
        _ => {}
    }
    Ok(())
}

pub fn absolute(path: &str) -> Result<()> {
    let path = std::path::Path::new(path);
    ensure!(
        path.is_absolute() && path.parent().is_some(),
        "Select a non-root absolute path"
    );
    ensure!(
        path.as_os_str().len() <= 32_768
            && !path
                .as_os_str()
                .to_string_lossy()
                .chars()
                .any(char::is_control),
        "Invalid path"
    );
    ensure!(
        !path.components().any(|part| matches!(
            part,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )),
        "Dot path components are not allowed"
    );
    Ok(())
}

pub fn fingerprint(value: &Value) -> Result<String> {
    Ok(quicksave_noland::compact_json::hex(
        value,
        u64::MAX,
        "JSON size overflow",
    )?)
}

fn clean_text(value: Option<&Value>, max: usize) -> Option<Value> {
    value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .map(|s| Value::String(s.to_owned()))
}

pub fn provider(value: &Value, verified: bool) -> Result<Value> {
    id(value, "id")?;
    text(value, "name", 512)?;
    id(value, "kind")?;
    let mut output = json!({
        "id": value["id"], "name": value["name"], "kind": value["kind"],
        "status": match value["status"].as_str() {
            Some("connected") if verified => "connected",
            Some("connected" | "connecting") => "connecting",
            Some("error") => "error",
            _ => "disconnected",
        },
        "origin": match value["origin"].as_str() { Some("noland") => "noland", Some("token") => "token", _ => "quicksave" },
        "readOnly": value["readOnly"].as_bool().unwrap_or(true),
        "error": Value::Null,
    });
    if value["kind"] == "faststore" {
        output["faststoreKeyBound"] =
            json!(value["repositoryKeyRef"] == format!("repository.import.{}", id(value, "id")?));
    }
    if value.get("error").is_some_and(|v| !v.is_null()) {
        output["error"] = json!("Provider access has not been verified. Review the connection.");
    }
    Ok(output)
}

pub fn software(value: &Value) -> Result<Value> {
    id(value, "id")?;
    text(value, "name", 512)?;
    if value["verificationPending"] == true || value["authorizationPending"] == true {
        let mut output = json!({"id":value["id"],"name":value["name"],"status":"checking",
            "verificationPending":true,"tracked":false,"autosave":false,"dirty":false});
        if let Some(previously_indexed) = value["previouslyIndexed"].as_bool() {
            output["previouslyIndexed"] = json!(previously_indexed);
        }
        return Ok(output);
    }
    let tracked = value["tracked"].as_bool().unwrap_or(false);
    let status = match value["status"].as_str() {
        Some("needs_backup" | "saved" | "checking" | "uploading" | "error") if tracked => {
            value["status"].clone()
        }
        _ if tracked => json!("needs_backup"),
        _ => json!("not_tracked"),
    };
    let mut output = json!({
        "id":value["id"], "name":value["name"], "tracked":tracked,
        "status":status, "autosave":tracked && value["autosave"].as_bool().unwrap_or(false),
        "dirty":tracked && value["dirty"].as_bool().unwrap_or(true),
        "error":if value.get("error").is_some_and(|v| !v.is_null()) { json!("Source reconciliation or new native approval is required.") } else { Value::Null },
    });
    // Only the tracker can provide attribution; an appId is also used as a
    // storage key for manually approved scopes and does not establish ownership.
    if tracked
        && matches!(
            value["attribution"].as_str(),
            Some("software" | "unassigned")
        )
    {
        output["attribution"] = value["attribution"].clone();
    }
    if tracked && value["startupReadOnly"] == true {
        output["startupReadOnly"] = json!(true);
    }
    if tracked && value["localIndexReady"] == true {
        output["localIndexReady"] = json!(true);
        if value["startupReadOnly"] != true && value["refreshRecommended"] == true {
            output["refreshRecommended"] = json!(true);
        }
    }
    if let Some(blocked) = value["fullScopeCaptureBlocked"]
        .as_bool()
        .filter(|_| tracked)
    {
        output["fullScopeCaptureBlocked"] = json!(blocked);
    }
    if tracked && value["startupReadOnly"] != true && value["manualUploadReady"] == true {
        output["manualUploadReady"] = json!(true);
    }
    for field in ["appId", "providerId", "lastSavedAt"] {
        if let Some(text) = clean_text(value.get(field), 1024) {
            output[field] = text;
        }
    }
    for field in ["fileCount", "logicalBytes"] {
        if value[field].as_u64().is_some() {
            output[field] = value[field].clone();
        }
    }
    if let Some(roots) = value.get("roots").and_then(Value::as_array) {
        ensure!(
            roots.len() <= 64,
            "Native software root projection exceeded its bound"
        );
        let mut entries = Vec::with_capacity(roots.len());
        let mut seen = BTreeSet::new();
        for root in roots {
            let root_id = id(root, "id")?;
            ensure!(
                seen.insert(root_id),
                "Duplicate native software root identifier"
            );
            let path = text(root, "path", 32_768)?;
            absolute(path)?;
            let mut entry = json!({"id":root_id,"path":path});
            if let Some(role) = clean_text(root.get("role"), 64) {
                entry["role"] = role;
            }
            for field in ["fileCount", "logicalBytes"] {
                if let Some(count) = root[field].as_u64() {
                    entry[field] = json!(count);
                }
            }
            entries.push(entry);
        }
        output["roots"] = json!(entries);
    }
    Ok(output)
}

pub fn activity(value: &Value) -> Result<Value> {
    project_activity(value, true)
}

pub fn engine_activity(value: &Value) -> Result<Value> {
    // Only the service's ordinary retry projection can supply this hint.
    project_activity(value, false)
}

fn project_activity(value: &Value, allow_completion_only: bool) -> Result<Value> {
    id(value, "id")?;
    let kind = match value["kind"].as_str() {
        Some("upload" | "download" | "delete" | "connect" | "autosave") => value["kind"].clone(),
        _ => bail!("Native operation kind is unavailable"),
    };
    let state = match value["state"].as_str() {
        Some("queued" | "running" | "completed" | "failed" | "cancelled" | "interrupted") => {
            value["state"].clone()
        }
        _ => bail!("Native operation state is unavailable"),
    };
    let mut output = json!({
        "id":value["id"], "kind":kind,
        "name":clean_text(value.get("name"), 512).unwrap_or_else(|| json!("Native storage operation")),
        "state":state, "canCancel":value["canCancel"].as_bool().unwrap_or(false),
        "canRetry":value["canRetry"].as_bool().unwrap_or(false), "error":Value::Null,
        "canRecover":value["canRecover"].as_bool().unwrap_or(false),
    });
    if allow_completion_only
        && matches!(value["kind"].as_str(), Some("upload" | "autosave"))
        && value["state"] == "completed"
        && value["canRetry"] == true
        && value["completionOnly"] == true
    {
        output["completionOnly"] = json!(true);
    }
    for field in [
        "providerId",
        "softwareId",
        "planSetId",
        "startedAt",
        "finishedAt",
    ] {
        if let Some(value) = clean_text(value.get(field), 1024) {
            output[field] = value;
        }
    }
    if let Some(phase) = value.get("phase").and_then(Value::as_str) {
        // Native phases are enums, not free-form subprocess output.
        if [
            "preparing",
            "queued",
            "native_operation",
            "storing_native_credentials",
            "verifying_provider_access",
            "checking_native_prerequisites",
            "authorizing_oauth",
            "hashing",
            "packing",
            "uploading",
            "downloading",
            "capture_and_upload",
            "capturing_and_uploading",
            "snapshotting",
            "packing_and_uploading",
            "verifying_packs",
            "publishing_manifest",
            "publishing_catalog",
            "syncing",
            "committing",
            "releasing_repository",
            "inventory",
            "validating",
            "publishing_deletions",
            "unpublishing",
            "deleting_metadata",
            "deleting_packs",
            "finalizing",
            "finalized",
            "completed",
            "cancelled",
            "failed",
            "interrupted",
            "scanning",
            "capturing",
            "verifying",
            "restoring",
            "publishing",
            "reconciling",
            "native_status_unavailable",
            "durable_finalization_required",
        ]
        .contains(&phase)
        {
            output["phase"] = json!(phase);
        }
    }
    for field in [
        "completedBytes",
        "totalBytes",
        "completedFiles",
        "totalFiles",
    ] {
        if value[field].as_u64().is_some() {
            output[field] = value[field].clone();
        }
    }
    if let Some(diagnostics) =
        quicksave_noland::operation_control::sanitize_operation_diagnostics(&value["diagnostics"])
    {
        output["diagnostics"] = diagnostics;
    }
    if value.get("error").is_some_and(|value| !value.is_null()) {
        output["error"] = json!(public_activity_error(value["error"].as_str().unwrap_or("")));
    }
    if let Some(operation_id) = value.get("operationId") {
        ensure!(
            operation_id == &value["id"],
            "Native activity changed its original operation identity"
        );
        output["operationId"] = operation_id.clone();
    }
    if let Some(batch) = value.get("batch").filter(|batch| !batch.is_null()) {
        ensure!(batch.is_object(), "Native batch activity is invalid");
        let mut summary = json!({});
        for field in [
            "softwareCount",
            "completed",
            "failed",
            "cancelled",
            "interrupted",
            "active",
            "notStarted",
            "unknown",
            "awaitingFinalization",
            "reconciliationGapCount",
        ] {
            if let Some(count) = batch[field].as_u64() {
                ensure!(
                    count <= 4096,
                    "Native batch activity exceeded the approved instance bound"
                );
                summary[field] = json!(count);
            }
        }
        if let Some(jobs) = batch["jobCount"].as_u64() {
            ensure!(jobs <= 32, "Native batch job count exceeded its bound");
            summary["jobCount"] = json!(jobs);
        }
        for field in [
            "closeBlocked",
            "reconciliationRequired",
            "requiresNativeReattachment",
            "previewOnly",
        ] {
            if let Some(flag) = batch[field].as_bool() {
                summary[field] = json!(flag);
            }
        }
        if let Some(progress) = batch["progress"].as_array() {
            ensure!(
                progress.len() <= 64,
                "Native batch progress exceeded its phase bound"
            );
            let mut phases = Vec::with_capacity(progress.len());
            for row in progress {
                let phase = text(row, "phase", 128)?;
                let unit = text(row, "unit", 32)?;
                ensure!(
                    matches!(unit, "bytes" | "files" | "items"),
                    "Native batch progress has an unknown unit"
                );
                let completed = row["completed"].as_u64().ok_or_else(|| {
                    anyhow::anyhow!("Native batch progress completion is missing")
                })?;
                let total =
                    if row["total"].is_null() {
                        None
                    } else {
                        Some(row["total"].as_u64().ok_or_else(|| {
                            anyhow::anyhow!("Native batch progress total is invalid")
                        })?)
                    };
                let mut item =
                    json!({"phase":phase,"unit":unit,"completed":completed,"total":total});
                if let Some(children) = row["reportingChildren"].as_u64() {
                    ensure!(
                        children <= 4096,
                        "Native progress child count exceeded its bound"
                    );
                    item["reportingChildren"] = json!(children);
                }
                phases.push(item);
            }
            summary["progress"] = json!(phases);
        }
        output["batch"] = summary;
    }
    Ok(output)
}

pub fn terminal(value: &Value) -> bool {
    matches!(
        value["state"].as_str(),
        Some("completed" | "failed" | "cancelled" | "interrupted")
    )
}

fn display_file_owner(owner: &Value) -> Option<Value> {
    let name = text(owner, "name", 512).ok()?;
    if let Ok(id) = id(owner, "id") {
        return Some(json!({"id": id, "name": name}));
    }
    // Windows registry identities are legitimate native IDs but not public
    // action keys. Preserve the display label without exposing the registry path.
    let raw = text(owner, "id", 512).ok()?;
    registry_product(raw)?;
    let id = format!("registry-owner-{}", blake3::hash(raw.as_bytes()).to_hex());
    Some(json!({"id": id, "name": name}))
}

pub(crate) fn registry_product(raw: &str) -> Option<&str> {
    let (hive, key) = raw.strip_prefix("windows-registry:")?.split_once(':')?;
    let registry = quicksave_integrations::bundles::WindowsProductIdentity::UninstallRegistry {
        hive: hive.to_owned(),
        key: key.to_owned(),
    };
    (registry.stable_key().ok()?.as_str() == raw).then_some(raw)
}

/// Catalog keys are private and never used as public action or path IDs.
pub(crate) fn catalog_id<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    let raw = text(value, field, 512)?;
    if raw.starts_with("windows-registry:") {
        return registry_product(raw).context("Invalid registry product identity");
    }
    id(value, field)
}

pub fn files(value: &Value, requested_limit: usize) -> Result<Value> {
    bounded(value, MAX_OUTPUT_BYTES)?;
    let entries = value["files"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Native file listing is unavailable"))?;
    ensure!(
        entries.len() <= requested_limit,
        "Native file listing exceeded the requested page limit"
    );
    let mut output = Vec::with_capacity(entries.len());
    for entry in entries {
        text(entry, "id", 1024)?;
        text(entry, "name", 512)?;
        let path = text(entry, "path", 32_768)?;
        ensure!(
            !path.starts_with('/')
                // Display source-native names exactly. A backslash may be a
                // literal Unix filename, never a separator to normalize here.
                // Restore target compatibility is checked by the native plan.
                && !path.contains('\0')
                && path
                    .split('/')
                    .all(|p| !p.is_empty() && p != "." && p != ".."),
            "Native file listing escaped the logical root"
        );
        let directory = entry["directory"]
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("Invalid native directory flag"))?;
        let size = entry["size"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("Invalid native file size"))?;
        let mut item = json!({"id":entry["id"],"name":entry["name"],"path":path,"directory":directory,"size":size});
        if matches!(
            (directory, entry["kind"].as_str()),
            (true, Some("directory")) | (false, Some("file" | "symlink"))
        ) {
            item["kind"] = entry["kind"].clone();
        }
        if let Some(root) = clean_text(entry.get("rootId"), 512) {
            item["rootId"] = root;
        }
        if let Some(role) = clean_text(entry.get("role"), 64) {
            item["role"] = role;
        }
        if let Some(status) = entry.get("status").and_then(Value::as_str).filter(|s| {
            [
                "saved",
                "changed",
                "pending",
                "new",
                "deleted",
                "unknown",
                "needs_backup",
                "checking",
            ]
            .contains(s)
        }) {
            item["status"] = json!(status);
        }
        if item["kind"] == "file"
            && matches!(item["status"].as_str(), Some("new" | "changed" | "saved"))
        {
            if let Some(owner) = entry.get("softwareOwner") {
                if owner.is_null() {
                    item["softwareOwner"] = Value::Null;
                } else if let Some(owner) = display_file_owner(owner) {
                    item["softwareOwner"] = owner;
                }
            }
        }
        output.push(item);
    }
    let mut result = json!({"files":output});
    if let Some(cursor) = clean_text(value.get("nextCursor"), 4096) {
        result["nextCursor"] = cursor;
    }
    Ok(result)
}

pub fn bundle(value: &Value, provider_id: &str) -> Result<Value> {
    id(value, "id")?;
    id(value, "appId")?;
    text(value, "name", 512)?;
    if let Some(id) = value.get("providerId").and_then(Value::as_str) {
        ensure!(id == provider_id, "Native catalog provider scope mismatch");
    }
    let mut output = json!({"id":value["id"],"appId":value["appId"],"name":value["name"],"providerId":provider_id});
    for field in ["createdAt", "platform", "format", "compatibility"] {
        if let Some(text) = clean_text(value.get(field), 512) {
            output[field] = text;
        }
    }
    for field in ["fileCount", "logicalBytes"] {
        if value[field].as_u64().is_some() {
            output[field] = value[field].clone();
        }
    }
    Ok(output)
}

pub fn provider_record<'a>(snapshot: &'a Value, provider_id: &str) -> Result<&'a Value> {
    snapshot["providers"]
        .as_array()
        .and_then(|providers| {
            providers
                .iter()
                .find(|provider| provider["id"] == provider_id)
        })
        .ok_or_else(|| anyhow::anyhow!("Provider was not found"))
}

pub fn software_record<'a>(snapshot: &'a Value, software_id: &str) -> Result<&'a Value> {
    snapshot["software"]
        .as_array()
        .and_then(|software| {
            software
                .iter()
                .find(|software| software["id"] == software_id)
        })
        .ok_or_else(|| anyhow::anyhow!("Tracked software was not found"))
}

pub fn without_native_fingerprint(value: &Value) -> Value {
    let mut value = value.clone();
    if let Some(object) = value.as_object_mut() {
        object.remove("_scopeFingerprint");
        object.remove("_approvedPaths");
    }
    value
}

pub fn copy_fields(source: &Value, fields: &[&str]) -> Value {
    Value::Object(
        fields
            .iter()
            .filter_map(|field| source.get(*field).map(|v| (field.to_string(), v.clone())))
            .collect::<Map<_, _>>(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn deletion_scope_never_widens_an_omitted_or_mixed_backup_selection() {
        use serde_json::json;
        let app = json!({"providerId":"fixture-provider","appId":"fixture-app"});
        assert!(super::validate_action("preview_delete", &app).is_err());
        let mut selected = app;
        selected["entireApplication"] = json!(true);
        assert!(super::validate_action("preview_delete", &selected).is_ok());
        selected["bundleId"] = json!("fixture-bundle");
        assert!(super::validate_action("preview_delete", &selected).is_err());
        selected["entireApplication"] = json!(false);
        assert!(super::validate_action("preview_delete", &selected).is_ok());
        selected["entireApplication"] = json!("true");
        assert!(super::validate_action("preview_delete", &selected).is_err());
    }
    use super::*;

    #[test]
    fn activity_preserves_only_projected_pipeline_counters_and_is_idempotent() {
        let input = json!({
            "id":"synthetic-upload", "kind":"upload", "state":"running",
            "phase":"capturing_and_uploading",
            "detail_json":{"local_capture":{"read_bytes":999,"path":"private"}},
            "diagnostics":{
                "capture":{"read_bytes":0,"replay_read_bytes":128,"reader_limit":4,
                    "retained_bytes":-1,"hash_reuse_bytes":1.5,"path":"private",
                    "active_codecs":9007199254740992u64},
                "restore":{"file_syncs":2,"readback_bytes":0,"file_sync_max_us":"secret",
                    "publication_batches":true,"errors":["private"]},
                "credentials":{"token":"private"}
            }
        });
        let projected = activity(&input).unwrap();
        assert_eq!(projected["phase"], "capturing_and_uploading");
        assert_eq!(
            projected["diagnostics"],
            json!({
                "capture":{"read_bytes":0,"replay_read_bytes":128,"reader_limit":4},
                "restore":{"file_syncs":2,"readback_bytes":0}
            })
        );
        assert!(projected.get("detail_json").is_none());
        assert_eq!(activity(&projected).unwrap(), projected);
        let mut empty = input.clone();
        empty["diagnostics"] = json!({"capture":{"read_bytes":"0"},"secret":"private"});
        assert!(activity(&empty).unwrap().get("diagnostics").is_none());
        empty["phase"] = json!("private provider error");
        assert!(activity(&empty).unwrap().get("phase").is_none());
        for phase in [
            "snapshotting",
            "packing_and_uploading",
            "verifying_packs",
            "publishing_manifest",
            "publishing_catalog",
            "syncing",
        ] {
            empty["phase"] = json!(phase);
            assert_eq!(activity(&empty).unwrap()["phase"], phase);
        }
    }

    #[test]
    fn activity_accepts_completion_only_from_service_for_retryable_completed_backups() -> Result<()>
    {
        let mut row = json!({"id":"synthetic-upload","kind":"upload","state":"completed",
            "canRetry":true,"completionOnly":true});
        for kind in ["upload", "autosave"] {
            row["kind"] = json!(kind);
            let projected = activity(&row)?;
            assert_eq!(projected["completionOnly"], true);
            assert_eq!(activity(&projected)?, projected);
            assert!(engine_activity(&row)?.get("completionOnly").is_none());
        }
        for (field, invalid) in [
            ("kind", json!("download")),
            ("state", json!("running")),
            ("state", json!("failed")),
            ("canRetry", json!(false)),
            ("canRetry", json!("true")),
            ("completionOnly", json!(false)),
            ("completionOnly", json!("true")),
            ("completionOnly", json!(1)),
        ] {
            let mut invalid_row = row.clone();
            invalid_row[field] = invalid;
            assert!(activity(&invalid_row)?.get("completionOnly").is_none());
        }
        Ok(())
    }

    #[test]
    fn add_folder_validates_one_root_and_its_native_proof() -> Result<()> {
        let (path, other) = if cfg!(windows) {
            (r"C:\approved\project", r"C:\approved\other")
        } else {
            ("/approved/project", "/approved/other")
        };
        let params = json!({"roots":[{"path":path}]});
        validate_action("add_folder", &params)?;
        for invalid in [
            json!({}),
            json!({"roots":[]}),
            json!({"roots":[{"path":path},{"path":other}]}),
            json!({"roots":[{"path":"../outside"}]}),
            json!({"roots":[{"path":path,"role":"manual"}]}),
            json!({"roots":[{"path":path,"allowedFiles":["save.dat"]}]}),
            json!({"roots":[{"path":path}],"appId":"unapproved-app"}),
            json!({"roots":[{"path":path}],"softwareId":"other-scope"}),
            json!({"roots":[{"path":path}],"attribution":"software"}),
            json!({"roots":[{"path":path}],"providerId":null}),
        ] {
            assert!(
                validate_action("add_folder", &invalid).is_err(),
                "{invalid}"
            );
        }

        let mut params = params;
        params["providerId"] = json!("provider-test");
        params["_scopeFingerprint"] = json!("a".repeat(64));
        let proof = json!({"path":path,"kind":"directory","identity":{"device":1,"fileId":[2,0]}});
        params["_approvedPaths"] = json!([proof]);
        validate_action("add_folder", &params)?;
        params["_approvedPaths"] = json!([proof, proof]);
        assert!(validate_action("add_folder", &params).is_err());
        params["_approvedPaths"] = json!([proof]);
        params["_approvedPaths"][0]["path"] = json!(other);
        assert!(validate_action("add_folder", &params).is_err());
        params["_approvedPaths"] = json!([{
            "path":path, "kind":"file", "identity":{"device":1,"fileId":[2,0]},
            "stamp":quicksave_platform::FileStamp {
                device: 1,
                file_id: [2, 0],
                size: 0,
                modified_seconds: 0,
                modified_nanoseconds: 0,
                changed_seconds: 0,
                changed_nanoseconds: 0,
            },
            "parentIdentity":{"device":1,"fileId":[3,0]},
        }]);
        assert!(validate_action("add_folder", &params)
            .unwrap_err()
            .to_string()
            .contains("exact selected directory"));
        Ok(())
    }

    #[test]
    fn software_copies_only_explicit_native_attribution() -> Result<()> {
        let mut native = json!({
            "id":"manual-test", "appId":"quicksave.manual.test", "name":"Folder", "tracked":true,
            "sourceIdentity":{"app_id":"private-app-id"},
        });
        assert!(software(&native)?.get("attribution").is_none());
        for classification in ["software", "unassigned"] {
            native["attribution"] = json!(classification);
            let projected = software(&native)?;
            assert_eq!(projected["attribution"], classification);
            assert!(projected.get("sourceIdentity").is_none());
        }
        native["attribution"] = json!("guessed-owner");
        assert!(software(&native)?.get("attribution").is_none());
        native["attribution"] = json!("software");
        native["verificationPending"] = json!(true);
        assert!(software(&native)?.get("attribution").is_none());
        native["verificationPending"] = json!(false);
        native["tracked"] = json!(false);
        assert!(software(&native)?.get("attribution").is_none());
        Ok(())
    }

    #[test]
    fn files_preserves_only_consistent_native_entry_kinds() -> Result<()> {
        let mut listing = json!({"files":[{
            "id":"fixture-node", "name":"save.dat", "path":"save.dat", "size":0,
            "directory":false, "linkTarget":"private-target",
        }]});
        assert!(files(&listing, 1)?["files"][0].get("kind").is_none());
        for (directory, kind) in [(false, "file"), (false, "symlink"), (true, "directory")] {
            listing["files"][0]["directory"] = json!(directory);
            listing["files"][0]["kind"] = json!(kind);
            let projected = files(&listing, 1)?;
            assert_eq!(projected["files"][0]["kind"], kind);
            assert!(projected["files"][0].get("linkTarget").is_none());
        }
        for kind in ["file", "unknown"] {
            listing["files"][0]["kind"] = json!(kind);
            assert!(files(&listing, 1)?["files"][0].get("kind").is_none());
        }
        Ok(())
    }

    #[test]
    fn files_projects_only_explicit_display_owners_for_current_regular_files() -> Result<()> {
        let mut listing = json!({"files":[{
            "id":"fixture-node", "name":"save.dat", "path":"save.dat", "size":10,
            "directory":false, "kind":"file", "status":"new", "appId":"storage-key-only",
        }]});
        assert!(files(&listing, 1)?["files"][0]
            .get("softwareOwner")
            .is_none());
        listing["files"][0]["softwareOwner"] = Value::Null;
        assert_eq!(
            files(&listing, 1)?["files"][0].get("softwareOwner"),
            Some(&Value::Null)
        );

        let owner = json!({"id":"desktop:fixture", "name":"Fixture editor"});
        listing["files"][0]["softwareOwner"] = owner.clone();
        listing["files"][0]["softwareOwner"]["privateEvidence"] = json!("not a DTO field");
        assert_eq!(files(&listing, 1)?["files"][0]["softwareOwner"], owner);
        for (directory, kind, status) in [
            (true, "directory", "new"),
            (false, "symlink", "changed"),
            (false, "file", "deleted"),
            (false, "file", "unknown"),
            (false, "missing", "saved"),
        ] {
            listing["files"][0]["directory"] = json!(directory);
            listing["files"][0]["kind"] = json!(kind);
            listing["files"][0]["status"] = json!(status);
            assert!(files(&listing, 1)?["files"][0]
                .get("softwareOwner")
                .is_none());
        }
        listing["files"][0]["kind"] = json!("file");
        for malformed in [
            json!("Fixture editor"),
            json!({"name":"Fixture editor"}),
            json!({"id":"/private/path", "name":"Fixture editor"}),
            json!({"id":"desktop:fixture", "name":"\n"}),
            json!({"id":"desktop:fixture", "name":"x".repeat(513)}),
        ] {
            listing["files"][0]["softwareOwner"] = malformed;
            assert!(files(&listing, 1)?["files"][0]
                .get("softwareOwner")
                .is_none());
        }
        Ok(())
    }

    #[test]
    fn files_project_registry_attribution_without_exposing_its_registry_id() -> Result<()> {
        let registry_id = r"windows-registry:HKEY_LOCAL_MACHINE:software\microsoft\windows\currentversion\uninstall\fixture";
        let mut listing = json!({"files":[{
            "id":"fixture-node", "name":"save.dat", "path":"save.dat", "size":10,
            "directory":false, "kind":"file", "status":"new",
            "softwareOwner":{"id":registry_id,"name":"Registry fixture"},
        }]});
        let page = files(&listing, 1)?;
        let owner = &page["files"][0]["softwareOwner"];
        assert_eq!(owner["name"], "Registry fixture");
        let display_id = id(owner, "id")?;
        assert_ne!(display_id, registry_id);
        assert!(!page.to_string().contains("HKEY_LOCAL_MACHINE"));
        assert_eq!(files(&listing, 1)?, page, "display ID must be stable");
        listing["files"][0]["softwareOwner"]["id"] =
            json!(r"windows-registry:HKEY_LOCAL_MACHINE:software\private\fixture");
        assert!(files(&listing, 1)?["files"][0]
            .get("softwareOwner")
            .is_none());
        Ok(())
    }

    #[test]
    fn software_projects_index_history_only_while_verification_is_pending() -> Result<()> {
        let mut native = json!({
            "id": "app-test", "name": "Test app", "status": "saved", "previouslyIndexed": true,
            "tracked": true, "autosave": true, "dirty": true, "localIndexReady": true,
            "manualUploadReady": true, "providerId": "provider-test", "fileCount": 25,
            "logicalBytes": 4096, "refreshRecommended": true,
        });
        assert!(software(&native)?.get("previouslyIndexed").is_none());
        assert_eq!(software(&native)?["refreshRecommended"], true);
        native["refreshRecommended"] = json!("true");
        assert!(software(&native)?.get("refreshRecommended").is_none());
        native["refreshRecommended"] = json!(true);

        native["verificationPending"] = json!(true);
        native["startupReadOnly"] = json!(true);
        native["roots"] = json!([{"id": "root-test", "path": "private-path"}]);
        assert_eq!(
            software(&native)?,
            json!({
                "id": "app-test", "name": "Test app", "status": "checking",
                "verificationPending": true, "previouslyIndexed": true,
                "tracked": false, "autosave": false, "dirty": false,
            })
        );
        native["previouslyIndexed"] = json!(false);
        assert_eq!(software(&native)?["previouslyIndexed"], false);
        native["previouslyIndexed"] = json!("true");
        assert!(software(&native)?.get("previouslyIndexed").is_none());
        Ok(())
    }

    #[test]
    fn authorization_pending_apps_remain_visible_without_exposing_source_authority() -> Result<()> {
        let projected = software(&json!({
            "id":"indexed-app", "name":"Indexed app",
            "tracked":false, "status":"needs_authorization",
            "authorizationPending":true, "previouslyIndexed":true,
            "manualUploadReady":true, "autosave":true,
            "roots":[{"id":"private-root","path":"/private/source"}],
            "bundle":{"private":"index"}, "fileCount":100, "logicalBytes":9000,
        }))?;
        assert_eq!(
            projected,
            json!({
                "id":"indexed-app", "name":"Indexed app", "status":"checking",
                "verificationPending":true, "previouslyIndexed":true,
                "tracked":false, "autosave":false, "dirty":false,
            })
        );
        Ok(())
    }

    #[test]
    fn software_projects_only_the_full_scope_capture_boolean() -> Result<()> {
        let mut native = json!({
            "id": "app-test", "name": "Test app", "tracked": true,
            "fullScopeCaptureBlocked": true, "manualUploadReady": true,
            "autoEnrollment": {"unresolvedRoots": [{"nativeError": "private details"}]},
        });
        let projected = software(&native)?;
        assert_eq!(projected["fullScopeCaptureBlocked"], true);
        assert_eq!(projected["manualUploadReady"], true);
        assert!(projected.get("autoEnrollment").is_none());

        native["fullScopeCaptureBlocked"] = json!(false);
        assert_eq!(software(&native)?["fullScopeCaptureBlocked"], false);
        native["fullScopeCaptureBlocked"] = json!({"nativeError": "private details"});
        assert!(software(&native)?.get("fullScopeCaptureBlocked").is_none());
        native["fullScopeCaptureBlocked"] = json!(true);
        native["verificationPending"] = json!(true);
        assert!(software(&native)?.get("fullScopeCaptureBlocked").is_none());
        Ok(())
    }
}
