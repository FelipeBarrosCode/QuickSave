// SPDX-License-Identifier: GPL-3.0-only
//! Native gateway for the software/provider workspace. No command accepts a
//! caller-supplied approval flag or replacement parameters when spending a grant.

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use quicksave_control::{
    approval::validate_uuid,
    runtime::{asynchronous, AppState, Lane},
    workspace::{validate_query, Action, Request, Ticket, TicketStore, WorkspaceProofs},
};
use quicksave_service::{UploadTrace, WorkspaceService};
use quicksave_state::WorkspaceStore;
use serde_json::{json, Value};
use tauri::{Manager, State};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tokio::sync::OnceCell;

#[derive(Default)]
pub struct WorkspaceHost {
    service: OnceCell<Arc<WorkspaceService>>,
    // Serializes service initialization with the explicit pre-worker migration.
    startup: tokio::sync::Mutex<()>,
    service_started: AtomicBool,
    #[cfg(debug_assertions)]
    isolated_vault: quicksave_state::MemoryVault,
    tickets: Mutex<TicketStore<WorkspaceProofs>>,
    background_enabled: AtomicBool,
    shutdown: AtomicU8,
}

impl WorkspaceHost {
    async fn service(&self) -> Result<Arc<WorkspaceService>, String> {
        let _startup = self.startup.lock().await;
        self.service_started.store(true, Ordering::Release);
        self.service
            .get_or_try_init(|| async {
                let (data, home) = workspace_directories()?;
                #[cfg(debug_assertions)]
                if std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_some() {
                    #[cfg(target_os = "linux")]
                    if host_discovery_preview() {
                        return WorkspaceService::open_host_discovery_preview(
                            &data,
                            &home,
                            self.isolated_vault.clone(),
                        )
                        .await
                        .map_err(public_error);
                    }
                    return WorkspaceService::open_isolated_with_vault(
                        &data,
                        &home,
                        Arc::new(self.isolated_vault.clone()),
                    )
                    .await
                    .map_err(public_error);
                }
                WorkspaceService::open(&data, &home)
                    .await
                    .map_err(public_error)
            })
            .await
            .cloned()
    }

    fn migration_available(&self) -> Result<(), String> {
        if self.service_started.load(Ordering::Acquire)
            || self.service.get().is_some()
            || self.shutdown.load(Ordering::Acquire) != 0
        {
            return Err("Restart QuickSave before migrating secrets. Migration is available only before workspace workers start.".into());
        }
        Ok(())
    }

    /// Opening private state and reading its format/scope performs no vault IO.
    /// Development launches always inject a synthetic vault, never OS entries.
    fn local_store(&self) -> Result<WorkspaceStore, String> {
        let (data, _) = workspace_directories()?;
        #[cfg(debug_assertions)]
        if std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_some() {
            return WorkspaceStore::open_with_vault(&data, Arc::new(self.isolated_vault.clone()))
                .map_err(local_store_open_error);
        }
        WorkspaceStore::open(&data).map_err(local_store_open_error)
    }

    /// Called only from native lifecycle callbacks: no filesystem or vault IO.
    pub fn shutdown_blocked(&self) -> bool {
        self.service
            .get()
            .is_some_and(|service| service.shutdown_blocked())
    }

    pub fn background_enabled(&self) -> bool {
        self.background_enabled.load(Ordering::Acquire)
    }

    fn observe_dashboard(&self, value: &Value) {
        if let Some(enabled) = value
            .pointer("/summary/autosaveEnabled")
            .and_then(Value::as_u64)
        {
            // This controls only whether closing a window hides it. It grants
            // no filesystem or upload authority; the signed worker scope does.
            self.background_enabled
                .store(enabled > 0, Ordering::Release);
        }
    }

    pub fn shutdown_complete(&self) -> bool {
        self.shutdown.load(Ordering::Acquire) == 2
    }

    /// The GUI callback only starts this owned asynchronous join. No worker
    /// joins, vault reads or filesystem operations run on the GUI thread.
    pub fn begin_shutdown(self: Arc<Self>, app: tauri::AppHandle, state: Arc<AppState>) {
        if self
            .shutdown
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        tauri::async_runtime::spawn(async move {
            let result = match self.service.get() {
                Some(service) => service.shutdown().await,
                None => Ok(()),
            };
            if result.is_ok() {
                self.shutdown.store(2, Ordering::Release);
                app.exit(0);
            } else {
                // Queued autosave can race the first atomic close check. Keep
                // the app alive and let the admitted work reach a known state.
                state.resume_after_failed_shutdown();
                self.shutdown.store(0, Ordering::Release);
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
        });
    }
}

#[cfg(all(target_os = "linux", debug_assertions))]
pub(crate) fn host_discovery_preview() -> bool {
    std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_some()
        && std::env::var_os("QUICKSAVE_DEV_HOST_DISCOVERY").as_deref()
            == Some(std::ffi::OsStr::new("1"))
}

fn workspace_directories() -> Result<(PathBuf, PathBuf), String> {
    #[cfg(debug_assertions)]
    if let Some(directory) = std::env::var_os("QUICKSAVE_DEV_WORKSPACE") {
        if quicksave_state::fresh_mac_workspace() {
            return Err(
                "Choose either the isolated test workspace or the fresh macOS workspace.".into(),
            );
        }
        let root = PathBuf::from(directory);
        let temporary = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| "Native temporary-directory discovery failed".to_owned())?;
        // Explicit isolated development launch only. Never let a test override
        // point at a No Land checkout, real home, or production application data.
        if !root.is_absolute()
            || root == temporary
            || !root.starts_with(&temporary)
            || root.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(
                "The isolated development workspace must be inside the native temporary directory"
                    .into(),
            );
        }
        quicksave_platform::ensure_private_directory(&root).map_err(|error| {
            initialization_error(
                error,
                "The isolated development workspace is not a private real directory",
            )
        })?;
        let data = root.join("data");
        let home = root.join("home");
        quicksave_platform::ensure_private_directory(&data)
            .map_err(|error| initialization_error(error, "Isolated native data creation failed"))?;
        quicksave_platform::ensure_private_directory(&home)
            .map_err(|error| initialization_error(error, "Isolated native home creation failed"))?;
        return Ok((data, home));
    }
    let directories = quicksave_platform::app_directories().map_err(|error| {
        initialization_error(error, "Native QuickSave directories are unavailable")
    })?;
    let data = directories
        .get("data")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or_else(|| "Native QuickSave data directory is unavailable".to_owned())?;
    let home = quicksave_platform::home_directory()
        .map_err(|_| "Native account home directory is unavailable".to_owned())?;
    let data = if let Some(profile) = quicksave_state::mac_staging_profile() {
        data.with_file_name(&profile.directory)
    } else if quicksave_state::fresh_mac_workspace() {
        data.with_file_name("QuickSave Local")
    } else {
        data
    };
    Ok((data, home))
}

const WINDOWS_DURABILITY_ERROR: &str = "Windows durable writes require volume-flush permission for the NTFS/ReFS volume. For normal-mode writes, ask your administrator to set up and start the QuickSave volume-flush service for this volume and Windows account; do not treat this operation as saved.";
const WINDOWS_FLUSH_FAILED: &str = "The actual Windows volume flush failed or could not be verified; durability was not established. Ask your administrator to check the QuickSave volume-flush service and the local volume before retrying. Do not treat this operation as saved.";

fn durability_error(error: &anyhow::Error) -> Option<&'static str> {
    #[cfg(windows)]
    if let Some(reason) = error.downcast_ref::<quicksave_platform::WindowsVolumeFlushError>() {
        return Some(match reason {
            quicksave_platform::WindowsVolumeFlushError::OpenVolume => WINDOWS_DURABILITY_ERROR,
            quicksave_platform::WindowsVolumeFlushError::FlushVolume => WINDOWS_FLUSH_FAILED,
        });
    }
    error.chain().find_map(|cause| {
        let text = cause.to_string().to_ascii_lowercase();
        if text.contains("cannot obtain actual ntfs/refs namespace durability barrier")
            && text.contains("volume flush permission required")
        {
            Some(WINDOWS_DURABILITY_ERROR)
        } else if text.contains("actual native volume flush failed; durability not established") {
            Some(WINDOWS_FLUSH_FAILED)
        } else {
            None
        }
    })
}

fn initialization_error(error: anyhow::Error, fallback: &'static str) -> String {
    durability_error(&error).unwrap_or(fallback).to_owned()
}

fn local_store_open_error(error: anyhow::Error) -> String {
    local_store_error(error, "Local workspace initialization failed")
}

fn local_vault_status_error(error: anyhow::Error) -> String {
    local_store_error(error, "Local vault format inspection failed")
}

// Match native diagnostics throughout the chain, but emit only static text.
// In particular, "open native no-reparse component" is an open context, not
// evidence that the entry is a reparse point.
fn local_store_error(error: anyhow::Error, stage: &'static str) -> String {
    let has = |patterns: &[&str]| {
        error.chain().any(|cause| {
            let text = cause.to_string().to_ascii_lowercase();
            patterns.iter().any(|pattern| text.contains(pattern))
        })
    };
    let detail = if let Some(message) = durability_error(&error) {
        message
    } else if has(&[
        "open private state lock",
        "lock workspace state",
        "workspace state lock poisoned",
        "lock private native configuration",
        "native configuration lock",
        "state lock inode",
        "open native no-reparse component: \"state.lock\"",
    ]) {
        "QuickSave could not open, lock, or revalidate state.lock. Close other QuickSave instances and ask your administrator to check this account's private lock-file ownership and read/write permissions. Do not delete or replace the lock file while QuickSave is running."
    } else if has(&["workspace state.json has invalid or unknown fields"]) {
        "The local state.json has invalid JSON or unknown fields. Preserve the file and restore a known-good compatible backup; do not edit credentials or reset state to bypass validation."
    } else if has(&["unsupported workspace state version"]) {
        "The local state.json version is unsupported. Use a compatible QuickSave version or restore a compatible backup; do not change the version field manually."
    } else if has(&["workspace state disappeared", "state.json disappeared"]) {
        "The local state.json disappeared after initialization. Close other QuickSave instances and check for external removal or restore a known-good backup before retrying."
    } else if has(&[
        "private configuration changed",
        "private configuration name changed",
        "state.json changed",
        "state.json was replaced",
        "workspace state changed",
        "pinned state directory changed",
        "state directory namespace was replaced",
        "private entry changed during native acl verification",
        "durability volume changed",
        "staged private configuration changed",
        "root identity changed",
        "root ancestor was replaced",
    ]) {
        "The local state, directory, or volume changed during verification. Close other QuickSave instances and stop external changes to the local workspace before retrying; do not treat an interrupted write as saved."
    } else if has(&[
        "protected dacl and current-user owner",
        "private dacl",
        "nonprivate acl entry",
        "native owner/dacl",
        "native security descriptor",
        "private security descriptor",
        "current-user security descriptor",
        "state directory is not private to the current user",
    ]) {
        "Local workspace ownership or private ACL verification failed. Ask your administrator to verify the current-user owner and protected current-user-only permissions on the workspace directory and files. Do not broaden permissions or bypass privacy checks."
    } else if has(&[
        "symlinks, reparse points, and device files are unsupported",
        "requested reparse; completion was not established",
        "invalid native hard-link count",
    ]) {
        "The local workspace contains an unsupported link, reparse point, or device entry. Use a real private local directory and regular files; ask your administrator to review the path without bypassing link checks."
    } else if has(&[
        "invalid root path",
        "root path must be unicode",
        "absolute root must be unicode",
        "absolute root exceeds path limit",
        "unc, device, and non-disk roots are unsupported",
        "root must resolve to an absolute local disk path",
        "invalid windows path component",
        "private configuration directory must be absolute",
        "workspace data directory must be absolute",
        "workspace data directory exceeds path limit",
        "private durability requires local ntfs or refs",
        "filesystem does not report persistent acls",
    ]) {
        "The local workspace path or filesystem is unsupported. Check that application data uses a valid private local directory on a filesystem supporting native privacy and durability (NTFS/ReFS on Windows)."
    } else if has(&[
        "state.json exceeds 8 mib",
        "private configuration exceeds read limit",
    ]) {
        "The local state.json exceeds the supported size limit. Preserve it and restore a known-good supported backup; do not truncate the file."
    } else if error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied)
    }) {
        "Access to the local workspace was denied. Ask your administrator to check this account's directory and file permissions without broadening private access."
    } else {
        "The local store could not be safely verified. Preserve the workspace and report this stage to support; no raw filesystem or credential details are exposed."
    };
    format!("{stage}: {detail}")
}

// Never forward raw vault, OAuth, provider HTTP or subprocess errors into the
// webview. Validation errors are separately constructed by our pure policies.
fn public_error(error: anyhow::Error) -> String {

    if let Some(reason) = error.downcast_ref::<quicksave_service::IsolatedProviderConnection>() {
        return reason.to_string();
    }
    if let Some(message) =
        durability_error(&error).or_else(|| quicksave_service::provider_health_diagnostic(&error))
    {
        return message.into();
    }
    let text = error.to_string().to_ascii_lowercase();
    if text == "existing native history is unavailable; new data operations remain blocked" {
        "QuickSave could not open the saved operation history. No new transfer was started. Quit and reopen QuickSave, then check Activity.".into()
    } else if text == "a storage operation is already active; retry after it completes" {
        "Another storage operation is still active. Wait for it to finish in Activity before starting a new one.".into()
    } else if text == "a native operation needs durable finalization; keep quicksave open" {
        "An earlier storage operation still needs to finish saving its result. Keep QuickSave open and check Activity.".into()
    } else if text == "create a fresh deletion preview before requesting native confirmation"
        || text == "deletion preview scope changed or expired; create a new preview"
    {
        "This deletion preview expired or was already used. Check Activity, then refresh the backup list to review a new selection.".into()
    } else if text.contains("no eligible native enrollment bases are available") {
        "App tracking could not start because no eligible application directories are accessible. Check that the application directories exist and QuickSave has filesystem permission, then enable or refresh app tracking and approve the native request again.".into()
    } else if text.contains("unsupported") || text.contains("not supported") {
        "This operation is not supported by the current native engine on this platform.".into()
    } else if text.contains("read-only") || text.contains("read only") {
        "This connection is read-only. Explicitly allow uploads before changing cloud data.".into()
    } else if text.contains("rclone") && (text.contains("not found") || text.contains("missing")) {
        "QuickSave’s bundled rclone is unavailable. Reinstall QuickSave or rebuild it with the bundled helper.".into()
    } else if text.contains("scope") || text.contains("identity") || text.contains("grant") {
        "The approved software, provider, or file identity changed. Review it and request a new native approval.".into()
    } else {
        "QuickSave could not complete this request. Check the connection and approved selection; no automatic retry was started.".into()
    }
}

#[cfg(test)]
mod public_error_tests {
    use super::{durability_error, initialization_error, public_error, WINDOWS_DURABILITY_ERROR};

    #[test]
    fn local_store_errors_classify_native_chains_without_exposing_details() {
        let cases = [
            ("private entry must have a protected DACL and current-user owner", "ownership or private ACL"),
            ("private DACL must contain exactly one explicit allow ACE", "ownership or private ACL"),
            ("unsupported, inherited, or nonprivate ACL entry", "ownership or private ACL"),
            ("read valid native owner/DACL", "ownership or private ACL"),
            ("invalid root path", "path or filesystem is unsupported"),
            ("UNC, device, and non-disk roots are unsupported", "path or filesystem is unsupported"),
            ("private durability requires local NTFS or ReFS", "path or filesystem is unsupported"),
            ("symlinks, reparse points, and device files are unsupported", "unsupported link, reparse point"),
            ("open native no-reparse component: \"state.lock\"", "could not open, lock, or revalidate state.lock"),
            ("lock private native configuration", "could not open, lock, or revalidate state.lock"),
            ("open private state lock", "could not open, lock, or revalidate state.lock"),
            ("workspace state lock poisoned", "could not open, lock, or revalidate state.lock"),
            ("native configuration lock inode was replaced", "could not open, lock, or revalidate state.lock"),
            ("workspace state.json has invalid or unknown fields", "invalid JSON or unknown fields"),
            ("unsupported workspace state version", "state.json version is unsupported"),
            ("state.json exceeds 8 MiB", "exceeds the supported size limit"),
            ("workspace state disappeared", "state.json disappeared after initialization"),
            ("private configuration changed during read", "changed during verification"),
            ("private configuration name changed during read", "changed during verification"),
            ("published private configuration changed during durability check", "changed during verification"),
            ("root ancestor was replaced", "changed during verification"),
            ("cannot obtain actual NTFS/ReFS namespace durability barrier (volume flush permission required)", "require volume-flush permission"),
            ("actual native volume flush failed; durability not established", "actual Windows volume flush failed"),
            ("unknown native failure", "local store could not be safely verified"),
        ];
        for (native, expected) in cases {
            for (map, stage) in [
                (
                    super::local_store_open_error as fn(anyhow::Error) -> String,
                    "Local workspace initialization failed",
                ),
                (
                    super::local_vault_status_error,
                    "Local vault format inspection failed",
                ),
            ] {
                let message = map(anyhow::anyhow!(
                    "{native}: private-path private-token os error 5"
                )
                .context("secret-context"));
                assert!(message.starts_with(stage), "{message}");
                assert!(message.contains(expected), "{native}: {message}");
                for private in [
                    "private-path",
                    "private-token",
                    "secret-context",
                    "os error 5",
                ] {
                    assert!(!message.contains(private), "{message}");
                }
                assert!(!message.contains("Check the connection"));
            }
        }
    }

    #[test]
    fn local_store_permission_errors_respect_lock_context_and_not_open_reparse_wording() {
        let denied = || {
            anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "private-path private-token",
            ))
        };
        let lock = super::local_store_open_error(
            denied()
                .context("open native no-reparse component: \"state.lock\"")
                .context("secret-context"),
        );
        assert!(lock.contains("state.lock"));
        assert!(!lock.contains("unsupported link"));
        let file = super::local_vault_status_error(
            denied().context("open native no-reparse component: \"state.json\""),
        );
        assert!(file.contains("Access to the local workspace was denied"));
        assert!(!file.contains("unsupported link"));
        assert!(!file.contains("private-token"));
        let unknown = super::local_store_open_error(
            anyhow::anyhow!("private-token")
                .context("open native no-reparse component: \"private-path\""),
        );
        assert!(unknown.contains("local store could not be safely verified"));
        assert!(!unknown.contains("private-path"));
        assert!(!unknown.contains("private-token"));
    }

    #[cfg(all(windows, debug_assertions))]
    #[test]
    fn isolated_tracking_is_rejected_before_directory_approval() {
        for action in ["enable_app_tracking", "refresh_app_tracking"] {
            let message = super::validate_isolated_tracking(action, true).unwrap_err();
            assert!(message.contains("isolated development window"));
            assert!(message.contains("additional filesystem permissions will not enable"));
            assert!(super::validate_isolated_tracking(action, false).is_ok());
        }
        assert!(super::validate_isolated_tracking("setup_local_tracking", true).is_ok());
    }

    #[test]
    fn volume_flush_denial_survives_context_without_exposing_raw_details() {
        fn denial() -> anyhow::Error {
            anyhow::anyhow!("cannot obtain actual NTFS/ReFS namespace durability barrier (volume flush permission required): Access is denied. (os error 5) private-path private-token")
                .context("Initializing private workspace secret-context")
        }
        assert_eq!(public_error(denial()), WINDOWS_DURABILITY_ERROR);
        assert_eq!(
            initialization_error(denial(), "Initialization failed"),
            WINDOWS_DURABILITY_ERROR
        );
        assert_eq!(durability_error(&denial()), Some(WINDOWS_DURABILITY_ERROR));
        assert!(WINDOWS_DURABILITY_ERROR.contains("do not treat this operation as saved"));
        for private in [
            "private-path",
            "private-token",
            "secret-context",
            "os error 5",
        ] {
            assert!(!public_error(denial()).contains(private));
        }
        let unrelated = anyhow::anyhow!("Access is denied. (os error 5)");
        assert_eq!(durability_error(&unrelated), None);
        assert_eq!(
            initialization_error(unrelated, "Initialization failed"),
            "Initialization failed"
        );
    }

    #[test]
    fn missing_enrollment_bases_offer_static_guidance_without_raw_details() {
        let message = public_error(anyhow::anyhow!(
            "No eligible native enrollment bases are available: private-path private-token"
        ));
        assert!(message.contains("application directories"));
        assert!(message.contains("filesystem permission"));
        assert!(message.contains("approve the native request again"));
        assert!(!message.contains("private-path"));
        assert!(!message.contains("private-token"));
        let unknown = public_error(anyhow::anyhow!("private worker error private-token"));
        assert!(unknown.starts_with("QuickSave could not complete this request."));
        assert!(!unknown.contains("private-token"));
    }
}

fn execute_vault_migration(
    store: &WorkspaceStore,
    ticket: Ticket<WorkspaceProofs>,
) -> Result<Value, String> {
    execute_vault_migration_with_backend(store, ticket, None)
}

fn execute_vault_migration_with_backend(
    store: &WorkspaceStore,
    ticket: Ticket<WorkspaceProofs>,
    approved_native_directory: Option<&std::path::Path>,
) -> Result<Value, String> {
    let action = ticket.request.action();
    if !is_local_vault_action(action) {
        return Err("Native vault setup requires its exact native ticket".into());
    }
    let scope = store
        .encrypted_vault_migration_scope()
        .map_err(public_error)?;
    ticket.verify(&scope).map_err(public_error)?;
    let approved = ticket.request.native_scope();
    let generation = approved["generation"]
        .as_u64()
        .ok_or_else(|| "Native migration generation is unavailable".to_owned())?;
    let identity = approved["workspaceIdentity"]
        .as_str()
        .ok_or_else(|| "Native migration identity is unavailable".to_owned())?;
    // Recheck original ticket generation/root under the held OS lock before
    // any vault IO. No reset or legacy fallback on failure. OS prompt behavior
    // is controlled by the OS; a single prompt is not guaranteed.
    let result = match (action, approved_native_directory) {
        (Action::SetupLocalTracking, Some(directory)) => {
            WorkspaceStore::setup_local_tracking_with_native_authorization(
                directory, generation, identity,
            )
        }
        (Action::AuthorizeTrackingStorage, Some(directory)) => {
            WorkspaceStore::authorize_tracking_storage_with_native_authorization(
                directory, generation, identity,
            )
        }
        (Action::SetupLocalTracking, None) => {
            store.setup_local_tracking_scoped(generation, identity)
        }
        (Action::AuthorizeTrackingStorage, None) => {
            store.authorize_tracking_storage_scoped(generation, identity)
        }
        (Action::ReconnectWorkspace, Some(directory)) => {
            WorkspaceStore::reconnect_workspace_with_native_authorization(
                directory, generation, identity,
            )
        }
        (Action::ReconnectWorkspace, None) => {
            store.reconnect_workspace_scoped(generation, identity)
        }
        (Action::MigrateVault, Some(directory)) => {
            WorkspaceStore::migrate_with_native_authorization(directory, generation, identity)
        }
        (Action::MigrateVault, None) => {
            store.migrate_to_encrypted_state_scoped(generation, identity)
        }
        _ => unreachable!("local vault action checked before vault access"),
    };
    result.map_err(|error| {
        // Keychain may only reveal the binding after interactive approval.
        if action == Action::AuthorizeTrackingStorage
            && WorkspaceStore::is_workspace_binding_error(&error)
        {
            return "different_workspace".to_owned();
        }
        let message = durability_error(&error)
            .map(str::to_owned)
            .unwrap_or_else(|| quicksave_state::migration_error_message(&error));
        // Only fixed phase/reason labels and an optional numeric OS status.
        // Never print the raw backend error, account, or credential value.
        eprintln!("[QuickSave migration] {message}");
        message
    })
}

fn is_local_vault_action(action: Action) -> bool {
    matches!(
        action,
        Action::MigrateVault
            | Action::SetupLocalTracking
            | Action::AuthorizeTrackingStorage
            | Action::ReconnectWorkspace
    )
}

fn is_connection_transfer(action: Action) -> bool {
    matches!(
        action,
        Action::CopyConnectionToken | Action::ImportConnectionToken
    )
}

fn transfer_connections(
    store: &WorkspaceStore,
    ticket: Ticket<WorkspaceProofs>,
) -> Result<Value, String> {
    let scope = store.connection_transfer_scope().map_err(public_error)?;
    ticket.verify(&scope).map_err(public_error)?;
    let params = ticket.request.params();
    let pass = params["passphrase"].as_str().ok_or("Missing passphrase")?;
    let count = match ticket.request.action() {
        Action::CopyConnectionToken => {
            let (encrypted, count) = store.export_connection_token(&scope, pass)
                .map_err(|_| "Could not export every saved connection. Check local secret storage and connection settings.")?;
            copy_connection_token(encrypted)
                .map_err(|_| "Could not copy the token to the clipboard.")?;
            count
        }
        Action::ImportConnectionToken => {
            let token = params["token"].as_str().ok_or("Missing transfer token")?;
            store.import_connection_token(&scope, token, pass)
                .map_err(|_| "Could not import connections. Check the token, passphrase and local secret storage.")?
        }
        _ => return Err("Invalid connection transfer approval".into()),
    };
    Ok(json!({"count":count}))
}

// Desktop clipboard behavior shared with No Land's services/clipboard.rs.
fn copy_connection_token(token: String) -> Result<(), arboard::Error> {
    use arboard::Clipboard;
    let mut clipboard = Clipboard::new()?;
    #[cfg(target_os = "linux")]
    {
        use arboard::SetExtLinux;
        // X11 needs a live selection owner until another app replaces the text.
        static OWNER: Mutex<Option<Clipboard>> = Mutex::new(None);
        clipboard.set().exclude_from_history().text(token)?;
        *OWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(clipboard);
    }
    #[cfg(target_os = "macos")]
    {
        use arboard::SetExtApple;
        clipboard.set().exclude_from_history().text(token)?;
    }
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        clipboard.set().exclude_from_monitoring().text(token)?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    return Err(arboard::Error::ClipboardNotSupported);
    Ok(())
}

#[cfg(all(windows, debug_assertions))]
fn validate_isolated_tracking(action: &str, isolated: bool) -> Result<(), String> {
    if isolated && matches!(action, "enable_app_tracking" | "refresh_app_tracking") {
        return Err("Installed-app scanning is disabled in this isolated development window. It uses an empty temporary workspace, not your real application directories. Close this window and launch QuickSave normally to review and approve scanning your installed apps; additional filesystem permissions will not enable scanning in isolated mode.".into());
    }
    Ok(())
}

#[cfg(debug_assertions)]
fn validate_isolated_selection(params: &Value) -> Result<(), String> {
    let Some(directory) = std::env::var_os("QUICKSAVE_DEV_WORKSPACE") else {
        return Ok(());
    };
    let root = PathBuf::from(directory);
    let check = |value: &Value| -> Result<(), String> {
        let path = value
            .as_str()
            .ok_or_else(|| "Invalid isolated native path".to_owned())?;
        let path = std::path::Path::new(path);
        if !path.is_absolute()
            || !path.starts_with(&root)
            || path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err("The isolated development app can inspect only synthetic paths inside its development workspace.".into());
        }
        Ok(())
    };
    if let Some(value) = params.get("destination") {
        check(value)?;
    }
    for value in params
        .get("paths")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        check(value)?;
    }
    for value in params
        .get("roots")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        check(&value["path"])?;
    }
    Ok(())
}

#[tauri::command]
pub async fn workspace_query(
    state: State<'_, Arc<AppState>>,
    host: State<'_, Arc<WorkspaceHost>>,
    query: String,
    params: Option<Value>,
) -> Result<Value, String> {
    let params = params.unwrap_or_else(|| json!({}));
    validate_query(&query, &params).map_err(|error| error.to_string())?;

    let host = Arc::clone(host.inner());
    asynchronous(Arc::clone(state.inner()), Lane::Read, async move {
        if query == "vault_status" || query == "vault_readiness" {
            return tokio::task::spawn_blocking(move || {
                #[cfg(windows)]
                {
                    use quicksave_state::WindowsStorageInspection;
                    let (data, _) = workspace_directories()?;
                    let inspection = if query == "vault_readiness" {
                        WindowsStorageInspection::VaultReadiness
                    } else {
                        WindowsStorageInspection::Format
                    };
                    #[cfg(debug_assertions)]
                    let vault = std::env::var_os("QUICKSAVE_DEV_WORKSPACE").map(|_| {
                        Arc::new(host.isolated_vault.clone())
                            as Arc<dyn quicksave_state::CredentialVault>
                    });
                    #[cfg(not(debug_assertions))]
                    let vault = None;
                    if let Some(value) = inspection
                        .read_existing(&data, vault)
                        .map_err(local_vault_status_error)?
                    {
                        return Ok(value);
                    }
                }
                let store = host.local_store()?;
                if query == "vault_readiness" {
                    // Existing root only, strictly noninteractive; never service boot.
                    let readiness = store.encrypted_storage_readiness().map_err(public_error)?;
                    #[cfg(debug_assertions)]
                    if let Some(code) = readiness["issueCode"].as_str() {
                        eprintln!("[QuickSave storage readiness] {code}");
                    }
                    Ok(readiness)
                } else {
                    store
                        .encrypted_vault_status()
                        .map_err(local_vault_status_error)
                }
            })
            .await
            .map_err(|_| "Local vault format inspection did not finish".to_owned())?;
        }
        let value = host
            .service()
            .await?
            .query(&query, params)
            .await
            .map_err(public_error)?;
        host.observe_dashboard(&value);
        Ok(value)
    })
    .await
}

#[tauri::command]
pub async fn workspace_prepare(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    host: State<'_, Arc<WorkspaceHost>>,
    action: String,
    params: Option<Value>,
) -> Result<Value, String> {
    // No selected root, file, keychain item or account is opened by this policy.
    let mut trace = UploadTrace::start(&action, "request_validation");
    let params = params.unwrap_or_else(|| json!({}));
    #[cfg(debug_assertions)]
    validate_isolated_selection(&params)?;
    #[cfg(all(windows, debug_assertions))]
    validate_isolated_tracking(
        &action,
        std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_some(),
    )?;
    let connecting = matches!(action.as_str(), "connect_oauth" | "connect_provider");
    let mut request = Request::new(&action, params).map_err(|error| error.to_string())?;

    let host = Arc::clone(host.inner());
    trace.stage("dialog_admission");
    asynchronous(Arc::clone(state.inner()), Lane::Dialog, async move {
        trace.stage("approval_scope");
        host.tickets
            .lock()
            .map_err(|_| "Native workspace approvals are unavailable".to_owned())?
            .check_capacity(Instant::now())
            .map_err(|error| error.to_string())?;
        let scope = if is_connection_transfer(request.action()) {
            #[cfg(debug_assertions)]
            if std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_some() {
                return Err(
                    "Connection transfer is disabled in an isolated development workspace.".into(),
                );
            }
            let host = Arc::clone(&host);
            tokio::task::spawn_blocking(move || {
                host.local_store()?
                    .connection_transfer_scope()
                    .map_err(public_error)
            })
            .await
            .map_err(|_| "Connection transfer approval failed".to_owned())??
        } else if is_local_vault_action(request.action()) {
            let _startup = host.startup.lock().await;
            host.migration_available()?;
            let host = Arc::clone(&host);
            tokio::task::spawn_blocking(move || {
                host.local_store()?
                    .encrypted_vault_migration_scope()
                    .map_err(public_error)
            })
            .await
            .map_err(|_| "Local migration scope inspection did not finish".to_owned())??
        } else {
            host.service()
                .await?
                .approval_scope(request.action().name(), request.params())
                .await
                .map_err(|error| {
                    if connecting && !error.is::<quicksave_service::IsolatedProviderConnection>() {
                        "Provider destination approval failed".to_owned()
                    } else {
                        public_error(error)
                    }
                })?
        };
        request
            .bind_scope(scope)
            .map_err(|error| error.to_string())?;
        let confirmation = request
            .confirmation_message()
            .map_err(|error| error.to_string())?;
        trace.stage("native_prompt");
        let (request, proof, issued_at, mut trace) = tokio::task::spawn_blocking(move || {
            let window = app
                .get_webview_window("main")
                .ok_or_else(|| "The main QuickSave window is unavailable".to_owned())?;

            let approved = app
                .dialog()
                .message(confirmation)
                .title("Approve QuickSave")
                .parent(&window)
                .buttons(MessageDialogButtons::OkCancel)
                .kind(MessageDialogKind::Warning)
                .blocking_show();
            if !approved {
                return Err("Native authorization canceled; no new access was granted".to_owned());
            }
            let issued_at = Instant::now();
            trace.stage("pin_approved_paths");
            let proof = WorkspaceProofs::pin(&request).map_err(public_error)?;
            Ok((request, proof, issued_at, trace))
        })
        .await
        .map_err(|_| "Native authorization did not finish".to_owned())??;
        trace.stage("issue_ticket");
        let ticket_id = host
            .tickets
            .lock()
            .map_err(|_| "Native workspace approvals are unavailable".to_owned())?
            .issue(request, proof, issued_at)
            .map_err(|error| error.to_string())?;
        trace.complete();
        Ok(json!({"ticketId":ticket_id}))
    })
    .await
}

#[cfg(all(target_os="macos",debug_assertions,feature="faststore-staging"))]
#[path="managed_dialog.rs"]
mod managed_dialog;

// A single admitted operation owns native consent and key entry. No ticket,
// code, grant or replacement scope makes a round trip through the renderer.
#[tauri::command]
pub async fn managed_key_setup(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    host: State<'_, Arc<WorkspaceHost>>,
    provider_id: String,
    mode: String,
) -> Result<Value, String> {
    #[cfg(all(target_os = "macos", debug_assertions, feature = "faststore-staging"))]
    {
        let enroll = match mode.as_str() {
            "enroll_faststore" => true,
            "recover_faststore" => false,
            _ => return Err("Unsupported managed key action".into()),
        };
        if provider_id.len() != 74 || !provider_id.starts_with("faststore-") {
            return Err("Invalid managed provider".into());
        }
        let host = Arc::clone(host.inner());
        let state = Arc::clone(state.inner());
        asynchronous(state.clone(), Lane::Dialog, async move {
            asynchronous(state, Lane::Mutation, async move {
                let approval = app.clone();
                host.service()
                    .await?
                    .setup_managed_key(
                        provider_id,
                        enroll,
                        move |scope| managed_dialog::approve(approval, scope, enroll),
                        move |code| managed_dialog::prompt(app, code),
                    )
                    .await
                    .map_err(|_| "Managed key setup not confirmed".to_owned())
            })
            .await
        })
        .await
    }
    #[cfg(not(all(target_os = "macos", debug_assertions, feature = "faststore-staging")))]
    {
        let _ = (app, state, host, provider_id, mode);
        Err("Managed key setup requires macOS staging".into())
    }
}

#[tauri::command]
pub async fn workspace_execute(
    state: State<'_, Arc<AppState>>,
    host: State<'_, Arc<WorkspaceHost>>,
    ticket_id: String,
) -> Result<Value, String> {
    let id = validate_uuid(&ticket_id, "Workspace approval ID")?;
    // Spend before any selected filesystem, provider or vault IO, including
    // failing admission or stale authority. No execution params come from JS.
    let ticket = host
        .tickets
        .lock()
        .map_err(|_| "Native workspace approvals are unavailable".to_owned())?
        .consume(id, Instant::now())
        .map_err(|error| error.to_string())?;
    let mut trace = UploadTrace::start(ticket.request.action().name(), "mutation_admission");
    let host = Arc::clone(host.inner());
    asynchronous(Arc::clone(state.inner()), Lane::Mutation, async move {
        if is_connection_transfer(ticket.request.action()) {
            return tokio::task::spawn_blocking(move || {
                transfer_connections(&host.local_store()?, ticket)
            }).await.map_err(|_| "The connection transfer did not finish.".to_owned())?;
        }
        if is_local_vault_action(ticket.request.action()) {
            // Ticket was already spent, including if startup admission fails.
            let _startup = host.startup.lock().await;
            host.migration_available()?;
            let host = Arc::clone(&host);
            return tokio::task::spawn_blocking(move || {
                let store = host.local_store()?;
                #[cfg(debug_assertions)]
                if std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_some() {
                    return execute_vault_migration(&store,ticket);
                }
                let (directory,_) = workspace_directories()?;
                execute_vault_migration_with_backend(&store,ticket,Some(&directory))
            })
            .await
            .map_err(|_| "Secret migration did not finish; completion has not been verified. No automatic retry was started.".to_owned())?;
        }
        trace.stage("approval_recheck");
        let service = host.service().await?;
        let scope = service
            .approval_scope(ticket.request.action().name(), ticket.request.params())
            .await
            .map_err(public_error)?;
        trace.stage("verify_ticket");
        let (mut ticket, identities) = tokio::task::spawn_blocking(move || {
            ticket.verify(&scope).map_err(public_error)?;
            let identities = ticket.proof.worker_identities().map_err(public_error)?;
            Ok::<_, String>((ticket, identities))
        })
        .await
        .map_err(|_| "Native scope verification did not finish".to_owned())??;
        let action = ticket.request.action().name();
        let fingerprint = ticket
            .request
            .native_scope()
            .get("scopeFingerprint")
            .cloned();
        let mut params = ticket.request.take_params();
        if let Some(fingerprint) = fingerprint {
            // This field is never accepted by Request::new from the webview.
            // Bind the service's own admission check to the native-held ticket.
            params["_scopeFingerprint"] = fingerprint;
        }
        if identities.as_array().is_some_and(|paths| !paths.is_empty()) {
            params["_approvedPaths"] = identities;
        }
        trace.stage("submit_request");
        let result = service
            .execute_authorized(action, params)
            .await
            .map_err(public_error);
        // Keep the approved handles alive through the entire admitted call.
        // Asynchronous transfer workers independently retain their source scope.
        drop(ticket);
        if let Ok(value) = &result {
            trace.complete();
            host.observe_dashboard(value);
        }
        result
    })
    .await
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    use quicksave_state::{CredentialVault, MemoryVault, QUICKSAVE_VAULT_SERVICE};

    // Every fixture owns a unique private temporary directory and MemoryVault.
    // Never use workspace_directories(), application data, or native keychains.
    struct Fixture {
        directory: PathBuf,
        store: WorkspaceStore,
        vault: MemoryVault,
    }

    impl Fixture {
        fn new() -> Self {
            let base = std::env::temp_dir().canonicalize().unwrap();
            let preferred = base.join("opencode");
            let base = if preferred.is_dir() { preferred } else { base };
            let directory = base.join(format!(
                "quicksave-native-migration-test-{}",
                uuid::Uuid::new_v4()
            ));
            quicksave_platform::ensure_private_directory(&directory).unwrap();
            let vault = MemoryVault::default();
            let store =
                WorkspaceStore::open_with_vault(&directory, Arc::new(vault.clone())).unwrap();
            Self {
                directory,
                store,
                vault,
            }
        }

        fn ticket(&self) -> Ticket<WorkspaceProofs> {
            self.action_ticket("migrate_vault")
        }

        fn action_ticket(&self, action: &str) -> Ticket<WorkspaceProofs> {
            let mut request = Request::new(action, json!({})).unwrap();
            request
                .bind_scope(self.store.encrypted_vault_migration_scope().unwrap())
                .unwrap();
            let proof = WorkspaceProofs::pin(&request).unwrap();
            assert_eq!(proof.worker_identities().unwrap(), json!([]));
            let mut tickets = TicketStore::default();
            let now = Instant::now();
            let id = tickets.issue(request, proof, now).unwrap().parse().unwrap();
            let ticket = tickets.consume(id, now).unwrap();
            assert!(tickets.consume(id, now).is_err());
            ticket
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn local_status_and_approval_work_with_a_denied_vault_without_service_boot() {
        let fixture = Fixture::new();
        fixture.vault.deny_access(true).unwrap();
        let host = WorkspaceHost::default();
        host.migration_available().unwrap();
        assert!(host.service.get().is_none());
        let status = fixture.store.encrypted_vault_status().unwrap();
        assert_eq!(status["format"], "legacy");
        assert_eq!(status["nativeAuthorizationVerified"], false);
        assert_eq!(status["secretsInPlaintext"], false);
        let ticket = fixture.ticket();
        assert!(execute_vault_migration(&fixture.store, ticket).is_err());
        assert!(host.service.get().is_none());
        assert_eq!(
            fixture.vault.access_log().unwrap(),
            json!({"reads":[],"writes":[]})
        );
        assert_eq!(
            fixture.store.encrypted_vault_status().unwrap()["format"],
            "legacy"
        );
    }

    #[test]
    fn migration_direct_route_preserves_legacy_items_and_never_needs_service() {
        let fixture = Fixture::new();
        fixture
            .vault
            .seed(
                QUICKSAVE_VAULT_SERVICE,
                "synthetic-recovery",
                "fixture-only",
            )
            .unwrap();
        let host = WorkspaceHost::default();
        let ticket = fixture.ticket();
        execute_vault_migration(&fixture.store, ticket).unwrap();
        assert!(host.service.get().is_none());
        assert_eq!(
            fixture.store.encrypted_vault_status().unwrap()["format"],
            "encrypted_state"
        );
        assert_eq!(
            fixture
                .vault
                .read(QUICKSAVE_VAULT_SERVICE, "synthetic-recovery")
                .unwrap()
                .unwrap()
                .as_str(),
            "fixture-only"
        );
    }

    #[test]
    fn changed_generation_or_native_root_spends_ticket_before_any_vault_io() {
        let fixture = Fixture::new();
        let ticket = fixture.ticket();
        fixture
            .store
            .transaction(|document| {
                document.settings.launch_at_login = !document.settings.launch_at_login;
                Ok(())
            })
            .unwrap();
        assert!(execute_vault_migration(&fixture.store, ticket).is_err());
        assert_eq!(
            fixture.vault.access_log().unwrap(),
            json!({"reads":[],"writes":[]})
        );

        let first = Fixture::new();
        let other = Fixture::new();
        let ticket = first.ticket();
        assert!(execute_vault_migration(&other.store, ticket).is_err());
        assert_eq!(
            other.vault.access_log().unwrap(),
            json!({"reads":[],"writes":[]})
        );
    }

    #[test]
    fn migration_is_rejected_after_any_service_boot_attempt_or_shutdown() {
        let host = WorkspaceHost::default();
        host.migration_available().unwrap();
        host.service_started.store(true, Ordering::Release);
        assert!(host.migration_available().is_err());
        let host = WorkspaceHost::default();
        host.shutdown.store(1, Ordering::Release);
        assert!(host.migration_available().is_err());
    }

    #[test]
    fn local_setup_rejects_changed_generation_and_root_before_vault_access() {
        let fixture = Fixture::new();
        let ticket = fixture.action_ticket("setup_local_tracking");
        fixture
            .store
            .transaction(|document| {
                document.settings.launch_at_login = !document.settings.launch_at_login;
                Ok(())
            })
            .unwrap();
        assert!(execute_vault_migration(&fixture.store, ticket).is_err());
        assert_eq!(
            fixture.vault.access_log().unwrap(),
            json!({"reads":[],"writes":[]})
        );
        let first = Fixture::new();
        let other = Fixture::new();
        let ticket = first.action_ticket("setup_local_tracking");
        assert!(execute_vault_migration(&other.store, ticket).is_err());
        assert_eq!(
            other.vault.access_log().unwrap(),
            json!({"reads":[],"writes":[]})
        );
    }

    #[test]
    fn local_setup_and_authorization_do_not_boot_service_or_bulk_import() {
        let fixture = Fixture::new();
        fixture
            .vault
            .seed(
                QUICKSAVE_VAULT_SERVICE,
                "synthetic-cloud-password",
                "fixture-only",
            )
            .unwrap();
        let host = WorkspaceHost::default();
        execute_vault_migration(
            &fixture.store,
            fixture.action_ticket("setup_local_tracking"),
        )
        .unwrap();
        assert!(host.service.get().is_none());
        assert_eq!(
            fixture.store.encrypted_vault_status().unwrap()["credentialSetupPending"],
            true
        );
        assert_eq!(
            fixture.store.encrypted_storage_readiness().unwrap()["ready"],
            true
        );
        let log = fixture.vault.access_log().unwrap().to_string();
        assert!(!log.contains("synthetic-cloud-password"));
        execute_vault_migration(
            &fixture.store,
            fixture.action_ticket("authorize_tracking_storage"),
        )
        .unwrap();
        assert!(host.service.get().is_none());
        assert_eq!(
            fixture.store.encrypted_vault_status().unwrap()["credentialSetupPending"],
            true
        );
        let ticket = fixture.action_ticket("authorize_tracking_storage");
        fixture
            .store
            .transaction(|document| {
                document.settings.launch_at_login = !document.settings.launch_at_login;
                Ok(())
            })
            .unwrap();
        let before = fixture.vault.access_log().unwrap();
        assert!(execute_vault_migration(&fixture.store, ticket).is_err());
        assert_eq!(fixture.vault.access_log().unwrap(), before);
    }
}
