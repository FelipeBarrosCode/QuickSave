// SPDX-License-Identifier: GPL-3.0-only
//! In-process, private native-host bridge to the pinned No Land shared-storage
//! engine. No socket, provisioning, SSH or lifecycle process is started.

#[cfg(any(unix, windows))]
mod batch_binding;
pub use noland_state_core::compact_json;
#[cfg(any(unix, windows))]
pub mod capture_control;
pub mod catalog_control;
mod drive_folder;
#[cfg(any(unix, windows))]
mod file_pages;
pub use drive_folder::ProviderRootCreationFailure;
#[cfg(any(unix, windows))]
mod index_admission_control;
#[cfg(all(target_os = "macos", debug_assertions, feature = "faststore-staging"))]
mod managed_r2;
#[cfg(unix)]
mod native;
pub mod operation_control;
#[cfg(any(unix, windows))]
mod restore_preview;
#[cfg(any(unix, windows))]
pub use noland_state_agent::backup::{
    run_backup_all_targets, NativeGroupStore, SavedGroupSelection,
};
#[cfg(any(unix, windows))]
pub use noland_state_agent::operation_manager::OperationManager;
#[cfg(any(unix, windows))]
pub mod provider_lifecycle;
mod provider_probe;
pub use provider_probe::{ProviderProbeClass, ProviderProbeFailure};
mod upload_failure;
pub use upload_failure::NativeUploadFailure;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::metadata_index as observation_control;
#[cfg(windows)]
pub use windows::{
    native_capture_root_token, NativeEngine, SourceRuntime, WindowsRclonePackageUnavailable,
};
#[cfg(unix)]
pub fn native_capture_root_token(app: &str, root: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        !app.is_empty() && app.len() <= 512 && !root.is_empty() && root.len() <= 512,
        "Native application/root identity exceeds its bound"
    );
    Ok(noland_state_agent::native_host::native_root_token(
        &noland_state_core::AppId(app.into()),
        root,
    ))
}
#[cfg(unix)]
pub use native::{observation_control, retry_control};
#[cfg(unix)]
pub use native::{NativeEngine, SourceRuntime};

#[cfg(not(any(unix, windows)))]
mod unsupported;
#[cfg(not(any(unix, windows)))]
pub use unsupported::NativeEngine;
