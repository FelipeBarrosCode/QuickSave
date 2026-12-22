// SPDX-License-Identifier: GPL-3.0-only
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use quicksave_control::runtime::AppState;
use std::sync::Arc;
use tauri::Manager;

mod workspace;
use workspace::managed_key_setup;
use workspace::{workspace_execute, workspace_prepare, workspace_query, WorkspaceHost};

fn main() -> anyhow::Result<()> {
    if let Some(value) = std::env::var_os("QUICKSAVE_DEV_MAC_FASTSTORE_STAGING") {
        anyhow::ensure!(
            value == "1" || value == "persistent",
            "Expected QUICKSAVE_DEV_MAC_FASTSTORE_STAGING=1 or persistent"
        );
        #[cfg(all(target_os = "macos", debug_assertions, feature = "faststore-staging"))]
        quicksave_state::MacStagingProfile::install()?;
        #[cfg(not(all(target_os = "macos", debug_assertions, feature = "faststore-staging")))]
        anyhow::bail!("Requires a macOS debug build with faststore-staging");
    }
    run();
    Ok(())
}

fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(AppState::new()))
        .manage(Arc::new(WorkspaceHost::default()))
        .setup(|app| {
            #[cfg(debug_assertions)]
            if std::env::var_os("QUICKSAVE_DEV_WORKSPACE").is_some() {
                if let Some(window) = app.get_webview_window("main") {
                    #[cfg(target_os = "linux")]
                    let title = if workspace::host_discovery_preview() {
                        "QuickSave — host app inspection (temporary state)"
                    } else {
                        "QuickSave — isolated development"
                    };
                    #[cfg(not(target_os = "linux"))]
                    let title = "QuickSave — isolated development";
                    window.set_title(title)?;
                }
            }
            if quicksave_state::mac_staging_profile().is_some() {
                app.get_webview_window("main")
                    .ok_or("Missing staging window")?
                    .set_title("QuickSave — FastStore staging")?;
            } else if quicksave_state::fresh_mac_workspace() {
                if let Some(window) = app.get_webview_window("main") {
                    window.set_title("QuickSave — Local workspace")?;
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            managed_key_setup,
            workspace_query,
            workspace_prepare,
            workspace_execute
        ])
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                    let state = window.state::<Arc<AppState>>();
                    let workspace = window.state::<Arc<WorkspaceHost>>();
                    if workspace.shutdown_complete() {
                        return;
                    }
                    api.prevent_close();
                    if workspace.background_enabled() {
                        // Closing a window is not quitting an opted-in autosave
                        // worker. Dock activation reopens this same window.
                        let _ = window.hide();
                    } else if workspace.shutdown_blocked() || state.prevent_shutdown() {
                        let _ = window.set_focus();
                    } else {
                        Arc::clone(workspace.inner())
                            .begin_shutdown(window.app_handle().clone(), Arc::clone(state.inner()));
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("QuickSave could not start")
        .run(|app, event| match event {
            tauri::RunEvent::ExitRequested { api, .. } => {
                let state = app.state::<Arc<AppState>>();
                let workspace = app.state::<Arc<WorkspaceHost>>();
                if workspace.shutdown_complete() {
                    return;
                }
                api.prevent_exit();
                if workspace.shutdown_blocked() || state.prevent_shutdown() {
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                } else {
                    Arc::clone(workspace.inner())
                        .begin_shutdown(app.clone(), Arc::clone(state.inner()));
                }
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            _ => {}
        });
}
