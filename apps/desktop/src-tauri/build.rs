// SPDX-License-Identifier: GPL-3.0-only

fn main() {
    println!("cargo:rerun-if-env-changed=QUICKSAVE_WINDOWS_RCLONE_SHA256");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && !std::env::var("QUICKSAVE_WINDOWS_RCLONE_SHA256")
            .is_ok_and(|pin| pin.len() == 64 && pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        println!("cargo:warning=Unpinned Windows build: cloud storage and OAuth preflight are unavailable. For a local provider-capable build, run python scripts/build_windows_desktop.py from the repository root.");
    }
    let manifest = tauri_build::AppManifest::new().commands(&[
        "workspace_query",
        "workspace_prepare",
        "workspace_execute",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("QuickSave command permission generation failed");
}
