// SPDX-License-Identifier: GPL-3.0-only

fn main() {
    const WINDOWS_PIN: &str = "QUICKSAVE_WINDOWS_RCLONE_SHA256";
    const UNIX_PIN: &str = "QUICKSAVE_UNIX_RCLONE_SHA256";
    println!("cargo:rerun-if-env-changed={WINDOWS_PIN}");
    println!("cargo:rerun-if-env-changed={UNIX_PIN}");
    let package_pin = match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
        Ok("windows") => Some(WINDOWS_PIN),
        Ok("linux" | "macos") => Some(UNIX_PIN),
        _ => None,
    };
    if let Some(variable) = package_pin {
        let pinned = std::env::var(variable)
            .is_ok_and(|pin| pin.len() == 64 && pin.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(
            pinned || std::env::var("PROFILE").as_deref() != Ok("release"),
            "QuickSave release builds need bundled rclone. Run `npm run build:native` in apps/desktop."
        );
        if !pinned {
            println!("cargo:warning=Unbundled QuickSave debug build. Use `npm run build:native:local` in apps/desktop to include the verified rclone helper.");
        }
    }
    let manifest = tauri_build::AppManifest::new().commands(&[
        "managed_key_setup",
        "workspace_query",
        "workspace_prepare",
        "workspace_execute",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("QuickSave command permission generation failed");
}
