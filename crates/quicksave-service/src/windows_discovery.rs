// SPDX-License-Identifier: GPL-3.0-only
//! Known Folder resolution never creates folders or reconstructs redirected paths.
use anyhow::Result;
use quicksave_integrations::bundles::{BundleInventoryScope, WindowsKnownFolder};
use std::path::{Path, PathBuf};

pub(crate) fn configure(
    scope: &mut BundleInventoryScope,
    bases: &mut Vec<PathBuf>,
    home: &Path,
    isolated: bool,
) -> Result<()> {
    let paths = if isolated {
        [
            "Program Files",
            "Program Files (x86)",
            "AppData/Local/Programs",
            "AppData/Local",
            "AppData/Roaming",
            "AppData/LocalLow",
            "Saved Games",
        ]
        .map(|relative| home.join(relative))
    } else {
        native_paths()?
    };
    scope
        .application_directories
        .extend(paths[..3].iter().cloned());
    for (kind, path) in [
        WindowsKnownFolder::LocalAppData,
        WindowsKnownFolder::RoamingAppData,
        WindowsKnownFolder::LocalAppDataLow,
        WindowsKnownFolder::SavedGames,
    ]
    .into_iter()
    .zip(paths[3..].iter())
    {
        scope.windows_known_folders.insert(kind, path.clone());
        scope
            .protected_roots
            .extend([path.join("com.noland.connect"), path.join("QuickSave")]);
    }
    for anchor in &paths[3..5] {
        for relative in [
            "Microsoft/Credentials",
            "Microsoft/Vault",
            "Microsoft/Protect",
        ] {
            scope.protected_roots.push(anchor.join(relative));
        }
    }
    bases.extend(paths);
    bases.sort();
    bases.dedup();
    Ok(())
}

#[cfg(not(windows))]
fn native_paths() -> Result<[PathBuf; 7]> {
    anyhow::bail!("Native Windows Known Folders are unavailable on this platform")
}

#[cfg(windows)]
fn native_paths() -> Result<[PathBuf; 7]> {
    use std::{ffi::c_void, os::windows::ffi::OsStringExt};
    #[repr(C)]
    struct Guid {
        a: u32,
        b: u16,
        c: u16,
        d: [u8; 8],
    }
    impl Guid {
        const fn from(value: u128) -> Self {
            Self {
                a: (value >> 96) as u32,
                b: (value >> 80) as u16,
                c: (value >> 64) as u16,
                d: (value as u64).to_be_bytes(),
            }
        }
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            id: *const Guid,
            flags: u32,
            token: *mut c_void,
            path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(memory: *mut c_void);
    }
    struct Allocation(*mut u16);
    impl Drop for Allocation {
        fn drop(&mut self) {
            unsafe { CoTaskMemFree(self.0.cast()) };
        }
    }
    // ProgramFiles, ProgramFilesX86, UserProgramFiles, LocalAppData,
    // RoamingAppData, LocalAppDataLow, SavedGames (Windows SDK KNOWNFOLDERIDs).
    let ids = [
        0x905e63b6_c1bf_494e_b29c_65b732d3d21a,
        0x7c5a40ef_a0fb_4bfc_874a_c0f2e0b9fa8e,
        0x5cd7aee2_2219_4a67_b85d_6c9ce15660cb,
        0xf1b32785_6fba_4fcf_9d55_7b8e7f157091,
        0x3eb685db_65f9_4cf6_a03a_e3ef65729f3d,
        0xa520a1a4_1780_4ff6_bd18_167343c5af16,
        0x4c5c32ff_bb9d_43b0_b5b4_2d72e54eaaa4,
    ];
    let mut paths = Vec::new();
    for id in ids {
        let mut raw = std::ptr::null_mut();
        // DONT_VERIFY, never CREATE; current user, no credential/registry inventory.
        let status = unsafe {
            SHGetKnownFolderPath(&Guid::from(id), 0x4000, std::ptr::null_mut(), &mut raw)
        };
        let allocation = Allocation(raw);
        anyhow::ensure!(
            status >= 0 && !raw.is_null(),
            "Native Windows Known Folder resolution failed"
        );
        let mut length = 0;
        while length < 32768 && unsafe { *raw.add(length) } != 0 {
            length += 1;
        }
        anyhow::ensure!(
            length > 0 && length < 32768,
            "Native Windows Known Folder path exceeds bounds"
        );
        let path = PathBuf::from(std::ffi::OsString::from_wide(unsafe {
            std::slice::from_raw_parts(raw, length)
        }));
        anyhow::ensure!(
            path.is_absolute(),
            "Native Windows Known Folder path is not absolute"
        );
        paths.push(path);
        drop(allocation);
    }
    paths
        .try_into()
        .map_err(|_| anyhow::anyhow!("Native Windows Known Folder count is invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn isolated_native_discovery_never_enters_live_inventory() {
        use crate::interfaces::{NativeDiscovery, ServiceDiscovery};
        let temp = tempfile::tempdir().unwrap();
        let discovery =
            NativeDiscovery::new(&temp.path().join("home"), &temp.path().join("state"), true)
                .unwrap();
        let scope = discovery.tracking_scope().unwrap();
        assert_eq!(scope["baseDirectories"].as_array().unwrap().len(), 7);
        assert!(discovery.applications().is_err());
        assert!(discovery.software_bundles().is_err());
        assert!(discovery
            .software_bundles_approved(&serde_json::json!({}))
            .is_err());
        assert!(!temp.path().join("home").exists());
    }

    #[test]
    fn isolated_windows_scope_has_only_synthetic_narrow_bases() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("synthetic-user");
        let mut scope = BundleInventoryScope::default();
        let mut bases = Vec::new();
        configure(&mut scope, &mut bases, &home, true).unwrap();
        assert_eq!(scope.application_directories.len(), 3);
        assert_eq!(scope.windows_known_folders.len(), 4);
        assert_eq!(bases.len(), 7);
        assert!(bases
            .iter()
            .all(|path| path.starts_with(&home) && path != &home));
        assert!(scope
            .protected_roots
            .contains(&home.join("AppData/Roaming/com.noland.connect")));
        assert!(scope
            .protected_roots
            .contains(&home.join("AppData/Local/Microsoft/Credentials")));
        assert!(
            !home.exists(),
            "path resolution must not create or scan directories"
        );
    }
}
