// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::fs;

fn backend(path: &Path) -> NativeApprovedBundleBackend {
    let root = Arc::new(SafeRoot::open(path).unwrap());
    let proof =
        ApprovedDiscoveryBase::from_pinned(path.to_owned(), root.clone(), root.identity().unwrap())
            .unwrap();
    NativeApprovedBundleBackend::new(
        &BundleInventoryScope {
            application_directories: vec![path.to_owned()],
            steam_roots: vec![path.to_owned()],
            ..Default::default()
        },
        &[proof],
    )
    .unwrap()
}

#[test]
fn windows_paths_reject_aliases_devices_ads_and_dot_components() {
    for path in [
        r"C:\Data\..\Other",
        r"C:\Data\.\Other",
        r"C:\Data\save:stream",
        r"C:\Data\CON.txt",
        r"C:\Data\LPT1",
        r"C:\Data\trailing.",
        r"C:\Data\trailing ",
        r"\\?\C:\Data",
        r"\\server\share\Data",
        r"C:relative",
        r"C:\Data\wild*",
    ] {
        assert!(validate_path(Path::new(path)).is_err(), "accepted {path}");
    }
    assert!(validate_path(Path::new(r"C:\Data\normal.json")).is_ok());
}

#[test]
fn retained_handles_inspect_list_and_read_only_bounded_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let steamapps = temp.path().join("steamapps");
    fs::create_dir(&steamapps).unwrap();
    let manifest = steamapps.join("appmanifest_480.acf");
    fs::write(&manifest, b"fixture metadata").unwrap();
    fs::write(steamapps.join("private.save"), b"never read").unwrap();
    let mut backend = backend(temp.path());
    let base_node = backend.inspect_native(temp.path()).unwrap().unwrap();
    assert_eq!(backend.routing_normalizations, 1);
    assert_eq!(backend.routing_prefix_comparisons, 1);
    assert!(matches!(
        base_node.identity,
        NativeIdentity::Windows {
            kind: NativeNodeKind::Directory,
            ..
        }
    ));
    let file_node = backend.inspect_native(&manifest).unwrap().unwrap();
    let read = backend.read_metadata(&manifest, 100).unwrap().unwrap();
    assert_eq!(read.bytes, b"fixture metadata");
    assert_eq!(read.native_identity, file_node.identity);
    assert_eq!(backend.metadata_content_reads, 1);
    assert!(backend.read_metadata(&manifest, 2).is_err());
    assert!(backend
        .read_metadata(&steamapps.join("private.save"), 100)
        .is_err());
    assert!(backend
        .inspect_native(&temp.path().join("missing"))
        .unwrap()
        .is_none());
    assert_eq!(
        backend
            .list_directory(&steamapps, 10)
            .unwrap()
            .unwrap()
            .names
            .len(),
        2
    );
    assert!(
        backend
            .list_directory(&steamapps, 1)
            .unwrap()
            .unwrap()
            .truncated
    );
    assert!(backend.list_directory(&steamapps, 0).is_err());
    assert!(backend
        .inspect_native(&temp.path().join("QuickSave"))
        .is_err());
    let outside = tempfile::tempdir().unwrap();
    assert!(backend.inspect_native(outside.path()).is_err());
    // ASCII casing differences route to the same capability, never a new open.
    let alternate = PathBuf::from(manifest.to_str().unwrap().to_ascii_uppercase());
    assert_eq!(
        backend
            .inspect_native(&alternate)
            .unwrap()
            .unwrap()
            .identity,
        file_node.identity
    );
}

#[test]
fn hardlinked_metadata_is_rejected_before_read() {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("steamapps")).unwrap();
    let manifest = temp.path().join("steamapps/appmanifest_480.acf");
    fs::write(&manifest, b"fixture").unwrap();
    fs::hard_link(&manifest, temp.path().join("alias")).unwrap();
    let mut backend = backend(temp.path());
    assert!(backend.read_metadata(&manifest, 100).is_err());
    assert_eq!(backend.metadata_content_reads, 0);
}

#[test]
fn reparse_children_cannot_escape_retained_root() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(
        outside.path().join("appmanifest_480.acf"),
        b"outside fixture",
    )
    .unwrap();
    let link = temp.path().join("steamapps");
    match std::os::windows::fs::symlink_dir(outside.path(), &link) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(1314) => {
            eprintln!("symlink test requires Developer Mode or symlink privilege");
            return;
        }
        Err(error) => panic!("fixture symlink creation: {error}"),
    }
    let mut backend = backend(temp.path());
    assert!(backend.inspect_native(&link).is_err());
    assert!(backend.list_directory(&link, 10).is_err());
    assert!(backend
        .read_metadata(&link.join("appmanifest_480.acf"), 100)
        .is_err());
    assert_eq!(backend.metadata_content_reads, 0);
}

#[test]
fn package_data_has_narrow_ownership_evidence() {
    struct Inventory(NativeApprovedBundleBackend, WindowsInstallation);
    impl SoftwareBundleBackend for Inventory {
        fn platform(&self) -> crate::profiles::Platform {
            crate::profiles::Platform::Windows
        }
        fn kind(&self) -> BackendKind {
            BackendKind::IsolatedFixture
        }
        fn inspect_native(&mut self, path: &Path) -> Result<Option<NativeNode>> {
            self.0.inspect_native(path)
        }
        fn list_directory(
            &mut self,
            path: &Path,
            maximum: usize,
        ) -> Result<Option<DirectoryEntries>> {
            self.0.list_directory(path, maximum)
        }
        fn read_metadata(
            &mut self,
            path: &Path,
            maximum: usize,
        ) -> Result<Option<MetadataDocument>> {
            self.0.read_metadata(path, maximum)
        }
        fn windows_installations(&mut self, _: usize) -> Result<Vec<WindowsInstallation>> {
            Ok(vec![self.1.clone()])
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let family = "Example.Product_123456789abcd";
    let installation = temp.path().join("Install");
    fs::create_dir(&installation).unwrap();
    for leaf in ["LocalState", "RoamingState", "Settings"] {
        fs::create_dir_all(temp.path().join("Packages").join(family).join(leaf)).unwrap();
    }
    let mut adapter = Inventory(
        backend(temp.path()),
        WindowsInstallation {
            identity: WindowsProductIdentity::PackageFamily {
                family_name: family.into(),
            },
            display_name: "Fixture".into(),
            installation_path: Some(installation),
            executable_path: None,
            reviewed_mappings: vec![],
        },
    );
    let mut scope = BundleInventoryScope::default();
    scope
        .windows_known_folders
        .insert(WindowsKnownFolder::LocalAppData, temp.path().to_owned());
    let report =
        discover_software_bundles_with_backend(&mut adapter, &scope, BundlePlanLimits::default())
            .unwrap();
    let plans = report["bundlePlans"].as_array().unwrap();
    assert_eq!(plans.len(), 1, "{report}");
    let roots = plans[0]["sourceRoots"].as_array().unwrap();
    let data = roots
        .iter()
        .filter(|root| {
            matches!(
                root["classification"].as_str(),
                Some("data" | "save" | "config")
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(data.len(), 3, "{report}");
    for root in data {
        assert_eq!(root["evidence"][0]["kind"], "exact_windows_package_family");
        assert_eq!(
            root["evidence"][0]["identifier"],
            format!("windows-package:{family}")
        );
    }
}

#[test]
fn retained_base_cannot_be_retargeted_or_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let root = Arc::new(SafeRoot::open(&first).unwrap());
    let other = SafeRoot::open(&second).unwrap();
    assert!(ApprovedDiscoveryBase::from_pinned(
        first.clone(),
        root.clone(),
        other.identity().unwrap()
    )
    .is_err());
    assert!(
        ApprovedDiscoveryBase::from_pinned(second, root.clone(), root.identity().unwrap()).is_err()
    );
    let mut backend = backend(&first);
    match fs::rename(&first, temp.path().join("old")) {
        Ok(()) => {
            fs::create_dir(&first).unwrap();
            assert!(backend.inspect_native(&first).is_err());
        }
        Err(error) => {
            // Windows retained handles normally deny delete-sharing, preventing
            // replacement altogether rather than detecting it after the fact.
            assert!(matches!(error.raw_os_error(), Some(5 | 32)), "{error}");
            assert!(backend.inspect_native(&first).unwrap().is_some());
        }
    }
    assert_eq!(backend.metadata_content_reads, 0);
}

#[test]
fn native_junction_is_rejected_without_symlink_privilege() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(
        outside.path().join("appmanifest_480.acf"),
        b"outside fixture",
    )
    .unwrap();
    let junction = temp.path().join("steamapps");
    fs::create_dir(&junction).unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&junction)
        .unwrap();
    let target = outside.path().to_str().unwrap();
    let prefix: String = [92u8, 63, 63, 92].into_iter().map(char::from).collect();
    let target = format!("{prefix}{target}")
        .encode_utf16()
        .collect::<Vec<_>>();
    let length = target.len() * 2;
    // REPARSE_DATA_BUFFER mount-point payload: substitute name plus two NULs,
    // empty print name. Every target is inside an isolated temporary fixture.
    let mut buffer = vec![0u8; 16 + length + 4];
    buffer[..4].copy_from_slice(&0xa0000003u32.to_le_bytes());
    let data_length = (buffer.len() - 8) as u16;
    buffer[4..6].copy_from_slice(&data_length.to_le_bytes());
    buffer[10..12].copy_from_slice(&(length as u16).to_le_bytes());
    buffer[12..14].copy_from_slice(&((length + 2) as u16).to_le_bytes());
    for (index, word) in target.iter().enumerate() {
        buffer[16 + index * 2..18 + index * 2].copy_from_slice(&word.to_le_bytes());
    }
    let mut returned = 0;
    // SAFETY: synchronous call with a valid held fixture directory handle and
    // a fully initialized bounded mount-point reparse buffer.
    assert_ne!(
        unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                0x000900a4,
                buffer.as_ptr().cast(),
                buffer.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    drop(file);
    let mut backend = backend(temp.path());
    assert!(backend.inspect_native(&junction).is_err());
    assert!(backend.list_directory(&junction, 10).is_err());
    assert!(backend
        .read_metadata(&junction.join("appmanifest_480.acf"), 100)
        .is_err());
    assert_eq!(backend.metadata_content_reads, 0);
    drop(backend);
    fs::remove_dir(&junction).unwrap();
}

#[test]
fn registry_plans_reject_data_anchors_and_emit_materializable_install_shape() {
    struct Synthetic {
        native: NativeApprovedBundleBackend,
        inventory: WindowsInventory,
        inspected: Vec<PathBuf>,
    }
    impl SoftwareBundleBackend for Synthetic {
        fn platform(&self) -> crate::profiles::Platform {
            crate::profiles::Platform::Windows
        }
        fn kind(&self) -> BackendKind {
            BackendKind::IsolatedFixture
        }
        fn windows_inventory(&mut self, _: usize) -> Result<WindowsInventory> {
            Ok(self.inventory.clone())
        }
        fn inspect_native(&mut self, path: &Path) -> Result<Option<NativeNode>> {
            self.inspected.push(path.to_owned());
            self.native.inspect_native(path)
        }
        fn list_directory(
            &mut self,
            path: &Path,
            maximum: usize,
        ) -> Result<Option<DirectoryEntries>> {
            self.native.list_directory(path, maximum)
        }
        fn read_metadata(
            &mut self,
            path: &Path,
            maximum: usize,
        ) -> Result<Option<MetadataDocument>> {
            self.native.read_metadata(path, maximum)
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let installs = temp.path().join("ProgramFiles");
    let good = installs.join("GoodApp");
    let stale = installs.join("StaleApp");
    let roaming = temp.path().join("AppData/Roaming");
    let other = roaming.join("OtherApp");
    let saves = temp.path().join("SavedGames");
    for path in [&good, &other, &saves] {
        fs::create_dir_all(path).unwrap();
    }
    let mut scope = BundleInventoryScope {
        application_directories: vec![installs.clone()],
        ..Default::default()
    };
    scope
        .windows_known_folders
        .insert(WindowsKnownFolder::RoamingAppData, roaming.clone());
    scope
        .windows_known_folders
        .insert(WindowsKnownFolder::SavedGames, saves.clone());
    let record = |id: &str, path: Option<PathBuf>| WindowsInstallation {
        identity: WindowsProductIdentity::UninstallRegistry {
            hive: "HKEY_LOCAL_MACHINE".into(),
            key: [
                "Software",
                "Microsoft",
                "Windows",
                "CurrentVersion",
                "Uninstall",
                id,
            ]
            .join(&char::from(92).to_string()),
        },
        display_name: id.into(),
        installation_path: path,
        executable_path: None,
        reviewed_mappings: vec![],
    };
    let alternate = PathBuf::from(installs.to_str().unwrap().to_ascii_uppercase()).join("GoodApp");
    // MSI-reported folders enter the planner as registry identities, just like
    // folders from InstallLocation. Both must pass the same policy and probe.
    let msi = record("{A2345678-ABCD-1234-5678-ABCDEF123456}", Some(alternate));
    let product_id = msi.identity.stable_key().unwrap();
    let inventory = WindowsInventory {
        installations: vec![
            msi.clone(),
            record("BadRoaming", Some(other.clone())),
            record("BadBase", Some(installs.clone())),
            record("BadSavedGames", Some(saves.clone())),
            record("Stale", Some(stale.clone())),
            record("Missing", None),
        ],
        rejected_entries: 2,
        unavailable_sources: 1,
        truncated: true,
        ..WindowsInventory::default()
    };
    // The generic retained capability deliberately covers OtherApp as well:
    // filesystem access alone must not turn it into an installation root.
    let mut adapter = Synthetic {
        native: backend(temp.path()),
        inventory,
        inspected: vec![],
    };
    let report =
        discover_software_bundles_with_backend(&mut adapter, &scope, BundlePlanLimits::default())
            .unwrap();
    let plans = report["bundlePlans"].as_array().unwrap();
    assert_eq!(plans.len(), 1, "{report}");
    let unresolved = report["unresolvedApplications"].as_array().unwrap();
    assert_eq!(unresolved.len(), 5, "{report}");
    for (display, code, path) in [
        (
            "BadRoaming",
            "windows_registry_installation_outside_scope",
            None,
        ),
        (
            "BadBase",
            "windows_registry_installation_outside_scope",
            None,
        ),
        (
            "BadSavedGames",
            "windows_registry_installation_outside_scope",
            None,
        ),
        ("Stale", "exact_root_absent", stale.to_str()),
        ("Missing", "windows_installation_path_unavailable", None),
    ] {
        let app = unresolved
            .iter()
            .find(|app| app["displayName"] == display)
            .unwrap();
        let codes: Vec<_> = app["unresolvedReasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|reason| reason["code"].as_str().unwrap())
            .collect();
        assert_eq!(codes, [code, "external_state_not_proven_complete"], "{app}");
        let roots = app["unresolvedRoots"].as_array().unwrap();
        assert_eq!(roots.len(), 1, "{app}");
        assert_eq!(roots[0]["path"].as_str(), path, "{app}");
        assert_eq!(roots[0]["unresolvedReasons"][0]["code"], code, "{app}");
    }
    assert_eq!(report["inventoryIncomplete"], true);
    for code in [
        "windows_registry_entries_rejected",
        "windows_registry_sources_unavailable",
        "windows_registry_inventory_limit",
        "windows_registry_installation_outside_scope",
    ] {
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["code"] == code),
            "{report}"
        );
    }
    assert!(!adapter.inspected.contains(&other));
    assert!(!adapter.inspected.contains(&installs));
    assert!(!adapter.inspected.contains(&saves));
    assert!(adapter.inspected.contains(&stale));
    assert_eq!(
        adapter
            .inspected
            .iter()
            .filter(|path| *path == &good)
            .count(),
        1,
        "one admitted installation must use one native planner probe"
    );
    let plan = &plans[0];
    assert_eq!(plan["productId"], product_id);
    assert!(plan["appId"]
        .as_str()
        .unwrap()
        .starts_with(&format!("{product_id}@")));
    assert_eq!(plan["installationIdentity"]["platform"], "windows");
    assert_eq!(plan["sourceIdentity"]["app_id"], plan["productId"]);
    assert_eq!(
        plan["sourceIdentity"]["canonical_executable"],
        serde_json::Value::Null
    );
    let roots = plan["sourceRoots"].as_array().unwrap();
    assert_eq!(roots.len(), 1, "{report}");
    assert_eq!(roots[0]["path"], good.to_str().unwrap());
    assert!(Path::new(roots[0]["path"].as_str().unwrap()).starts_with(&installs));
    assert_eq!(roots[0]["classification"], "install");
    assert_eq!(roots[0]["nativeIdentity"], plan["installationIdentity"]);
    assert_eq!(
        roots[0]["evidence"][0]["kind"],
        "windows_registry_or_package_identity"
    );
    assert_eq!(adapter.native.metadata_content_reads, 0);

    // Even accidentally supplying the generic Known Folder as an installation
    // scope cannot bless somebody elses existing roaming tree.
    scope.application_directories = vec![roaming];
    let report =
        discover_software_bundles_with_backend(&mut adapter, &scope, BundlePlanLimits::default())
            .unwrap();
    assert!(
        report["bundlePlans"].as_array().unwrap().is_empty(),
        "{report}"
    );

    scope.application_directories = vec![installs];
    adapter.inventory = WindowsInventory {
        installations: vec![msi.clone(), msi],
        ..WindowsInventory::default()
    };
    let report =
        discover_software_bundles_with_backend(&mut adapter, &scope, BundlePlanLimits::default())
            .unwrap();
    let plans = report["bundlePlans"].as_array().unwrap();
    assert_eq!(plans.len(), 1, "{report}");
    assert!(plans[0]["unresolvedReasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|reason| reason["code"] == "ambiguous_windows_product_identity"));
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "duplicate_windows_installation_record"));
}
