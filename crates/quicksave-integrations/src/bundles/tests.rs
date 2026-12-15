// SPDX-License-Identifier: GPL-3.0-only
//! Every filesystem record in these tests is synthetic and confined to a
//! temporary sandbox. Never invoke ambient discovery or real Security APIs.
use super::*;
use crate::parsers::macos;
use crate::profiles::ProfilePath;
use anyhow::Result;
use serde_json::Value;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn temporary() -> tempfile::TempDir {
    let base = fs::canonicalize(std::env::temp_dir()).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

fn app(path: &Path, id: &str) {
    fs::create_dir_all(path.join("Contents/MacOS")).unwrap();
    fs::write(path.join("Contents/Info.plist"), format!(
        "<plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{id}</string><key>CFBundleName</key><string>Same display title</string><key>CFBundleExecutable</key><string>fixture-executable</string></dict></plist>"
    )).unwrap();
    executable(&path.join("Contents/MacOS/fixture-executable"));
}

fn executable(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Never executed. The test concerns OS file identity, not a pretend binary
    // signature, runtime probe or a fabricated content inventory.
    fs::write(path, b"synthetic native executable identity fixture").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn container(path: &Path, id: &str) {
    fs::create_dir_all(path).unwrap();
    fs::write(path.join(".com.apple.containermanagerd.metadata.plist"), format!(
        "<plist version=\"1.0\"><dict><key>MCMMetadataIdentifier</key><string>{id}</string></dict></plist>"
    )).unwrap();
}

fn mac_scope(root: &Path) -> BundleInventoryScope {
    BundleInventoryScope {
        application_directories: vec![root.join("Applications")],
        home: Some(root.join("home")),
        ..BundleInventoryScope::default()
    }
}

fn run(backend: &mut dyn SoftwareBundleBackend, scope: &BundleInventoryScope) -> Value {
    discover_software_bundles_with_backend(backend, scope, BundlePlanLimits::default()).unwrap()
}

fn plans(report: &Value) -> &[Value] {
    report["bundlePlans"].as_array().unwrap()
}
fn unresolved(report: &Value) -> &[Value] {
    report["unresolvedApplications"].as_array().unwrap()
}
fn roots(plan: &Value) -> &[Value] {
    plan["sourceRoots"].as_array().unwrap()
}
fn has_path(plan: &Value, path: &Path) -> bool {
    roots(plan)
        .iter()
        .any(|root| root["path"].as_str() == path.to_str())
}
fn has_reason(plan: &Value, code: &str) -> bool {
    plan["unresolvedReasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|reason| reason["code"] == code)
}
fn product<'a>(report: &'a Value, product_id: &str) -> &'a Value {
    plans(report)
        .iter()
        .chain(unresolved(report))
        .find(|plan| plan["productId"] == product_id)
        .unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn libreoffice_link_dependencies_are_exact_files_under_independently_approved_bases() -> Result<()>
{
    use quicksave_platform::SafeRoot;
    use std::sync::Arc;

    // Translate the reviewed Debian paths to a private test root. The two
    // link/target paths still go through the real approved-bases adapter.
    struct DebianFixture<'a> {
        root: &'a Path,
        fs: backend::NativeFilesystemBackend,
        links: NativeApprovedBundleBackend,
        inspected: Vec<PathBuf>,
    }
    impl DebianFixture<'_> {
        fn local(&self, path: &Path) -> PathBuf {
            self.root.join(path.strip_prefix("/").unwrap())
        }
    }
    impl SoftwareBundleBackend for DebianFixture<'_> {
        fn platform(&self) -> Platform {
            Platform::Linux
        }
        fn kind(&self) -> BackendKind {
            BackendKind::IsolatedFixture
        }
        fn inspect_native(&mut self, path: &Path) -> Result<Option<NativeNode>> {
            self.inspected.push(path.to_owned());
            let local = self.local(path);
            self.fs.inspect_native(&local)
        }
        fn matches_reviewed_linux_link(&mut self, path: &Path, expected: &Path) -> Result<bool> {
            let local = self.local(path);
            let expected = self.local(expected);
            self.links.matches_reviewed_linux_link(&local, &expected)
        }
        fn list_directory(
            &mut self,
            path: &Path,
            maximum: usize,
        ) -> Result<Option<DirectoryEntries>> {
            let local = self.local(path);
            self.fs.list_directory(&local, maximum)
        }
        fn read_metadata(
            &mut self,
            path: &Path,
            maximum: usize,
        ) -> Result<Option<MetadataDocument>> {
            let local = self.local(path);
            self.fs.read_metadata(&local, maximum)
        }
    }

    let temp = temporary();
    let local = |path: &str| temp.path().join(path.trim_start_matches('/'));
    let launcher_base = "/usr/share/applications";
    let installation = "/usr/lib/libreoffice";
    let theme = Path::new(LIBREOFFICE_THEME_FILES).join("images_example.zip");
    let print = Path::new(LIBREOFFICE_SYSTEM_CONFIG).join("psprint.conf");
    let bad = Path::new(LIBREOFFICE_THEME_FILES).join("images_retargeted.zip");
    let chain = Path::new(LIBREOFFICE_THEME_FILES).join("images_chain.zip");
    for path in [
        launcher_base,
        LIBREOFFICE_THEME_LINKS,
        LIBREOFFICE_THEME_FILES,
        LIBREOFFICE_SYSTEM_CONFIG,
        "/usr/lib/libreoffice/presets",
        "/usr/lib/libreoffice/share/psprint",
    ] {
        fs::create_dir_all(local(path))?;
    }
    executable(&local("/usr/lib/libreoffice/program/soffice.bin"));
    fs::write(
        local("/usr/share/applications/libreoffice-startcenter.desktop"),
        b"[Desktop Entry]\nType=Application\nName=LibreOffice\nExec=libreoffice %U\n",
    )?;
    for path in [&theme, &print, &bad] {
        fs::write(local(path.to_str().unwrap()), b"fixture")?;
    }
    symlink(
        "../../../../share/libreoffice/share/config/images_example.zip",
        local(LIBREOFFICE_THEME_LINKS).join("images_example.zip"),
    )?;
    symlink(
        local(print.to_str().unwrap()),
        local("/usr/lib/libreoffice/share/psprint/psprint.conf"),
    )?;
    // Even another file in the approved theme base is not an acceptable redirect.
    symlink(
        local(theme.to_str().unwrap()),
        local(LIBREOFFICE_THEME_LINKS).join("images_retargeted.zip"),
    )?;
    symlink(
        local(chain.to_str().unwrap()),
        local(LIBREOFFICE_THEME_LINKS).join("images_chain.zip"),
    )?;
    symlink("images_example.zip", local(chain.to_str().unwrap()))?;

    let pin = |path: &str| -> Result<ApprovedDiscoveryBase> {
        let path = local(path);
        let root = Arc::new(SafeRoot::open(&path)?);
        ApprovedDiscoveryBase::from_pinned(path, Arc::clone(&root), root.identity()?)
    };
    let scope = BundleInventoryScope {
        desktop_directories: vec![PathBuf::from(launcher_base)],
        ..BundleInventoryScope::default()
    };
    let mut bases = vec![
        pin("/usr/lib")?,
        pin(LIBREOFFICE_THEME_FILES)?,
        pin(LIBREOFFICE_SYSTEM_CONFIG)?,
    ];
    for expected_approved in [true, false] {
        let mut backend = DebianFixture {
            root: temp.path(),
            fs: backend::NativeFilesystemBackend,
            links: NativeApprovedBundleBackend::new(&BundleInventoryScope::default(), &bases)?,
            inspected: Vec::new(),
        };
        let report = run(&mut backend, &scope);
        let plan = product(&report, "xdg-desktop:libreoffice-startcenter.desktop");
        assert!(has_path(plan, &Path::new(installation).join("program")));
        assert!(has_path(plan, &Path::new(installation).join("presets")));
        assert!(!has_path(plan, Path::new(installation)));
        assert!(!has_path(plan, Path::new(LIBREOFFICE_THEME_FILES)));
        assert!(!has_path(plan, &chain));
        assert!(!has_path(plan, &bad));
        assert!(!backend.inspected.contains(&bad));
        assert_eq!(has_path(plan, &theme), expected_approved);
        assert_eq!(has_path(plan, &print), expected_approved);
        assert_eq!(backend.inspected.contains(&theme), expected_approved);
        assert_eq!(backend.inspected.contains(&print), expected_approved);
        assert_eq!(plan["rootsComplete"], false);
        assert!(has_reason(plan, "libreoffice_split_installation_partial"));
        assert!(has_reason(plan, "reviewed_linux_link_unverified"));
        assert_eq!(report["contentScanAuthorized"], false);
        if expected_approved {
            let target_root = roots(plan)
                .iter()
                .find(|root| root["path"].as_str() == theme.to_str())
                .unwrap();
            assert_eq!(target_root["nativeIdentity"]["kind"], "regular_file");
            assert_eq!(target_root["classification"], "install");
            assert!(target_root["evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["kind"] == LINUX_REVIEWED_LINK_EVIDENCE));
        }
        bases.truncate(1);
    }
    Ok(())
}

#[test]
fn protected_products_are_not_enrolled_or_treated_as_unresolved_apps() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    for (name, id) in [
        ("Unrelated filename.app", "com.noland.connect"),
        ("Another filename.app", "app.quicksave.desktop"),
    ] {
        let bundle = root.join("Applications").join(name);
        app(&bundle, id);
        // Protected products are excluded before executable validation.
        fs::remove_file(bundle.join("Contents/MacOS/fixture-executable")).unwrap();
    }
    let ordinary = root.join("Applications/Ordinary.app");
    app(&ordinary, "org.fixture.Ordinary");
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 1);
    assert_eq!(
        plans(&report)[0]["productId"],
        "mac-bundle:org.fixture.Ordinary"
    );
    assert!(unresolved(&report).is_empty());
    assert_eq!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["code"] == "protected_application_excluded")
            .count(),
        2
    );
}

#[test]
fn protected_only_inventory_is_informational_unless_notices_are_truncated() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    app(&root.join("Applications/One.app"), "com.noland.connect");
    app(&root.join("Applications/Two.app"), "app.quicksave.desktop");
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    assert!(plans(&report).is_empty());
    assert!(unresolved(&report).is_empty());
    assert_eq!(report["inventoryIncomplete"], false);
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 2);
    assert_eq!(report["omittedDiagnostics"], 0);
    let report = discover_software_bundles_with_backend(
        &mut backend,
        &scope,
        BundlePlanLimits {
            max_diagnostics: 1,
            ..BundlePlanLimits::default()
        },
    )
    .unwrap();
    assert_eq!(report["inventoryIncomplete"], true);
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(report["omittedDiagnostics"], 1);
}

#[test]
fn explicit_protected_inventory_scope_is_an_informational_exclusion() {
    let temp = temporary();
    let root = temp.path();
    let mut scope = mac_scope(root);
    scope.protected_roots = scope.application_directories.clone();
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(report["inventoryIncomplete"], false);
    assert_eq!(report["diagnostics"][0]["code"], "protected_inventory_path");
    assert_eq!(report["examinedEntries"], 0);
}

#[test]
fn missing_bundle_metadata_remains_unresolved_and_incomplete() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    fs::create_dir_all(root.join("Applications/Unknown.app")).unwrap();
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    assert!(plans(&report).is_empty());
    assert_eq!(unresolved(&report).len(), 1);
    assert!(has_reason(
        &unresolved(&report)[0],
        "invalid_bundle_identity_metadata"
    ));
    assert_eq!(report["inventoryIncomplete"], true);
}

#[test]
fn real_native_install_and_exact_bundle_data_not_title_folders() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    let bundle = root.join("Applications/Unrelated filename.app");
    app(&bundle, "org.fixture.One");
    let support = root.join("home/Library/Application Support/org.fixture.One");
    let preferences = root.join("home/Library/Preferences/org.fixture.One.plist");
    let wrong = root.join("home/Library/Application Support/Same display title");
    fs::create_dir_all(&support).unwrap();
    fs::create_dir_all(&wrong).unwrap();
    fs::create_dir_all(preferences.parent().unwrap()).unwrap();
    fs::write(&preferences, b"private config fixture; must not be read").unwrap();
    fs::write(
        support.join("actual-save"),
        b"fixture content for later engine index",
    )
    .unwrap();
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 1);
    let plan = &plans(&report)[0];
    assert!(has_path(plan, &bundle));
    assert!(has_path(plan, &support));
    assert!(has_path(plan, &preferences));
    assert!(!has_path(plan, &wrong));
    let native = fs::metadata(&bundle).unwrap();
    assert_eq!(plan["installationIdentity"]["inode"], native.ino());
    assert_eq!(plan["installationIdentity"]["device"], native.dev());
    let source_identity = &plan["sourceIdentity"];
    assert_eq!(source_identity["app_id"], "mac-bundle:org.fixture.One");
    assert_eq!(source_identity["display_name"], plan["displayName"]);
    assert_eq!(
        source_identity["canonical_executable"].as_str(),
        bundle.join("Contents/MacOS/fixture-executable").to_str()
    );
    assert_eq!(source_identity["launcher"], "native");
    assert!(source_identity["steam_app_id"].is_null());
    assert!(source_identity["desktop_entry_id"].is_null());
    assert_eq!(source_identity["aliases"], serde_json::json!([]));
    assert_eq!(
        plan["profileMatchPolicy"]["titlesAndBasenamesAuthorizeOwnership"],
        false
    );
    assert_eq!(plan["rootsComplete"], false);
    assert!(!report.to_string().contains("fileCount"));
    assert!(!report.to_string().contains("\"tracked\":true"));
}

#[test]
fn each_discovered_app_is_verified_plan_or_diagnostic_never_placeholder_bundle() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    for (name, id) in [
        ("One.app", "org.fixture.One"),
        ("Two.app", "org.fixture.Two"),
        ("Category/Three.app", "org.fixture.Three"),
    ] {
        app(&root.join("Applications").join(name), id);
    }
    fs::create_dir_all(root.join("Applications/Invalid.app/Contents")).unwrap();
    fs::write(
        root.join("Applications/Invalid.app/Contents/Info.plist"),
        b"not a plist",
    )
    .unwrap();
    app(
        &root.join("Applications/MissingExecutable.app"),
        "org.fixture.Missing",
    );
    fs::remove_file(
        root.join("Applications/MissingExecutable.app/Contents/MacOS/fixture-executable"),
    )
    .unwrap();
    symlink("One.app", root.join("Applications/Linked.app")).unwrap();
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(report["discoveredApplications"], 6);
    assert_eq!(plans(&report).len(), 3);
    assert_eq!(unresolved(&report).len(), 3);
    assert!(plans(&report).iter().all(|plan| !roots(plan).is_empty()));
    assert!(unresolved(&report)
        .iter()
        .all(|plan| roots(plan).is_empty()));
    assert!(report["inventoryIncomplete"].as_bool().unwrap());
    assert!(unresolved(&report)
        .iter()
        .all(|plan| plan["sourceIdentity"].is_null()));
}

#[test]
fn stable_ids_follow_native_installation_not_display_name() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    let bundle = root.join("Applications/One.app");
    app(&bundle, "org.fixture.One");
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let first = run(&mut backend, &scope);
    let bytes = fs::read_to_string(bundle.join("Contents/Info.plist")).unwrap();
    fs::write(
        bundle.join("Contents/Info.plist"),
        bytes.replace("Same display title", "A different title"),
    )
    .unwrap();
    let second = run(&mut backend, &scope);
    assert_eq!(plans(&first)[0]["appId"], plans(&second)[0]["appId"]);
    assert_eq!(
        roots(&plans(&first)[0])[0]["rootId"],
        roots(&plans(&second)[0])[0]["rootId"]
    );
    assert_ne!(
        plans(&first)[0]["displayName"],
        plans(&second)[0]["displayName"]
    );
}

#[test]
fn duplicate_bundle_id_refuses_data_association_for_both_installations() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    app(&root.join("Applications/One.app"), "org.fixture.Duplicate");
    app(&root.join("Applications/Two.app"), "org.fixture.Duplicate");
    fs::create_dir_all(root.join("home/Library/Application Support/org.fixture.Duplicate"))
        .unwrap();
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 2);
    for plan in plans(&report) {
        assert_eq!(roots(plan).len(), 1);
        assert_eq!(roots(plan)[0]["classification"], "install");
        assert!(has_reason(plan, "ambiguous_bundle_identifier"));
    }
}

#[test]
fn container_metadata_and_validated_signed_groups_bind_exact_owners() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    let bundle = root.join("Applications/One.app");
    app(&bundle, "org.fixture.One");
    let data = root.join("home/Library/Containers/org.fixture.One");
    container(&data, "org.fixture.One");
    for relative in [
        "Data/Documents",
        "Data/Library/Preferences",
        "Data/Library/Application Support",
    ] {
        fs::create_dir_all(data.join(relative)).unwrap();
    }
    let group = root.join("home/Library/Group Containers/group.org.fixture.shared");
    container(&group, "group.org.fixture.shared");
    let unrelated = root.join("home/Library/Group Containers/group.org.fixture.other");
    container(&unrelated, "group.org.fixture.other");
    let entitlement_xml = br#"<plist version="1.0"><dict><key>com.apple.security.application-groups</key><array><string>group.org.fixture.shared</string></array></dict></plist>"#;
    let groups = macos::parse_application_groups(entitlement_xml).unwrap();
    // Exercise the same parser with binary metadata too.
    let value = plist::Value::from_reader(std::io::Cursor::new(entitlement_xml)).unwrap();
    let mut binary = Vec::new();
    value.to_writer_binary(&mut binary).unwrap();
    assert_eq!(macos::parse_application_groups(&binary).unwrap(), groups);
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    backend
        .set_mac_signing(
            bundle,
            MacSigningEvidence {
                signing_identifier: Some("org.fixture.One".into()),
                application_groups: groups,
                signature_validated: true,
            },
        )
        .unwrap();
    let report = run(&mut backend, &scope);
    let plan = &plans(&report)[0];
    assert!(has_path(plan, &data));
    assert!(has_path(plan, &data.join("Data/Documents")));
    assert!(has_path(
        plan,
        &data.join("Data/Library/Application Support")
    ));
    assert!(has_path(plan, &data.join("Data/Library/Preferences")));
    assert!(has_path(plan, &group));
    assert!(!has_path(plan, &unrelated));
    let group_root = roots(plan)
        .iter()
        .find(|item| item["path"].as_str() == group.to_str())
        .unwrap();
    assert_eq!(group_root["confidence"], "signed_application_group");
    assert_eq!(
        group_root["ownership"],
        "shared_signed_application_group_not_exclusive"
    );
    assert!(plan["identityEvidence"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "validated_signed_bundle_identifier"));
}

#[test]
fn wrong_container_identifier_and_unsigned_or_mismatched_groups_are_refused() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    let bundle = root.join("Applications/One.app");
    app(&bundle, "org.fixture.One");
    let data = root.join("home/Library/Containers/org.fixture.One");
    container(&data, "org.fixture.Other");
    let group = root.join("home/Library/Group Containers/group.org.fixture.shared");
    container(&group, "group.org.fixture.shared");
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    for (validated, signing_id) in [(false, "org.fixture.One"), (true, "org.fixture.Other")] {
        backend
            .set_mac_signing(
                bundle.clone(),
                MacSigningEvidence {
                    signing_identifier: Some(signing_id.into()),
                    application_groups: vec!["group.org.fixture.shared".into()],
                    signature_validated: validated,
                },
            )
            .unwrap();
        let report = run(&mut backend, &scope);
        let plan = &plans(&report)[0];
        assert!(!has_path(plan, &data));
        assert!(!has_path(plan, &group));
        assert!(has_reason(plan, "signed_groups_unavailable"));
        assert!(has_reason(
            plan,
            "container_identifier_mismatch_or_unreadable"
        ));
    }
}

#[test]
fn relative_framework_link_is_not_walked_and_requires_engine_metadata_capability() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    let bundle = root.join("Applications/One.app");
    app(&bundle, "org.fixture.One");
    fs::create_dir_all(bundle.join("Contents/Frameworks/Fixture.framework/Versions/A")).unwrap();
    symlink(
        "A",
        bundle.join("Contents/Frameworks/Fixture.framework/Versions/Current"),
    )
    .unwrap();
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    let install = &roots(&plans(&report)[0])[0];
    assert!(install["requiredRootCapabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "safe_relative_link_metadata_without_traversal"));
    assert_eq!(install["exclusions"]["symlinkAndReparseTraversal"], true);
    assert_eq!(report["trackingAuthorized"], false);
}

#[test]
fn fixture_scope_symlinks_and_native_replacement_fail_closed() {
    let temp = temporary();
    let root = temp.path().join("sandbox");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("private"), b"outside fixture scope").unwrap();
    symlink(&outside, root.join("escape")).unwrap();
    fs::hard_link(outside.join("private"), root.join("hardlink")).unwrap();
    let mut backend = FixtureBundleBackend::new(&root, Platform::MacOs).unwrap();
    assert!(backend.read_metadata(&outside.join("private"), 64).is_err());
    assert!(backend
        .read_metadata(&root.join("escape/private"), 64)
        .is_err());
    assert!(backend.read_metadata(&root.join("hardlink"), 64).is_err());
    assert!(backend.inspect_native(&root.join("../outside")).is_err());
    fs::rename(&root, temp.path().join("moved")).unwrap();
    fs::create_dir(&root).unwrap();
    assert!(backend.list_directory(&root, 8).is_err());
}

#[test]
fn protected_quicksave_vault_and_caches_are_not_sources() {
    let temp = temporary();
    let root = temp.path();
    let mut scope = mac_scope(root);
    app(&root.join("Applications/One.app"), "org.fixture.One");
    let support = root.join("home/Library/Application Support/org.fixture.One");
    fs::create_dir_all(&support).unwrap();
    scope.protected_roots.push(support.clone());
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let report = run(&mut backend, &scope);
    let plan = &plans(&report)[0];
    assert!(!has_path(plan, &support));
    assert!(has_reason(plan, "protected_source_root"));
    let exclusions = &roots(plan)[0]["exclusions"];
    for component in ["caches", "logs", "vaults", "keychains", "quicksave"] {
        assert!(exclusions["caseInsensitivePathComponents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == component));
    }
}

fn steam_app(root: &Path, id: u32, name: &str) {
    fs::create_dir_all(root.join("steamapps/common").join(name)).unwrap();
    fs::write(
        root.join("steamapps/common").join(name).join("actual-file"),
        b"fixture game data",
    )
    .unwrap();
    fs::write(
        root.join(format!("steamapps/appmanifest_{id}.acf")),
        format!(r#""AppState" {{ "appid" "{id}" "name" "Same title" "installdir" "{name}" }}"#),
    )
    .unwrap();
}

#[test]
fn steam_shortcut_matches_only_a_verified_installation_with_the_same_id() -> Result<()> {
    let temp = temporary();
    let root = temp.path();
    let steam = root.join("Steam");
    steam_app(&steam, 480, "Install");
    let desktop = root.join("applications");
    fs::create_dir(&desktop)?;
    for (entry, command) in [
        ("installed.desktop", "steam steam://rungameid/480"),
        ("orphan.desktop", "/usr/games/steam steam://rungameid/481"),
        ("wrapper.desktop", r#"sh -c "steam steam://rungameid/480""#),
    ] {
        fs::write(
            desktop.join(entry),
            format!("[Desktop Entry]\nType=Application\nName=Same title\nExec={command}\n"),
        )?;
    }
    let mut scope = BundleInventoryScope {
        desktop_directories: vec![desktop],
        steam_roots: vec![steam.clone()],
        ..Default::default()
    };
    let mut backend = FixtureBundleBackend::new(root, Platform::Linux)?;
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 1, "{report}");
    let app = product(&report, "steam:480");
    assert!(has_path(app, &steam.join("steamapps/common/Install")));
    assert_eq!(app["sourceIdentity"]["app_id"], "steam:480");
    assert!(app["sourceIdentity"]["desktop_entry_id"].is_null());
    assert_eq!(report["discoveredApplications"], 3, "{report}");
    assert_eq!(unresolved(&report).len(), 2);
    let orphan = product(&report, "xdg-desktop:orphan.desktop");
    assert!(has_reason(orphan, "steam_shortcut_installation_unverified"));
    assert!(roots(orphan).is_empty() && orphan["sourceIdentity"].is_null());
    assert!(!has_reason(
        product(&report, "xdg-desktop:wrapper.desktop"),
        "steam_shortcut_installation_unverified"
    ));

    // Without an approved Steam scope, even the installed game's shortcut is
    // just a detection. It cannot cause a manifest or an executable to be opened.
    scope.steam_roots.clear();
    let report = run(&mut backend, &scope);
    assert!(plans(&report).is_empty());
    assert!(has_reason(
        product(&report, "xdg-desktop:installed.desktop"),
        "steam_shortcut_installation_unverified"
    ));
    Ok(())
}

#[test]
fn steam_userdata_uses_only_inventory_approved_exact_id_and_numeric_account_key() {
    let temp = temporary();
    let root = temp.path();
    let steam = root.join("Steam");
    steam_app(&steam, 480, "InstallA");
    steam_app(&steam, 481, "InstallB");
    for relative in [
        "userdata/100/480/remote",
        "userdata/100/481/remote",
        "userdata/Same title/480/remote",
    ] {
        fs::create_dir_all(steam.join(relative)).unwrap();
    }
    let mut scope = BundleInventoryScope {
        steam_roots: vec![steam.clone()],
        ..BundleInventoryScope::default()
    };
    scope.inventory_approved_steam_app_ids.insert(480);
    let mut backend = FixtureBundleBackend::new(root, Platform::Linux).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 2);
    let approved = product(&report, "steam:480");
    let other = product(&report, "steam:481");
    assert!(has_path(approved, &steam.join("userdata/100/480")));
    assert!(has_path(approved, &steam.join("userdata/100/480/remote")));
    assert_eq!(approved["sourceIdentity"]["app_id"], "steam:480");
    assert_eq!(approved["sourceIdentity"]["steam_app_id"], 480);
    assert_eq!(approved["sourceIdentity"]["launcher"], "steam");
    assert!(approved["sourceIdentity"]["canonical_executable"].is_null());
    assert!(!has_path(
        approved,
        &steam.join("userdata/Same title/480/remote")
    ));
    assert!(!has_path(other, &steam.join("userdata/100/481/remote")));
    assert!(has_reason(
        other,
        "steam_userdata_app_id_not_inventory_approved"
    ));
    // Borrow the same launcher root for every manifest, rather than consuming
    // the set on the first inventory-approved app.
    scope.inventory_approved_steam_app_ids.insert(481);
    let report = run(&mut backend, &scope);
    assert!(has_path(
        product(&report, "steam:480"),
        &steam.join("userdata/100/480/remote")
    ));
    assert!(has_path(
        product(&report, "steam:481"),
        &steam.join("userdata/100/481/remote")
    ));
    assert_eq!(
        product(&report, "steam:481")["sourceIdentity"]["app_id"],
        "steam:481"
    );
}

#[test]
fn linux_exact_xdg_and_flatpak_ids_not_exec_parent_or_title_ownership() {
    let temp = temporary();
    let root = temp.path();
    let desktop = root.join("desktop");
    fs::create_dir_all(&desktop).unwrap();
    let runtime = root.join("bin/fixture");
    executable(&runtime);
    fs::write(
        desktop.join("org.fixture.Native.desktop"),
        format!(
            "[Desktop Entry]\nType=Application\nName=Same title\nExec=\"{}\" --open %U\n",
            runtime.display()
        ),
    )
    .unwrap();
    fs::write(desktop.join("org.fixture.Flatpak.desktop"), "[Desktop Entry]\nType=Application\nName=Same title\nX-Flatpak=org.fixture.Flatpak\nExec=/usr/bin/flatpak run org.fixture.Flatpak\n").unwrap();
    fs::write(
        desktop.join("org.fixture.Mismatch.desktop"),
        "[Desktop Entry]\nType=Application\nName=Same title\nX-Flatpak=org.fixture.Other\n",
    )
    .unwrap();
    fs::write(
        desktop.join("simple-name.desktop"),
        "[Desktop Entry]\nType=Application\nName=Same title\nExec=fixture\n",
    )
    .unwrap();
    for relative in [
        "data/org.fixture.Native",
        "config/org.fixture.Native",
        "home/.var/app/org.fixture.Flatpak/data",
        "home/.var/app/org.fixture.Flatpak/config",
        "data/Same title",
        "home/.var/app/org.fixture.Other/data",
    ] {
        fs::create_dir_all(root.join(relative)).unwrap();
    }
    let scope = BundleInventoryScope {
        desktop_directories: vec![desktop],
        home: Some(root.join("home")),
        xdg_data_home: Some(root.join("data")),
        xdg_config_home: Some(root.join("config")),
        ..BundleInventoryScope::default()
    };
    let mut backend = FixtureBundleBackend::new(root, Platform::Linux).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(report["discoveredApplications"], 4);
    assert_eq!(plans(&report).len(), 2);
    assert_eq!(unresolved(&report).len(), 2);
    let native = product(&report, "xdg-desktop:org.fixture.Native.desktop");
    assert!(has_path(native, &runtime));
    assert!(has_path(native, &root.join("data/org.fixture.Native")));
    assert!(!has_path(native, runtime.parent().unwrap()));
    assert!(!has_path(native, &root.join("data/Same title")));
    assert_eq!(
        native["sourceIdentity"]["app_id"],
        "desktop:org.fixture.Native.desktop"
    );
    assert_eq!(
        native["sourceIdentity"]["desktop_entry_id"],
        "org.fixture.Native.desktop"
    );
    assert_eq!(
        native["sourceIdentity"]["canonical_executable"].as_str(),
        runtime.to_str()
    );
    let flatpak = product(&report, "xdg-desktop:org.fixture.Flatpak.desktop");
    assert!(has_path(
        flatpak,
        &root.join("home/.var/app/org.fixture.Flatpak/data")
    ));
    assert_eq!(flatpak["sourceIdentity"]["launcher"], "flatpak");
    assert!(flatpak["sourceIdentity"]["canonical_executable"].is_null());
    assert!(has_reason(
        product(&report, "xdg-desktop:org.fixture.Mismatch.desktop"),
        "ambiguous_flatpak_desktop_identifier"
    ));
    assert!(has_reason(
        product(&report, "xdg-desktop:simple-name.desktop"),
        "desktop_id_has_no_exact_data_namespace"
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_reviewed_zed_layout_requires_pinned_installation_and_exact_launcher() {
    use std::sync::Arc;

    let temp = temporary();
    let home = temp.path();
    let desktop = home.join(".local/share/applications");
    let config = home.join(".config");
    let installation = home.join(".local/zed.app");
    let runtime = installation.join("bin/zed");
    let launcher = desktop.join("dev.zed.Zed.desktop");
    for path in [&desktop, &config.join("zed"), &installation.join("share")] {
        fs::create_dir_all(path).unwrap();
    }
    executable(&runtime);
    fs::create_dir_all(installation.join("lib")).unwrap();
    fs::create_dir_all(installation.join("libexec")).unwrap();
    let write_launcher = |path: &Path| {
        fs::write(
            &launcher,
            format!(
                "[Desktop Entry]\nType=Application\nName=Zed\nExec={} %U\n",
                path.display()
            ),
        )
        .unwrap();
    };
    write_launcher(&runtime);
    let scope = BundleInventoryScope {
        desktop_directories: vec![desktop.clone()],
        xdg_config_home: Some(config.clone()),
        home: Some(home.into()),
        ..BundleInventoryScope::default()
    };
    let pin = |path: PathBuf| {
        let root = Arc::new(quicksave_platform::SafeRoot::open(&path).unwrap());
        ApprovedDiscoveryBase::from_pinned(path, root.clone(), root.identity().unwrap()).unwrap()
    };
    let mut proofs = vec![pin(desktop.clone()), pin(config.clone())];
    let discover = |proofs: &[ApprovedDiscoveryBase]| {
        discover_software_bundles_with_approved_bases(&scope, proofs).unwrap()
    };
    assert!(plans(&discover(&proofs)).is_empty());

    proofs.push(pin(installation.clone()));
    let report = discover(&proofs);
    let plan = product(&report, "xdg-desktop:dev.zed.Zed.desktop");
    for path in [
        &runtime,
        &installation.join("bin"),
        &installation.join("share"),
        &config.join("zed"),
    ] {
        assert!(has_path(plan, path), "missing reviewed root: {path:?}");
    }
    assert!(!has_path(plan, &installation));
    assert!(!has_path(plan, &config));
    assert_eq!(plan["rootsComplete"], false);
    assert_eq!(
        plan["sourceIdentity"]["canonical_executable"].as_str(),
        runtime.to_str()
    );

    let other = installation.join("bin/other");
    executable(&other);
    write_launcher(&other);
    let report = discover(&proofs);
    let plan = product(&report, "xdg-desktop:dev.zed.Zed.desktop");
    assert!(has_path(plan, &other));
    assert!(!has_path(plan, &installation.join("share")));
    assert!(!has_path(plan, &config.join("zed")));

    write_launcher(&runtime);
    fs::remove_file(&runtime).unwrap();
    symlink(&other, &runtime).unwrap();
    assert!(plans(&discover(&proofs)).is_empty());
}

// Project reviewed system paths onto a private directory. The actual approved
// backend still opens and verifies the fixture paths with retained handles.
#[cfg(target_os = "linux")]
struct SystemFixture<'a> {
    root: &'a Path,
    approved: NativeApprovedBundleBackend,
}
#[cfg(target_os = "linux")]
impl SystemFixture<'_> {
    fn local(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap())
    }
}
#[cfg(target_os = "linux")]
impl SoftwareBundleBackend for SystemFixture<'_> {
    fn platform(&self) -> Platform {
        Platform::Linux
    }
    fn kind(&self) -> BackendKind {
        BackendKind::IsolatedFixture
    }
    fn inspect_native(&mut self, path: &Path) -> Result<Option<NativeNode>> {
        self.approved.inspect_native(&self.local(path))
    }
    fn read_linux_snap_current(
        &mut self,
        base: &Path,
    ) -> Result<quicksave_platform::NativeLinkStamp> {
        self.approved.read_linux_snap_current(&self.local(base))
    }
    fn list_directory(&mut self, path: &Path, maximum: usize) -> Result<Option<DirectoryEntries>> {
        self.approved.list_directory(&self.local(path), maximum)
    }
    fn read_metadata(&mut self, path: &Path, maximum: usize) -> Result<Option<MetadataDocument>> {
        self.approved.read_metadata(&self.local(path), maximum)
    }
}

#[cfg(target_os = "linux")]
fn linux_launcher_fixture(root: &Path, desktop_dirs: &[&str], bases: &[&str]) -> Result<Value> {
    use std::sync::Arc;
    let local = |path: &str| root.join(path.trim_start_matches('/'));
    let native_scope = BundleInventoryScope {
        desktop_directories: desktop_dirs.iter().map(|path| local(path)).collect(),
        ..BundleInventoryScope::default()
    };
    let proofs = bases
        .iter()
        .map(|path| {
            let path = local(path);
            let pin = Arc::new(quicksave_platform::SafeRoot::open(&path)?);
            ApprovedDiscoveryBase::from_pinned(path, pin.clone(), pin.identity()?)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut backend = SystemFixture {
        root,
        approved: NativeApprovedBundleBackend::new(&native_scope, &proofs)?,
    };
    let scope = BundleInventoryScope {
        desktop_directories: desktop_dirs.iter().map(PathBuf::from).collect(),
        ..BundleInventoryScope::default()
    };
    Ok(run(&mut backend, &scope))
}

#[cfg(target_os = "linux")]
#[test]
fn linux_system_desktop_bare_commands_use_only_exact_pinned_executable_leaves() -> Result<()> {
    let temp = temporary();
    let local = |path: &str| temp.path().join(path.trim_start_matches('/'));
    let system = "/usr/share/applications";
    let system_local = "/usr/local/share/applications";
    let user = "/fixture/home/.local/share/applications";
    let dirs = [user, system_local, system];
    for root in dirs {
        fs::create_dir_all(local(root))?;
    }
    for path in [
        "/usr/bin/fixture-files",
        "/usr/local/bin/fixture-files",
        "/usr/bin/env",
        "/usr/bin/other",
    ] {
        executable(&local(path));
    }
    symlink("other", local("/usr/bin/linked"))?;
    let entry = |dir: &str, name: &str, command: &str, extra: &str| {
        fs::write(
            local(dir).join(format!("{name}.desktop")),
            format!(
            "[Desktop Entry]\nType=Application\nName=Synthetic launcher\nExec={command}\n{extra}"
        ),
        )
    };
    entry(
        system,
        "org.fixture.Files",
        "fixture-files --new-window %U",
        "",
    )?;
    entry(system_local, "local-files", "fixture-files %U", "")?;
    entry(user, "user-files", "fixture-files", "")?;
    entry(system, "wrapper", "env SOMETHING=value fixture-files", "")?;
    entry(system, "relative", "../fixture-files", "")?;
    entry(system, "linked", "linked", "")?;
    entry(system, "helper", "fixture-files", "NoDisplay=true\n")?;

    let report = linux_launcher_fixture(
        temp.path(),
        &dirs,
        &[user, system_local, system, "/usr/local/bin", "/usr/bin"],
    )?;
    assert_eq!(plans(&report).len(), 2, "{report}");
    for (id, runtime) in [
        ("org.fixture.Files", "/usr/bin/fixture-files"),
        ("local-files", "/usr/local/bin/fixture-files"),
    ] {
        let plan = product(&report, &format!("xdg-desktop:{id}.desktop"));
        assert_eq!(plan["sourceIdentity"]["canonical_executable"], runtime);
        assert_eq!(roots(plan).len(), 1);
        assert_eq!(roots(plan)[0]["classification"], "runtime");
        assert_eq!(roots(plan)[0]["path"], runtime);
        assert_eq!(plan["rootsComplete"], false);
    }
    let report = linux_launcher_fixture(
        temp.path(),
        &dirs,
        &[user, system_local, system, "/usr/local/bin"],
    )?;
    assert_eq!(
        plans(&report).len(),
        1,
        "No /usr/bin runtime without its own approved base"
    );
    assert!(roots(product(&report, "xdg-desktop:org.fixture.Files.desktop")).is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn linux_reviewed_snap_runtime_requires_exact_launcher_numeric_revision_and_approved_base(
) -> Result<()> {
    let temp = temporary();
    let local = |path: &str| temp.path().join(path.trim_start_matches('/'));
    let snap_dir = LINUX_SNAP_DESKTOP_DIRECTORY;
    fs::create_dir_all(local(snap_dir))?;
    let launcher = local(snap_dir).join("firefox_firefox.desktop");
    let exec = "/snap/firefox/87/usr/lib/firefox/firefox";
    executable(&local(exec));
    executable(&local("/snap/firefox/41/usr/lib/firefox/firefox"));
    executable(&local(
        "/snap/thunderbird/93/usr/lib/thunderbird/thunderbird",
    ));
    let link = local(FIREFOX_SNAP).join("current");
    symlink("87", &link)?;
    symlink("93", local(THUNDERBIRD_SNAP).join("current"))?;
    let entry = "[Desktop Entry]\nType=Application\nName=Fixture Firefox\nX-SnapInstanceName=firefox\nExec=/snap/bin/firefox %U\n";
    fs::write(&launcher, entry)?;
    fs::write(local(snap_dir).join("lookalike.desktop"), entry)?;
    fs::write(
        local(snap_dir).join("thunderbird_thunderbird.desktop"),
        entry.replace("firefox", "thunderbird"),
    )?;
    let discover = |bases: &[&str]| linux_launcher_fixture(temp.path(), &[snap_dir], bases);
    let bases = [snap_dir, FIREFOX_SNAP, THUNDERBIRD_SNAP];
    let report = discover(&bases)?;
    assert_eq!(plans(&report).len(), 2, "{report}");
    let firefox = |report: &Value| product(report, "xdg-desktop:firefox_firefox.desktop").clone();
    let plan = firefox(&report);
    assert_eq!(plan["sourceIdentity"]["canonical_executable"], exec);
    assert_eq!(roots(&plan).len(), 1);
    assert!(has_path(&plan, Path::new(exec)));
    assert!(has_reason(&plan, "snap_installation_partial"));
    assert!(has_reason(&plan, "snap_profile_unreviewed"));
    assert!(roots(&firefox(&discover(&[snap_dir, THUNDERBIRD_SNAP])?)).is_empty());
    assert!(roots(product(&report, "xdg-desktop:lookalike.desktop")).is_empty());
    for target in ["/snap/firefox/87", "../thunderbird/93", "087", "87/usr"] {
        fs::remove_file(&link)?;
        symlink(target, &link)?;
        assert!(
            roots(&firefox(&discover(&bases)?)).is_empty(),
            "adopted link {target}"
        );
    }
    fs::remove_file(&link)?;
    symlink("87", &link)?;
    fs::remove_file(local(exec))?;
    symlink("../../../../41/usr/lib/firefox/firefox", local(exec))?;
    assert!(
        roots(&firefox(&discover(&bases)?)).is_empty(),
        "followed an executable link"
    );
    fs::write(
        launcher,
        entry.replace("/snap/bin/firefox", "env /snap/bin/firefox"),
    )?;
    assert!(has_reason(
        &firefox(&discover(&bases)?),
        "snap_launcher_mismatch"
    ));
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn linux_reviewed_gnome_launchers_only_admit_exact_pinned_package_and_state_roots() -> Result<()> {
    use quicksave_platform::SafeRoot;
    use std::sync::Arc;

    let temp = temporary();
    let local = |path: &str| temp.path().join(path.trim_start_matches('/'));
    let system = "/usr/share/applications";
    let data = "/fixture/data";
    let user = "/fixture/data/applications";
    let text_id = "org.gnome.TextEditor.desktop";
    let shotwell_id = "org.gnome.Shotwell.desktop";
    let rhythmbox_id = "org.gnome.Rhythmbox3.desktop";
    let text_bin = "/usr/bin/gnome-text-editor";
    let shotwell_bin = "/usr/bin/shotwell";
    let rb_bin = "/usr/bin/rhythmbox";
    let text_drafts = "/fixture/data/org.gnome.TextEditor/drafts";
    let text_session = "/fixture/data/org.gnome.TextEditor/session.gvariant";
    let shotwell_data = "/fixture/data/shotwell/data";
    let rb_db = "/fixture/data/rhythmbox/rhythmdb.xml";
    let rb_playlists = "/fixture/data/rhythmbox/playlists.xml";
    let text_styles = "/usr/share/gnome-text-editor/styles";
    let shotwell_helpers = [
        "/usr/libexec/shotwell/shotwell-authenticator",
        "/usr/libexec/shotwell/shotwell-settings-migrator",
        "/usr/libexec/shotwell/shotwell-video-metadata-handler",
        "/usr/libexec/shotwell/shotwell-video-thumbnailer",
    ];
    let rb_resources = "/usr/share/rhythmbox/plugins";
    let rb_profiles = "/usr/share/rhythmbox/rhythmbox.gep";
    let shotwell_plugins = "/usr/lib/x86_64-linux-gnu/shotwell/plugins/builtin";
    let rb_plugins = "/usr/lib/x86_64-linux-gnu/rhythmbox/plugins";
    for path in [
        system,
        user,
        text_drafts,
        shotwell_data,
        shotwell_plugins,
        rb_plugins,
        text_styles,
        rb_resources,
        "/fixture/data/rhythmbox",
        "/fixture/data/shotwell/plugins",
        "/fixture/data/gnome-text-editor",
        "/fixture/data/gtksourceview-5/styles",
        "/fixture/data/org.gnome.Rhythmbox3",
        "/fixture/data/org.gnome.Shotwell",
        "/usr/share/rhythmbox-lookalike",
    ]
    .into_iter()
    .chain(LINUX_REVIEWED_RESOURCE_BASES.iter().copied())
    {
        fs::create_dir_all(local(path))?;
    }
    for path in [text_bin, shotwell_bin, rb_bin, "/usr/bin/rhythmbox-client"]
        .into_iter()
        .chain(shotwell_helpers)
    {
        executable(&local(path));
    }
    for path in [text_session, rb_db, rb_playlists, rb_profiles] {
        fs::write(local(path), b"synthetic state")?;
    }
    let write_entry = |dir: &str, id: &str, command: &str| {
        fs::write(local(dir).join(id), format!(
            "[Desktop Entry]\nType=Application\nName=Display title is not identity\nExec={command} %U\n"
        ))
    };
    write_entry(system, text_id, "gnome-text-editor")?;
    write_entry(system, shotwell_id, "shotwell")?;
    write_entry(system, rhythmbox_id, rb_bin)?;
    let scope = BundleInventoryScope {
        desktop_directories: vec![user.into(), system.into()],
        xdg_data_home: Some(data.into()),
        ..BundleInventoryScope::default()
    };
    let discover = |bases: &[&str]| -> Result<Value> {
        let proofs = bases
            .iter()
            .map(|base| {
                let path = local(base);
                let handle = Arc::new(SafeRoot::open(&path)?);
                ApprovedDiscoveryBase::from_pinned(path, Arc::clone(&handle), handle.identity()?)
            })
            .collect::<Result<Vec<_>>>()?;
        let native_scope = BundleInventoryScope {
            desktop_directories: vec![local(user), local(system)],
            xdg_data_home: Some(local(data)),
            ..BundleInventoryScope::default()
        };
        let mut backend = SystemFixture {
            root: temp.path(),
            approved: NativeApprovedBundleBackend::new(&native_scope, &proofs)?,
        };
        Ok(run(&mut backend, &scope))
    };
    let bases = [system, data, "/usr/bin", "/usr/lib"];
    let report = discover(&bases)?;
    assert_eq!(plans(&report).len(), 3, "{report}");
    assert!(!has_path(
        product(&report, "xdg-desktop:org.gnome.TextEditor.desktop"),
        Path::new(text_styles)
    ));
    let report = discover(&[&bases[..], LINUX_REVIEWED_RESOURCE_BASES].concat())?;
    for (id, bin, expected) in [
        (
            text_id,
            text_bin,
            &[
                (text_styles, "install"),
                (text_drafts, "save"),
                (text_session, "save"),
            ][..],
        ),
        (
            shotwell_id,
            shotwell_bin,
            &[
                (shotwell_helpers[0], "install"),
                (shotwell_helpers[1], "install"),
                (shotwell_helpers[2], "install"),
                (shotwell_helpers[3], "install"),
                (shotwell_plugins, "install"),
                (shotwell_data, "save"),
            ][..],
        ),
        (
            rhythmbox_id,
            rb_bin,
            &[
                (rb_resources, "install"),
                (rb_profiles, "install"),
                (rb_plugins, "install"),
                ("/usr/bin/rhythmbox-client", "install"),
                (rb_db, "save"),
                (rb_playlists, "save"),
            ][..],
        ),
    ] {
        let plan = product(&report, &format!("xdg-desktop:{id}"));
        assert_eq!(plan["sourceIdentity"]["canonical_executable"], bin);
        assert_eq!(roots(plan).len(), expected.len() + 1, "{plan}");
        for anchor in LINUX_REVIEWED_RESOURCE_BASES {
            assert!(!has_path(plan, Path::new(anchor)), "anchor is not a root");
        }
        for &(path, role) in expected {
            assert!(
                roots(plan)
                    .iter()
                    .any(|root| root["path"] == path && root["classification"] == role),
                "missing {role}: {path}"
            );
        }
        assert_eq!(plan["rootsComplete"], false);
        assert!(has_reason(plan, "linux_package_dependencies_partial"));
    }
    let report = discover(&[system, data, "/usr/lib"])?;
    assert!(
        plans(&report).is_empty(),
        "no reviewed executable base was approved"
    );
    write_entry(user, text_id, "gnome-text-editor")?;
    write_entry(system, shotwell_id, "/usr/local/bin/shotwell")?;
    fs::remove_file(local(rb_bin))?;
    symlink(local(text_bin), local(rb_bin))?;
    let report = discover(&[&bases[..], LINUX_REVIEWED_RESOURCE_BASES].concat())?;
    assert!(plans(&report).is_empty(), "{report}");
    for id in [text_id, shotwell_id] {
        assert!(has_reason(
            product(&report, &format!("xdg-desktop:{id}")),
            "reviewed_linux_launcher_mismatch"
        ));
    }
    assert!(has_reason(
        product(&report, "xdg-desktop:org.gnome.Rhythmbox3.desktop"),
        "desktop_executable_unverified"
    ));

    fs::remove_file(local(user).join(text_id))?;
    fs::remove_file(local(text_session))?;
    symlink(local(rb_db), local(text_session))?;
    let report = discover(&bases)?;
    let text = product(&report, "xdg-desktop:org.gnome.TextEditor.desktop");
    assert!(!has_path(text, Path::new(text_session)));
    assert!(has_path(text, Path::new(text_drafts)));
    Ok(())
}

#[test]
fn windows_explicit_identity_adapter_uses_known_folder_package_and_exact_reviewed_owner() {
    let temp = temporary();
    let root = temp.path();
    let local = root.join("known-local");
    let saves = root.join("known-saved-games");
    let install = root.join("installed-product");
    fs::create_dir_all(&install).unwrap();
    fs::write(install.join("real-file"), b"fixture package file").unwrap();
    let package = WindowsProductIdentity::PackageFamily {
        family_name: "Fixture.Product_abc123def4567".into(),
    };
    for relative in ["LocalState", "RoamingState", "Settings"] {
        fs::create_dir_all(
            local
                .join("Packages/Fixture.Product_abc123def4567")
                .join(relative),
        )
        .unwrap();
    }
    fs::create_dir_all(saves.join("ExactProfile")).unwrap();
    fs::create_dir_all(saves.join("Same title")).unwrap();
    let record = WindowsInstallation {
        identity: package.clone(),
        display_name: "Same title".into(),
        installation_path: Some(install.clone()),
        executable_path: None,
        reviewed_mappings: vec![
            WindowsReviewedMapping {
                exact_owner_id: package.stable_key().unwrap(),
                known_folder: WindowsKnownFolder::SavedGames,
                relative_path: ProfilePath::new("ExactProfile").unwrap(),
                classification: RootClassification::Save,
                profile_id: "fixture-reviewed-profile".into(),
            },
            WindowsReviewedMapping {
                exact_owner_id: "Same title".into(),
                known_folder: WindowsKnownFolder::SavedGames,
                relative_path: ProfilePath::new("Same title").unwrap(),
                classification: RootClassification::Save,
                profile_id: "not-an-identity-match".into(),
            },
        ],
    };
    let scope = BundleInventoryScope {
        windows_known_folders: [
            (WindowsKnownFolder::LocalAppData, local.clone()),
            (WindowsKnownFolder::SavedGames, saves.clone()),
        ]
        .into_iter()
        .collect(),
        ..BundleInventoryScope::default()
    };
    let mut backend = FixtureBundleBackend::new(root, Platform::Windows).unwrap();
    backend.set_windows_installations(vec![record]).unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 1);
    let plan = &plans(&report)[0];
    assert!(has_path(plan, &install));
    assert!(has_path(
        plan,
        &local.join("Packages/Fixture.Product_abc123def4567/LocalState")
    ));
    assert!(has_path(plan, &saves.join("ExactProfile")));
    assert!(!has_path(plan, &saves.join("Same title")));
    assert!(has_reason(plan, "reviewed_mapping_owner_mismatch"));
    assert_eq!(report["backend"], "isolated_fixture");
    assert_eq!(report["nativePackagingAcceptance"], false);
    assert_eq!(plan["installationIdentity"]["platform"], "unix"); // Not a fake Windows handle.
}

#[test]
fn windows_registry_identity_is_exact_not_title_and_missing_adapter_errors() {
    let temp = temporary();
    let root = temp.path();
    let scope = BundleInventoryScope {
        application_directories: vec![root.to_owned()],
        ..Default::default()
    };
    let mut backend = FixtureBundleBackend::new(root, Platform::Windows).unwrap();
    assert!(discover_software_bundles_with_backend(
        &mut backend,
        &scope,
        BundlePlanLimits::default()
    )
    .is_err());
    let install = root.join("installed");
    fs::create_dir_all(&install).unwrap();
    let good = WindowsProductIdentity::UninstallRegistry {
        hive: "HKEY_CURRENT_USER".into(),
        key: "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{12345}".into(),
    };
    let bad = WindowsProductIdentity::UninstallRegistry {
        hive: "Same title".into(),
        key: "Same title".into(),
    };
    backend
        .set_windows_installations(vec![
            WindowsInstallation {
                identity: good,
                display_name: "Same title".into(),
                installation_path: Some(install.clone()),
                executable_path: None,
                reviewed_mappings: Vec::new(),
            },
            WindowsInstallation {
                identity: bad,
                display_name: "Same title".into(),
                installation_path: Some(install),
                executable_path: None,
                reviewed_mappings: Vec::new(),
            },
        ])
        .unwrap();
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 1);
    assert_eq!(unresolved(&report).len(), 1);
    assert!(has_reason(
        &unresolved(&report)[0],
        "windows_product_identity_invalid"
    ));
}

struct AuditedBackend {
    inner: FixtureBundleBackend,
    read_paths: Vec<PathBuf>,
    mutate_executable_during_signing: Option<PathBuf>,
    deny_native_path: Option<PathBuf>,
}

struct NativeCatalogFixture {
    inner: FixtureBundleBackend,
    catalog: MacApplicationInventory,
    unavailable: bool,
    installation_base: PathBuf,
}
impl SoftwareBundleBackend for NativeCatalogFixture {
    fn platform(&self) -> Platform {
        Platform::MacOs
    }
    fn kind(&self) -> BackendKind {
        BackendKind::IsolatedFixture
    }
    fn mac_application_inventory(
        &mut self,
        _: &[PathBuf],
        _: usize,
    ) -> anyhow::Result<Option<MacApplicationInventory>> {
        if self.unavailable {
            return Err(
                anyhow::anyhow!("synthetic-private-native-error-body").context(
                    super::backend::MacInventoryFailure("native_inventory_response_decode"),
                ),
            );
        }
        Ok(Some(self.catalog.clone()))
    }
    fn inspect_native(&mut self, path: &Path) -> anyhow::Result<Option<NativeNode>> {
        assert!(
            path.starts_with(self.installation_base.parent().unwrap()),
            "unapproved OS hint must not be opened"
        );
        self.inner.inspect_native(path)
    }
    fn list_directory(
        &mut self,
        path: &Path,
        maximum: usize,
    ) -> anyhow::Result<Option<DirectoryEntries>> {
        assert_ne!(
            path, self.installation_base,
            "native inventory must not crawl application folders"
        );
        self.inner.list_directory(path, maximum)
    }
    fn read_metadata(
        &mut self,
        path: &Path,
        maximum: usize,
    ) -> anyhow::Result<Option<MetadataDocument>> {
        self.inner.read_metadata(path, maximum)
    }
}

#[test]
fn native_catalog_candidates_replace_folder_crawling_without_becoming_authority() {
    let temp = temporary();
    let scope = mac_scope(temp.path());
    let bundle = temp.path().join("Applications/Registered.app");
    app(&bundle, "org.fixture.Registered");
    let mut paths = vec![
        bundle.clone(),
        bundle,
        PathBuf::from("/outside-policy/Unknown.app"),
    ];
    let case_alias = temp.path().join("Applications/REGISTERED.app");
    if case_alias.exists() {
        paths.push(case_alias);
    }
    let mut backend = NativeCatalogFixture {
        inner: FixtureBundleBackend::new(temp.path(), Platform::MacOs).unwrap(),
        catalog: MacApplicationInventory {
            paths,
            incomplete: false,
        },
        unavailable: false,
        installation_base: temp.path().join("Applications"),
    };
    let report =
        discover_software_bundles_with_backend(&mut backend, &scope, BundlePlanLimits::default())
            .unwrap();
    assert_eq!(
        report["bundlePlans"].as_array().unwrap().len(),
        1,
        "{report}"
    );
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value["code"] == "native_application_candidate_rejected"));
}

#[test]
fn unavailable_or_partial_native_inventory_never_falls_back_to_folder_scanning() {
    for unavailable in [true, false] {
        let temp = temporary();
        let scope = mac_scope(temp.path());
        let bundle = temp.path().join("Applications/Present.app");
        app(&bundle, "org.fixture.Present");
        let mut backend = NativeCatalogFixture {
            inner: FixtureBundleBackend::new(temp.path(), Platform::MacOs).unwrap(),
            catalog: MacApplicationInventory {
                paths: vec![bundle],
                incomplete: true,
            },
            unavailable,
            installation_base: temp.path().join("Applications"),
        };
        let report = discover_software_bundles_with_backend(
            &mut backend,
            &scope,
            BundlePlanLimits::default(),
        )
        .unwrap();
        assert_eq!(report["inventoryIncomplete"], true, "{report}");
        assert_eq!(
            report["bundlePlans"].as_array().unwrap().len(),
            if unavailable { 0 } else { 1 }
        );
        if unavailable {
            assert!(report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value["code"] == "native_inventory_response_decode"));
            assert!(!report
                .to_string()
                .contains("synthetic-private-native-error-body"));
        }
    }
}

#[test]
fn native_registration_does_not_replace_missing_bundle_identity_with_a_name() {
    let temp = temporary();
    let scope = mac_scope(temp.path());
    let bundle = temp
        .path()
        .join("Applications/RegisteredWithoutMetadata.app");
    fs::create_dir_all(&bundle).unwrap();
    let mut backend = NativeCatalogFixture {
        inner: FixtureBundleBackend::new(temp.path(), Platform::MacOs).unwrap(),
        catalog: MacApplicationInventory {
            paths: vec![bundle],
            incomplete: false,
        },
        unavailable: false,
        installation_base: temp.path().join("Applications"),
    };
    let report = run(&mut backend, &scope);
    assert!(plans(&report).is_empty());
    assert_eq!(unresolved(&report).len(), 1);
    assert!(has_reason(
        &unresolved(&report)[0],
        "invalid_bundle_identity_metadata"
    ));
}

impl SoftwareBundleBackend for AuditedBackend {
    fn platform(&self) -> Platform {
        self.inner.platform()
    }
    fn kind(&self) -> BackendKind {
        BackendKind::IsolatedFixture
    }
    fn inspect_native(&mut self, path: &Path) -> Result<Option<NativeNode>> {
        if self.deny_native_path.as_deref() == Some(path) {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
        }
        self.inner.inspect_native(path)
    }
    fn list_directory(&mut self, path: &Path, maximum: usize) -> Result<Option<DirectoryEntries>> {
        self.inner.list_directory(path, maximum)
    }
    fn read_metadata(&mut self, path: &Path, maximum: usize) -> Result<Option<MetadataDocument>> {
        self.read_paths.push(path.to_owned());
        self.inner.read_metadata(path, maximum)
    }
    fn mac_signing_evidence(&mut self, path: &Path) -> Result<MacSigningEvidence> {
        if let Some(executable) = self.mutate_executable_during_signing.take() {
            fs::write(
                executable,
                b"changed executable fixture after its native observation",
            )
            .unwrap();
        }
        self.inner.mac_signing_evidence(path)
    }
}

#[test]
fn reads_only_installation_container_metadata_not_save_preferences_vault_or_account_contents() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    app(&root.join("Applications/One.app"), "org.fixture.One");
    fs::create_dir_all(root.join("home/Library/Preferences")).unwrap();
    fs::write(
        root.join("home/Library/Preferences/org.fixture.One.plist"),
        b"must not read private config",
    )
    .unwrap();
    fs::create_dir_all(root.join("home/Library/Application Support/org.fixture.One/vault"))
        .unwrap();
    fs::write(
        root.join("home/Library/Application Support/org.fixture.One/vault/master-key"),
        b"must not read",
    )
    .unwrap();
    let mut backend = AuditedBackend {
        inner: FixtureBundleBackend::new(root, Platform::MacOs).unwrap(),
        read_paths: Vec::new(),
        mutate_executable_during_signing: None,
        deny_native_path: None,
    };
    let report = run(&mut backend, &scope);
    assert_eq!(plans(&report).len(), 1);
    assert!(backend.read_paths.iter().all(|path| {
        matches!(
            path.file_name().and_then(|s| s.to_str()),
            Some("Info.plist" | ".com.apple.containermanagerd.metadata.plist")
        )
    }));
    for plan in plans(&report) {
        assert_eq!(plan["backupAuthority"], "not_granted");
        assert_eq!(plan["contentScanAuthorized"], false);
        assert_eq!(plan["trackingAuthorized"], false);
        assert_eq!(plan["uploadAuthorized"], false);
    }
}

#[test]
fn changed_executable_during_signing_refuses_verified_bundle_plan() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    let bundle = root.join("Applications/One.app");
    app(&bundle, "org.fixture.One");
    let mut inner = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    inner
        .set_mac_signing(
            bundle.clone(),
            MacSigningEvidence {
                signing_identifier: Some("org.fixture.One".into()),
                application_groups: Vec::new(),
                signature_validated: true,
            },
        )
        .unwrap();
    let mut backend = AuditedBackend {
        inner,
        read_paths: Vec::new(),
        mutate_executable_during_signing: Some(bundle.join("Contents/MacOS/fixture-executable")),
        deny_native_path: None,
    };
    let report = run(&mut backend, &scope);
    assert!(plans(&report).is_empty());
    assert_eq!(unresolved(&report).len(), 1);
    assert!(has_reason(
        &unresolved(&report)[0],
        "installation_changed_during_signing"
    ));
}

#[test]
fn metadata_entries_paths_and_root_budgets_are_hard_bounded() {
    let temp = temporary();
    let root = temp.path();
    let mut scope = mac_scope(root);
    app(&root.join("Applications/One.app"), "org.fixture.One");
    app(&root.join("Applications/Two.app"), "org.fixture.Two");
    let mut backend = FixtureBundleBackend::new(root, Platform::MacOs).unwrap();
    let limits = BundlePlanLimits {
        max_entries_per_directory: 1,
        max_total_entries: 1,
        ..BundlePlanLimits::default()
    };
    let report = discover_software_bundles_with_backend(&mut backend, &scope, limits).unwrap();
    assert_eq!(report["examinedEntries"], 1);
    assert_eq!(report["inventoryIncomplete"], true);
    assert!(report["discoveredApplications"].as_u64().unwrap() <= 1);
    let limits = BundlePlanLimits {
        max_metadata_bytes_per_file: 1,
        max_total_metadata_bytes: 1,
        ..BundlePlanLimits::default()
    };
    let report = discover_software_bundles_with_backend(&mut backend, &scope, limits).unwrap();
    assert!(plans(&report).is_empty());
    assert_eq!(unresolved(&report).len(), 2);
    assert_eq!(report["inventoryIncomplete"], true);
    let limits = BundlePlanLimits {
        max_total_plan_bytes: 1,
        ..BundlePlanLimits::default()
    };
    let report = discover_software_bundles_with_backend(&mut backend, &scope, limits).unwrap();
    assert!(plans(&report).is_empty());
    assert_eq!(report["discoveredApplications"], 2);
    assert_eq!(report["omittedApplications"], 2);
    assert_eq!(report["inventoryIncomplete"], true);
    scope.application_directories = vec![root.join("../outside")];
    assert!(discover_software_bundles_with_backend(
        &mut backend,
        &scope,
        BundlePlanLimits::default()
    )
    .is_err());
}

#[test]
fn denied_installation_stays_unresolved_without_reading_its_metadata() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    let denied = root.join("Applications/Denied.app");
    app(&denied, "org.fixture.Denied");
    let mut backend = AuditedBackend {
        inner: FixtureBundleBackend::new(root, Platform::MacOs).unwrap(),
        read_paths: Vec::new(),
        mutate_executable_during_signing: None,
        deny_native_path: Some(denied.clone()),
    };
    let report = run(&mut backend, &scope);
    assert!(plans(&report).is_empty());
    assert_eq!(unresolved(&report).len(), 1);
    assert!(has_reason(
        &unresolved(&report)[0],
        "installation_identity_unverified"
    ));
    assert_eq!(report["inventoryIncomplete"], true);
    assert!(backend.read_paths.is_empty());
    assert!(report["diagnostics"].as_array().unwrap().iter().any(|row| {
        row["code"] == "native_permission_denied" && row["path"].as_str() == denied.to_str()
    }));
}

#[test]
fn native_permission_gap_is_distinct_from_absent_root_and_never_counted_as_source() {
    let temp = temporary();
    let root = temp.path();
    let scope = mac_scope(root);
    app(&root.join("Applications/One.app"), "org.fixture.One");
    let denied = root.join("home/Library/Application Support/org.fixture.One");
    fs::create_dir_all(&denied).unwrap();
    let mut backend = AuditedBackend {
        inner: FixtureBundleBackend::new(root, Platform::MacOs).unwrap(),
        read_paths: Vec::new(),
        mutate_executable_during_signing: None,
        deny_native_path: Some(denied.clone()),
    };
    let report = run(&mut backend, &scope);
    let plan = &plans(&report)[0];
    assert!(has_reason(plan, "native_permission_denied"));
    assert!(!has_path(plan, &denied));
    assert_eq!(plan["rootsComplete"], false);
    assert_eq!(report["inventoryIncomplete"], true);
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "native_permission_denied"));
}
