// SPDX-License-Identifier: GPL-3.0-only
//! Synthetic registry records, real retained filesystem handles and persistence.
use super::*;
use anyhow::Context;
use quicksave_integrations::{
    bundles::{
        discover_software_bundles_with_backend, ApprovedDiscoveryBase, BackendKind,
        BundleInventoryScope, BundlePlanLimits, DirectoryEntries, MetadataDocument,
        NativeApprovedBundleBackend, NativeNode, RootClassification, SoftwareBundleBackend,
        WindowsInstallation, WindowsKnownFolder, WindowsProductIdentity, WindowsReviewedMapping,
    },
    profiles::{Platform, ProfilePath},
};
use quicksave_platform::SafeRoot;
use std::path::PathBuf;

struct InjectedRegistry {
    native: NativeApprovedBundleBackend,
    installations: Vec<WindowsInstallation>,
    inventory_calls: usize,
}

impl SoftwareBundleBackend for InjectedRegistry {
    fn platform(&self) -> Platform {
        Platform::Windows
    }
    fn kind(&self) -> BackendKind {
        self.native.kind()
    }
    fn inspect_native(&mut self, path: &Path) -> Result<Option<NativeNode>> {
        self.native.inspect_native(path)
    }
    fn list_directory(&mut self, path: &Path, maximum: usize) -> Result<Option<DirectoryEntries>> {
        self.native.list_directory(path, maximum)
    }
    fn read_metadata(&mut self, path: &Path, maximum: usize) -> Result<Option<MetadataDocument>> {
        self.native.read_metadata(path, maximum)
    }
    fn windows_installations(&mut self, maximum: usize) -> Result<Vec<WindowsInstallation>> {
        // Never delegate inventory: only filesystem operations use the real adapter.
        self.inventory_calls += 1;
        ensure!(
            self.installations.len() <= maximum,
            "synthetic inventory exceeds limit"
        );
        Ok(self.installations.clone())
    }
}

struct Fixture {
    _temporary: tempfile::TempDir,
    data: PathBuf,
    report: Value,
    native_scope: Value,
    proofs: Value,
}

impl Fixture {
    fn plan() -> Result<Self> {
        let temporary = tempfile::tempdir()?;
        // Do not canonicalize to a verbatim Windows path: native inventory accepts
        // ordinary local drive paths, and the handles establish actual identity.
        let base = temporary.path();
        let programs = base.join("Programs");
        let app = programs.join("SyntheticApplication");
        let local = base.join("LocalData");
        let data = base.join("PrivateWorkspace");
        std::fs::create_dir_all(&app)?;
        std::fs::create_dir(&local)?;
        std::fs::write(
            app.join("application.bin"),
            b"isolated nonempty application bytes",
        )?;
        let scope = BundleInventoryScope {
            application_directories: vec![programs.clone()],
            windows_known_folders: [(WindowsKnownFolder::LocalAppData, local.clone())].into(),
            protected_roots: vec![data.clone()],
            ..Default::default()
        };
        let mut caps = Vec::new();
        for path in [&programs, &local] {
            let root = Arc::new(SafeRoot::open(path)?);
            let identity = root.identity()?;
            caps.push(ApprovedDiscoveryBase::from_pinned(
                path.clone(),
                root,
                identity,
            )?);
        }
        let mut backend = InjectedRegistry {
            native: NativeApprovedBundleBackend::new(&scope, &caps)?,
            installations: vec![WindowsInstallation {
                identity: WindowsProductIdentity::UninstallRegistry {
                    hive: "HKEY_CURRENT_USER".into(),
                    key: r"Software\Microsoft\Windows\CurrentVersion\Uninstall\QuickSaveSyntheticFixture".into(),
                },
                display_name: "Synthetic Windows Application".into(),
                installation_path: Some(PathBuf::from(app.to_str().unwrap().to_uppercase())),
                executable_path: None,
                reviewed_mappings: Vec::new(),
            }],
            inventory_calls: 0,
        };
        let report = discover_software_bundles_with_backend(
            &mut backend,
            &scope,
            BundlePlanLimits::default(),
        )
        .context("synthetic registry -> real approved Windows planner")?;
        ensure!(
            backend.inventory_calls == 1,
            "planner did not use injected inventory"
        );
        ensure!(
            report["bundlePlans"]
                .as_array()
                .is_some_and(|plans| plans.len() == 1),
            "planner produced no exact application: {report}"
        );
        let plan = &report["bundlePlans"][0];
        ensure!(
            plan["sourceRoots"].as_array().is_some_and(|roots| roots
                .iter()
                .any(|root| root["classification"] == "install"
                    && root["status"] == "verified_candidate")),
            "no verified installation: {report}"
        );
        // The policy names the SAME base with different casing from the planner.
        // A case-sensitive tracker prefix must not reject this native capability.
        let policy_programs = PathBuf::from(programs.to_str().unwrap().to_uppercase());
        ensure!(
            !Path::new(plan["sourceRoots"][0]["path"].as_str().unwrap())
                .starts_with(&policy_programs),
            "fixture must exercise different lexical base casing"
        );
        let mut proofs = Vec::new();
        for path in [&policy_programs, &local] {
            proofs.push(json!({"path":path,"kind":"directory","identity":SafeRoot::open(path)?.identity()?}));
        }
        Ok(Self {
            native_scope: json!({"baseDirectories":[policy_programs,local],
                "installationDirectories":[policy_programs],"excludedPaths":[data]}),
            proofs: json!(proofs),
            report,
            data,
            _temporary: temporary,
        })
    }
}

#[test]
fn synthetic_registry_plans_with_real_windows_approved_handles_without_live_inventory() -> Result<()>
{
    Fixture::plan()?;
    Ok(())
}

#[test]
fn windows_planner_to_tracker_persists_nonempty_installation_index() -> Result<()> {
    let fixture = Fixture::plan()?;
    let vault = Arc::new(quicksave_state::MemoryVault::default());
    let store = WorkspaceStore::open_with_vault(&fixture.data, vault.clone())
        .context("Windows enrollment E2E: create durable isolated workspace (no barrier bypass)")?;
    let tracker = Tracker::open(
        Arc::new(StoreAdapter {
            store: store.clone(),
            isolated: false,
        }),
        Arc::new(|_| bail!("synthetic enrollment never authorizes autosave")),
        TrackingPolicy::new(&fixture.data),
    )
    .context("Windows enrollment E2E: open real tracker")?;
    let data_only = crate::enrollment::materialize(
        &store,
        &tracker,
        &json!({
            "report":fixture.report,"replacePolicy":true,
            "nativeScope":fixture.native_scope,"_approvedPaths":fixture.proofs,
            "roles":["save","config"],
        }),
    )
    .context("Windows enrollment E2E: initial data-only approval")?;
    ensure!(
        data_only["bundles"].as_array().is_some_and(Vec::is_empty),
        "Data-only approval must not create an installation placeholder: {data_only}"
    );
    let prior = store
        .app_tracking_policy()?
        .context("data-only policy missing")?;
    let mut stale = json!({"replacePolicy":true,"_priorPolicy":prior});
    stale["_priorPolicy"]["policyScope"]["policyId"] = json!("changed-policy");
    let error = crate::enrollment::enrollment_policy(&store, &stale).unwrap_err();
    ensure!(
        error
            .to_string()
            .contains("approved tracking policy changed"),
        "{error}"
    );
    let result = crate::enrollment::materialize(
        &store,
        &tracker,
        &json!({
            "report":fixture.report,"replacePolicy":true,
            "nativeScope":fixture.native_scope,"_approvedPaths":fixture.proofs,
            "roles":["installation","runtime","save","config"],
            "_priorPolicy":prior,
        }),
    )
    .context("Windows enrollment E2E: authorize and persist real installation index")?;
    ensure!(
        result["bundles"]
            .as_array()
            .is_some_and(|bundles| bundles.len() == 1),
        "Windows enrollment E2E: no nonempty persisted bundle; native diagnostics: {result}"
    );
    let id = result["bundles"][0]["id"]
        .as_str()
        .context("persisted bundle ID missing")?;
    let record = store.software_record(id)?;
    ensure!(
        record["fileCount"].as_u64().is_some_and(|count| count > 0),
        "persisted index is empty: {record}"
    );
    ensure!(
        record["logicalBytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0),
        "persisted index has no actual bytes"
    );
    ensure!(
        record["bundleIndexSource"].is_object(),
        "durable index sidecar is missing"
    );
    ensure!(
        store.verify_tracking_grant(id)?,
        "persisted native tracking grant is invalid"
    );
    let policy = store
        .app_tracking_policy()?
        .context("policy not persisted")?;
    for base in policy["policyScope"]["baseDirectories"].as_array().unwrap() {
        if base["path"] == fixture.native_scope["baseDirectories"][1] {
            let roles = base["allowedRoles"].as_array().unwrap();
            ensure!(
                !roles.contains(&json!("installation")) && !roles.contains(&json!("runtime")),
                "data anchor received installation authority"
            );
        }
    }
    tracker.shutdown()?;
    let reopened_store = WorkspaceStore::open_with_vault(&fixture.data, vault)?;
    let reopened = Tracker::open(
        Arc::new(StoreAdapter {
            store: reopened_store.clone(),
            isolated: false,
        }),
        Arc::new(|_| bail!("synthetic enrollment never authorizes autosave")),
        TrackingPolicy::new(&fixture.data),
    )?;
    let retained = reopened.bundle_record(id)?;
    ensure!(
        retained["fileCount"]
            .as_u64()
            .is_some_and(|count| count > 0),
        "reopened index is empty"
    );
    ensure!(
        reopened.file_listing(id, None, 20)?["files"]
            .as_array()
            .is_some_and(|files| !files.is_empty()),
        "reopened persisted index contains no files"
    );
    reopened.shutdown()?;
    Ok(())
}

#[test]
fn windows_package_family_enrolls_exact_state_and_attributes_only_indexed_files() -> Result<()> {
    const FAMILY: &str = "Fixture.StoreGame_abc123def4567";
    const TITLE: &str = "Synthetic Store Game";
    const SAVE: &str = "slot.sav";
    let canonical_id = format!("windows-package:{FAMILY}");
    let temporary = tempfile::tempdir()?;
    let local = temporary.path().join("LocalData");
    let data = temporary.path().join("PrivateWorkspace");
    let package = local.join("Packages").join(FAMILY);
    let expected = [
        ("LocalState", "data", "save", SAVE),
        ("Settings", "config", "config", "settings.dat"),
        ("RoamingState", "save", "save", "roaming.sav"),
    ]
    .map(|(dir, classification, role, leaf)| (package.join(dir), classification, role, leaf));
    let cache = package.join("LocalCache");
    let same_title = local.join(TITLE);
    for (dir, leaf) in expected
        .iter()
        .map(|(dir, _, _, leaf)| (dir, *leaf))
        .chain([(&cache, SAVE), (&same_title, SAVE)])
    {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join(leaf), b"synthetic package state")?;
    }

    let scope = BundleInventoryScope {
        windows_known_folders: [(WindowsKnownFolder::LocalAppData, local.clone())].into(),
        protected_roots: vec![data.clone()],
        ..Default::default()
    };
    let pinned = Arc::new(SafeRoot::open(&local)?);
    let identity = pinned.identity()?;
    let base = ApprovedDiscoveryBase::from_pinned(local.clone(), pinned, identity.clone())?;
    let mut backend = InjectedRegistry {
        native: NativeApprovedBundleBackend::new(&scope, &[base])?,
        installations: vec![WindowsInstallation {
            identity: WindowsProductIdentity::PackageFamily {
                family_name: FAMILY.into(),
            },
            display_name: TITLE.into(),
            installation_path: None,
            executable_path: None,
            reviewed_mappings: vec![WindowsReviewedMapping {
                exact_owner_id: TITLE.into(),
                known_folder: WindowsKnownFolder::LocalAppData,
                relative_path: ProfilePath::new(TITLE)?,
                classification: RootClassification::Save,
                profile_id: "fixture-title-decoy".into(),
            }],
        }],
        inventory_calls: 0,
    };
    let report =
        discover_software_bundles_with_backend(&mut backend, &scope, BundlePlanLimits::default())
            .context("plan the injected Windows package family")?;
    assert_eq!(backend.inventory_calls, 1);
    let plans = report["bundlePlans"].as_array().context("missing plans")?;
    assert_eq!(plans.len(), 1, "{report}");
    let plan = &plans[0];
    assert_eq!(plan["productId"], canonical_id.as_str());
    let planned_roots = plan["sourceRoots"]
        .as_array()
        .context("missing package roots")?;
    assert_eq!(planned_roots.len(), expected.len(), "{plan}");
    assert!(
        plan["unresolvedReasons"]
            .as_array()
            .context("missing package diagnostics")?
            .iter()
            .any(|reason| reason["code"] == "reviewed_mapping_owner_mismatch"),
        "title-only mapping was not refused: {plan}"
    );

    let store =
        WorkspaceStore::open_with_vault(&data, Arc::new(quicksave_state::MemoryVault::default()))?;
    // Keep the background watcher from racing the explicit metadata observations.
    let (tracker, _startup) = Tracker::open_suspended_with_verification_progress(
        Arc::new(StoreAdapter {
            store: store.clone(),
            isolated: false,
        }),
        Arc::new(|_| bail!("synthetic enrollment never authorizes autosave")),
        TrackingPolicy::new(&data),
        &|_, _| {},
        &mut |_, _, _| {},
    )?;
    let result = crate::enrollment::materialize(
        &store,
        &tracker,
        &json!({
            "report":report,"replacePolicy":true,"roles":["save","config"],
            "nativeScope":{"baseDirectories":[local],"installationDirectories":[],"excludedPaths":[data]},
            "_approvedPaths":[{"path":local,"kind":"directory","identity":identity}],
        }),
    )
    .context("materialize the approved Windows package state")?;
    let bundles = result["bundles"].as_array().context("missing bundles")?;
    assert_eq!(bundles.len(), 1, "{result}");
    assert_eq!(store.document()?.software.len(), 1);
    let id = bundles[0]["id"].as_str().context("missing bundle ID")?;
    let record = store.software_record(id)?;
    assert_eq!(record["appId"], canonical_id.as_str());
    assert_eq!(record["sourceIdentity"]["app_id"], canonical_id.as_str());
    assert_eq!(record["sourceIdentity"]["display_name"], TITLE);
    assert!(record["sourceIdentity"]["canonical_executable"].is_null());
    assert_eq!(record["bundleIndexSource"]["coverage"], "partial");
    assert_eq!(record["fileCount"], json!(expected.len()));
    assert!(
        store.verify_tracking_grant(id)?,
        "invalid package tracking grant"
    );

    let roots = record["roots"]
        .as_array()
        .context("missing approved roots")?;
    assert_eq!(roots.len(), expected.len(), "{record}");
    let page = tracker.file_listing(id, None, 20)?;
    let files = page["files"].as_array().context("missing indexed files")?;
    assert_eq!(files.len(), expected.len(), "{page}");
    assert!(page["nextCursor"].is_null(), "{page}");
    for (dir, classification, role, leaf) in &expected {
        let root = roots
            .iter()
            .find(|root| root["path"] == json!(dir))
            .with_context(|| format!("missing approved root {}", dir.display()))?;
        assert_eq!(root["role"], *role);
        assert_eq!(root["source"]["classification"], *classification);
        assert_eq!(root["source"]["ownership"], "exact_windows_package_family");
        let file = files
            .iter()
            .find(|file| file["rootId"] == root["id"] && file["path"] == *leaf)
            .with_context(|| {
                format!(
                    "missing indexed file {leaf} under {}: {page}",
                    dir.display()
                )
            })?;
        assert_eq!(file["kind"], "file");
    }

    // The same filename, bytes and even display title don't confer package ownership.
    let local_state = package.join("LocalState");
    let picked = tracker.add_files(&json!({
        "name":TITLE,
        "paths":[local_state.join(SAVE),cache.join(SAVE),same_title.join(SAVE)],
    }))?;
    let picked_id = picked["id"].as_str().context("missing manual source ID")?;
    let indexed = tracker.scan_metadata(picked_id)?;
    let roots = indexed["software"]["roots"]
        .as_array()
        .context("missing selected roots")?;
    let page = tracker.file_listing(picked_id, None, 20)?;
    let files = page["files"].as_array().context("missing selected files")?;
    assert_eq!(files.len(), 3, "{page}");
    for (dir, owner) in [
        (&local_state, json!({"id":canonical_id,"name":TITLE})),
        (&cache, Value::Null),
        (&same_title, Value::Null),
    ] {
        let root = roots
            .iter()
            .find(|root| root["path"] == json!(dir))
            .with_context(|| format!("missing picked root {}", dir.display()))?;
        let file = files
            .iter()
            .find(|file| file["rootId"] == root["id"] && file["path"] == SAVE)
            .with_context(|| format!("missing picked file under {}", dir.display()))?;
        assert_eq!(file.get("softwareOwner"), Some(&owner), "{dir:?}: {file}");
    }
    tracker.shutdown()?;
    Ok(())
}
