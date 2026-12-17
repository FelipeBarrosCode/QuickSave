// SPDX-License-Identifier: GPL-3.0-only
//! macOS-shaped metadata on synthetic Unix files, not live macOS inventory.

use super::StoreAdapter;
use anyhow::{bail, Context, Result};
use quicksave_integrations::{
    bundles::{
        discover_software_bundles_with_backend, BundleInventoryScope, BundlePlanLimits,
        FixtureBundleBackend,
    },
    profiles::Platform,
};
use quicksave_platform::SafeRoot;
use quicksave_state::{MemoryVault, NativeFileStampID, WorkspaceStore};
use quicksave_tracking::{StartupAdmission, Tracker, TrackingPolicy};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

const TITLE: &str = "Synthetic Editor";
const INFO_PLIST: &str = "Contents/Info.plist";
const EXECUTABLE: &str = "Contents/MacOS/fixture-editor";

struct Fixture {
    temporary: tempfile::TempDir,
    applications: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        // Resolve only the temp anchor (which can itself be a symlink on macOS).
        let temporary = tempfile::tempdir_in(fs::canonicalize(std::env::temp_dir())?)?;
        Ok(Self {
            applications: temporary.path().join("Applications"),
            home: temporary.path().join("fixture-home"),
            temporary,
        })
    }

    fn app(&self, name: &str, bundle_id: &str) -> Result<PathBuf> {
        let bundle = self.applications.join(name);
        fs::create_dir_all(bundle.join("Contents/MacOS"))?;
        fs::write(
            bundle.join(INFO_PLIST),
            format!(
                r#"<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{bundle_id}</string>
<key>CFBundleDisplayName</key><string>{TITLE}</string>
<key>CFBundleExecutable</key><string>fixture-editor</string>
</dict></plist>"#
            ),
        )?;
        let executable = bundle.join(EXECUTABLE);
        fs::write(&executable, b"synthetic executable bytes, never executed")?;
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
        Ok(bundle)
    }

    fn enroll(&self, expected_apps: usize) -> Result<Indexed> {
        let workspace = self.temporary.path().join("workspace");
        let bases = [
            self.applications.clone(),
            self.home.join("Library/Application Support"),
            self.home.join("Library/Containers"),
        ];
        let mut proofs = Vec::new();
        for base in &bases {
            fs::create_dir_all(base)?;
            let identity = SafeRoot::open(base)?.identity()?;
            proofs.push(json!({"path": base, "kind": "directory", "identity": identity}));
        }
        let scope = BundleInventoryScope {
            application_directories: vec![self.applications.clone()],
            home: Some(self.home.clone()),
            protected_roots: vec![workspace.clone()],
            ..Default::default()
        };
        let mut backend = FixtureBundleBackend::new(self.temporary.path(), Platform::MacOs)?;
        let report = discover_software_bundles_with_backend(
            &mut backend,
            &scope,
            BundlePlanLimits::default(),
        )?;

        let vault = Arc::new(MemoryVault::default());
        let result = {
            let store = WorkspaceStore::open_with_vault(&workspace, vault.clone())?;
            let (tracker, _admission) = open_tracker(&store, &workspace)?;
            let result = crate::enrollment::materialize(
                &store,
                &tracker,
                &json!({
                    "report": report,
                    "replacePolicy": true,
                    "nativeScope": {
                        "baseDirectories": bases,
                        "installationDirectories": [&self.applications],
                        "excludedPaths": [&workspace],
                    },
                    "_approvedPaths": proofs,
                    "roles": ["installation", "save", "config"],
                }),
            )
            .context("materialize macOS fixture candidates")?;
            tracker.shutdown()?;
            result
        };
        let bundles = result["bundles"].as_array().context("missing bundles")?;
        assert_eq!(bundles.len(), expected_apps, "{result}");

        // Reload the authenticated sidecars; assertions must not rely on the
        // in-memory snapshots from materialization or a fresh watcher scan.
        let store = WorkspaceStore::open_with_vault(&workspace, vault)?;
        let (tracker, admission) = open_tracker(&store, &workspace)?;
        Ok(Indexed {
            tracker,
            _admission: admission,
            store,
            bundles: bundles.clone(),
        })
    }
}

fn open_tracker(store: &WorkspaceStore, path: &Path) -> Result<(Arc<Tracker>, StartupAdmission)> {
    // Keep background reconciliation suspended so each listing tests the
    // specific revision we materialized or scanned explicitly.
    Tracker::open_suspended_with_verification_progress(
        Arc::new(StoreAdapter {
            store: store.clone(),
            isolated: false,
        }),
        Arc::new(|_| bail!("macOS launcher fixtures never authorize autosave")),
        TrackingPolicy::new(path),
        &|_, _| {},
        &mut |_, _, _| {},
    )
}

struct Indexed {
    tracker: Arc<Tracker>,
    _admission: StartupAdmission,
    store: WorkspaceStore,
    bundles: Vec<Value>,
}

impl Indexed {
    fn assert_app(&self, bundle: &Path, bundle_id: &str, data_files: &[&Path]) -> Result<Value> {
        let path = json!(bundle);
        let materialized = self
            .bundles
            .iter()
            .find(|app| {
                app["roots"]
                    .as_array()
                    .is_some_and(|roots| roots.iter().any(|root| root["path"] == path))
            })
            .with_context(|| format!("no materialized record for {}", bundle.display()))?;
        let id = materialized["id"].as_str().context("missing software ID")?;
        assert!(self.store.verify_tracking_grant(id)?, "{id}");
        let record = self.tracker.bundle_record(id)?;
        let executable = bundle.join(EXECUTABLE);
        assert_eq!(record["appId"], materialized["appId"]);
        assert_eq!(record["name"], TITLE);
        assert_eq!(
            record["sourceIdentity"]["app_id"],
            format!("mac-bundle:{bundle_id}")
        );
        assert_eq!(
            record["sourceIdentity"]["canonical_executable"],
            json!(executable)
        );
        assert_eq!(record["sourceIdentity"]["launcher"], "native");
        assert_eq!(
            record["bundleIndexSource"]["revisionId"],
            materialized["bundle"]["revisionId"]
        );
        assert_eq!(
            record["bundleIndexSource"]["contentState"],
            "metadata_indexed"
        );

        let expected: BTreeSet<_> = [bundle.join(INFO_PLIST), executable]
            .into_iter()
            .chain(data_files.iter().map(|path| path.to_path_buf()))
            .collect();
        let listed: BTreeSet<_> = regular_files(&self.tracker, &record)?.into_keys().collect();
        assert_eq!(listed, expected, "files for {}", bundle.display());
        assert_eq!(record["fileCount"], json!(expected.len()));
        Ok(record)
    }

    fn selected_owners(&self, paths: &[&Path]) -> Result<BTreeMap<PathBuf, Value>> {
        let mut proofs = Vec::new();
        for path in paths {
            let parent = SafeRoot::open(path.parent().context("missing fixture file parent")?)?;
            let leaf = path
                .file_name()
                .and_then(|name| name.to_str())
                .context("invalid fixture leaf")?;
            let stamp = parent.file_metadata(leaf)?;
            proofs.push(json!({
                "path": path, "kind": "file", "identity": NativeFileStampID::from(&stamp),
                "parentIdentity": parent.identity()?, "stamp": stamp,
            }));
        }
        let added = self
            .tracker
            .add_files(&json!({"paths": paths, "_approvedPaths": proofs}))?;
        let id = added["id"]
            .as_str()
            .context("missing selected-file source ID")?;
        self.tracker.scan_metadata(id)?;
        let record = self.tracker.bundle_record(id)?;
        assert!(
            record["sourceIdentity"].is_null(),
            "display attribution must not change source authority"
        );
        regular_files(&self.tracker, &record)?
            .into_iter()
            .map(|(path, file)| {
                let owner = file
                    .get("softwareOwner")
                    .context("missing file attribution")?;
                Ok((path, owner.clone()))
            })
            .collect()
    }
}

fn regular_files(tracker: &Tracker, record: &Value) -> Result<BTreeMap<PathBuf, Value>> {
    let id = record["id"].as_str().context("missing software ID")?;
    let roots = record["roots"]
        .as_array()
        .context("missing tracked roots")?;
    let page = tracker.file_listing(id, None, 20)?;
    assert_eq!(page.get("nextCursor"), Some(&Value::Null), "{page}");
    let mut files = BTreeMap::new();
    for file in page["files"].as_array().context("missing file listing")? {
        if file["kind"] != "file" {
            continue;
        }
        let root = roots
            .iter()
            .find(|root| root["id"] == file["rootId"])
            .context("unknown file root")?;
        let path = Path::new(root["path"].as_str().context("missing root path")?).join(
            file["path"]
                .as_str()
                .context("missing relative file path")?,
        );
        assert!(
            files.insert(path.clone(), file.clone()).is_none(),
            "duplicate file: {}",
            path.display()
        );
    }
    Ok(files)
}

#[test]
fn macos_fixture_attributes_same_title_apps_by_exact_bundle_id() -> Result<()> {
    const ORDINARY: &str = "org.fixture.OrdinaryEditor";
    const CONTAINERIZED: &str = "org.fixture.ContainerEditor";
    let fixture = Fixture::new()?;
    let ordinary = fixture.app("Ordinary.app", ORDINARY)?;
    let sandboxed = fixture.app("Sandboxed.app", CONTAINERIZED)?;
    let support = fixture.home.join("Library/Application Support");
    let container = fixture.home.join("Library/Containers").join(CONTAINERIZED);
    let ordinary_save = support.join(ORDINARY).join("save.dat");
    let container_save = container.join("Data/Documents/save.dat");
    let title_only_save = support.join(TITLE).join("save.dat");
    for path in [&ordinary_save, &container_save, &title_only_save] {
        fs::create_dir_all(path.parent().context("missing fixture save directory")?)?;
        fs::write(path, b"same leaf name and same bytes")?;
    }
    fs::write(
        container.join(".com.apple.containermanagerd.metadata.plist"),
        format!(
            r#"<plist version="1.0"><dict><key>MCMMetadataIdentifier</key><string>{CONTAINERIZED}</string></dict></plist>"#
        ),
    )?;

    let indexed = fixture.enroll(2)?;
    let first = indexed.assert_app(&ordinary, ORDINARY, &[&ordinary_save])?;
    let second = indexed.assert_app(&sandboxed, CONTAINERIZED, &[&container_save])?;
    assert_ne!(first["appId"], second["appId"]);
    assert_eq!(
        indexed.selected_owners(&[&ordinary_save, &container_save, &title_only_save])?,
        BTreeMap::from([
            (
                ordinary_save,
                json!({"id": format!("mac-bundle:{ORDINARY}"), "name": TITLE})
            ),
            (
                container_save,
                json!({"id": format!("mac-bundle:{CONTAINERIZED}"), "name": TITLE})
            ),
            (title_only_save, Value::Null),
        ])
    );
    indexed.tracker.shutdown()?;
    Ok(())
}

#[test]
fn macos_fixture_duplicate_bundle_ids_keep_shared_data_unassigned() -> Result<()> {
    const DUPLICATE: &str = "org.fixture.DuplicateEditor";
    let fixture = Fixture::new()?;
    let first = fixture.app("First.app", DUPLICATE)?;
    let second = fixture.app("Second.app", DUPLICATE)?;
    let shared = fixture
        .home
        .join("Library/Application Support")
        .join(DUPLICATE);
    fs::create_dir_all(&shared)?;
    let shared_save = shared.join("save.dat");
    fs::write(&shared_save, b"neither installation owns this save")?;

    let indexed = fixture.enroll(2)?;
    let first_record = indexed.assert_app(&first, DUPLICATE, &[])?;
    let second_record = indexed.assert_app(&second, DUPLICATE, &[])?;
    assert_ne!(first_record["appId"], second_record["appId"]);
    for (record, installation) in [(&first_record, &first), (&second_record, &second)] {
        let roots = record["roots"]
            .as_array()
            .context("missing installation roots")?;
        assert_eq!(
            roots.len(),
            1,
            "ambiguous data must not receive a tracking grant"
        );
        assert_eq!(roots[0]["path"], json!(installation));
        assert_eq!(roots[0]["role"], "installation");
    }
    assert_eq!(
        indexed.selected_owners(&[&shared_save])?,
        BTreeMap::from([(shared_save, Value::Null)])
    );
    indexed.tracker.shutdown()?;
    Ok(())
}
