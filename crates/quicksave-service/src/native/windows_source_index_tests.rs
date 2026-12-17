// SPDX-License-Identifier: GPL-3.0-only
//! Isolated Windows metadata import; never query registry or launch an application.
use super::*;
use anyhow::Context;
use quicksave_integrations::{
    bundles::{
        discover_software_bundles_with_backend, ApprovedDiscoveryBase, BackendKind,
        BundleInventoryScope, BundlePlanLimits, DirectoryEntries, MetadataDocument,
        NativeApprovedBundleBackend, NativeNode, SoftwareBundleBackend, WindowsInstallation,
        WindowsProductIdentity,
    },
    profiles::Platform,
};
use quicksave_platform::SafeRoot;
use std::{
    path::PathBuf,
    sync::{atomic::AtomicUsize, mpsc},
    time::Duration,
};
use tokio::sync::oneshot;

const FIXTURE_WAIT: Duration = Duration::from_secs(20);
// A stalled implementation must fail the observer's deadline, not pass because
// the paused producer/worker released itself first.
const PAUSE_WAIT: Duration = Duration::from_secs(90);

type Resume = mpsc::Sender<()>;
type Entered = oneshot::Receiver<String>;

struct Pause(Mutex<Option<(oneshot::Sender<String>, mpsc::Receiver<()>)>>);

impl Pause {
    fn new() -> (Arc<Self>, Entered, Resume) {
        let (entered, wait) = oneshot::channel();
        let (release, paused) = mpsc::channel();
        (
            Arc::new(Self(Mutex::new(Some((entered, paused))))),
            wait,
            release,
        )
    }

    fn at(&self, id: &str) -> Result<()> {
        let gate = self.0.lock().unwrap().take();
        if let Some((entered, release)) = gate {
            let _ = entered.send(id.to_owned());
            release.recv_timeout(PAUSE_WAIT)?;
        }
        Ok(())
    }

    fn preparation_hook(self: Arc<Self>) -> crate::observation::WindowsSourcePrepareHook {
        Arc::new(move |software| {
            let _ = self.at(software);
        })
    }
}

async fn entered(gate: Entered) -> Result<String> {
    Ok(tokio::time::timeout(FIXTURE_WAIT, gate).await??)
}

#[test]
fn source_db_failure_is_visible_when_discovery_fills_all_diagnostic_slots() {
    let mut diagnostics = vec![json!({"code":"preexisting"}); 256];
    prepend_source_diagnostic(
        &mut diagnostics,
        json!({"code":"native_source_graph_incomplete"}),
    );
    assert_eq!(diagnostics.len(), 256);
    assert_eq!(diagnostics[0]["code"], "native_source_graph_incomplete");
    assert_eq!(diagnostics[255]["code"], "preexisting");
}

#[test]
fn startup_reservation_releases_after_hydration_failure() -> Result<()> {
    let startup = Arc::new(SavedIndexStartup::default());
    startup.ensure_available()?;
    let work = || -> Result<()> {
        let _reservation = startup.reserve()?;
        assert!(startup.reserve().is_err());
        assert!(startup.ensure_available().is_err());
        bail!("synthetic hydration failure");
    };
    assert_eq!(
        work().unwrap_err().to_string(),
        "synthetic hydration failure"
    );
    startup.ensure_available()
}

struct BlockNextStartupApp {
    store: StoreAdapter,
    second: String,
    gate: Option<Arc<Pause>>,
}

impl TrackingStore for BlockNextStartupApp {
    fn load_records(&self) -> Result<Vec<Value>> {
        self.store.load_records()
    }
    fn save_record(&self, record: &Value) -> Result<()> {
        self.store.save_record(record)
    }
    fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
        TrackingStore::issue_grant(&self.store, kind, scope)
    }
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        if kind == "tracking" && scope["softwareId"] == self.second {
            if let Some(gate) = &self.gate {
                gate.at(&self.second)?;
            }
        }
        TrackingStore::verify_grant(&self.store, kind, scope, grant)
    }
    fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
        if checks
            .iter()
            .any(|(kind, scope, _)| *kind == "tracking" && scope["softwareId"] == self.second)
        {
            if let Some(gate) = &self.gate {
                gate.at(&self.second)?;
            }
        }
        TrackingStore::verify_grant_batch(&self.store, checks)
    }
    fn commit_metadata_reenrollment(
        &self,
        expected: &Value,
        replacement: &Value,
        is_current: &dyn Fn() -> bool,
        build: &mut quicksave_tracking::ReconcileRecordBuilder<'_>,
    ) -> Result<Option<quicksave_tracking::NewTrackingBundleGrants>> {
        TrackingStore::commit_metadata_reenrollment(
            &self.store,
            expected,
            replacement,
            is_current,
            build,
        )
    }
    fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()> {
        TrackingStore::revoke_grant(&self.store, kind, scope)
    }
    fn provider_writable(&self, provider_id: &str) -> Result<bool> {
        TrackingStore::provider_writable(&self.store, provider_id)
    }
}

// The service must reach guarded native capture, never a transport or an
// unguarded upload. The real Windows metadata writer and Tracker run normally.
struct ReadinessProbe {
    engine: EngineAdapter,
    submissions: Mutex<Vec<Value>>,
}

impl ServiceEngine for ReadinessProbe {
    fn shutdown<'a>(&'a self) -> NativeFuture<'a, ()> {
        self.engine.shutdown()
    }
    fn native_capture_supported(&self) -> bool {
        true
    }
    fn call<'a>(
        &'a self,
        method: &'a str,
        access: Option<ProviderAccess>,
        input: Value,
    ) -> NativeFuture<'a, Value> {
        match method {
            "preflight" => Box::pin(async { Ok(json!({"available":true})) }),
            "health_check" => Box::pin(async {
                Ok(json!({
                    "canList":true,"canRead":true,"repositoryAccessible":true,
                    "repositoryEmpty":false,"keyVerified":true,
                }))
            }),
            "register" | "recent" => self.engine.call(method, access, input),
            _ => {
                Box::pin(async { bail!("Unexpected source operation in manual readiness fixture") })
            }
        }
    }
    fn upload_guarded<'a>(
        &'a self,
        _: ProviderAccess,
        _: Value,
        _: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async { bail!("The readiness fixture refuses unguarded source capture") })
    }
    fn retry_guarded<'a>(&'a self, _: &'a str, _: PublishGuard) -> NativeFuture<'a, Value> {
        Box::pin(async { bail!("No native retry in the readiness fixture") })
    }
    fn upload_captured_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
        _: Arc<dyn quicksave_noland::capture_control::NativeCaptureController>,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            guard()?;
            ensure!(
                selection["providerId"] == access.provider_id,
                "Fixture target mismatch"
            );
            self.submissions.lock().unwrap().push(selection);
            bail!("Fixture stops at guarded capture admission; no provider I/O")
        })
    }
}

struct SyntheticRegistry {
    native: NativeApprovedBundleBackend,
    installations: Vec<WindowsInstallation>,
}
impl SoftwareBundleBackend for SyntheticRegistry {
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
        ensure!(
            maximum >= self.installations.len(),
            "synthetic inventory bound"
        );
        Ok(self.installations.clone())
    }
}

#[test]
#[ignore = "requires Windows volume-flush privilege for synthetic durable workspace and source DB"]
fn windows_startup_defers_source_walk_until_explicit_registration() -> Result<()> {
    saved_index_startup(true, false, false, false, false)
}

#[test]
#[ignore = "requires Windows volume-flush privilege for synthetic encrypted workspace and source DB"]
fn windows_encrypted_startup_defers_source_walk_until_explicit_registration() -> Result<()> {
    saved_index_startup(true, false, true, false, false)
}

#[test]
#[ignore = "requires Windows volume-flush privilege for synthetic durable workspace and source DB"]
fn windows_saved_index_startup_requires_explicit_reconciliation_of_prior_pause() -> Result<()> {
    saved_index_startup(true, false, true, true, false)
}

#[test]
#[ignore = "requires Windows volume-flush service or privilege for synthetic durable workspace and source DB"]
fn windows_refresh_recovers_stale_enrollment_when_discovery_batch_changes() -> Result<()> {
    saved_index_startup(true, false, true, true, true)
}

#[test]
#[ignore = "requires Windows volume-flush privilege for synthetic durable Tracker sidecars"]
fn windows_isolated_saved_index_startup_verifies_without_importing() -> Result<()> {
    saved_index_startup(false, false, false, false, false)
}

#[test]
#[ignore = "requires Windows volume-flush privilege for synthetic durable workspace and source DB"]
fn windows_fresh_index_can_review_before_its_own_db_ack_and_then_use_indexed_capture() -> Result<()>
{
    saved_index_startup(true, true, true, false, false)
}

struct InstallationProjectionFixture {
    _temporary: tempfile::TempDir,
    data: PathBuf,
    home: PathBuf,
    programs: PathBuf,
    installation: PathBuf,
    outside: PathBuf,
    vault: Arc<quicksave_state::MemoryVault>,
    queued: Arc<AtomicUsize>,
}

impl InstallationProjectionFixture {
    fn new() -> Result<Self> {
        let temporary = tempfile::tempdir()?;
        let data = temporary.path().join("Workspace");
        let home = temporary.path().join("Home");
        let programs = temporary.path().join("Programs");
        let installation = programs.join("ProjectionFixture");
        let outside = temporary.path().join("Outside");
        for directory in [&home, &installation, &outside] {
            std::fs::create_dir_all(directory)?;
        }
        Ok(Self {
            _temporary: temporary,
            data,
            home,
            programs,
            installation,
            outside,
            vault: Arc::new(quicksave_state::MemoryVault::default()),
            queued: Default::default(),
        })
    }

    fn open(&self) -> Result<(WorkspaceStore, Arc<NativeEngine>)> {
        let store = WorkspaceStore::open_with_vault(&self.data, self.vault.clone())?;
        let engine = NativeEngine::open(&self.data, &self.home)?.with_workspace(store.clone())?;
        Ok((store, Arc::new(engine)))
    }

    fn tracking(&self, store: &WorkspaceStore, engine: &Arc<NativeEngine>) -> TrackingAdapter {
        let mut policy = TrackingPolicy::new(&self.data);
        policy.supports_metadata_snapshots = true;
        let queued = self.queued.clone();
        TrackingAdapter {
            tracker: Mutex::new(None),
            saved_index_startup: Default::default(),
            source_prepare_hook: None,
            store: store.clone(),
            engine: Some(engine.clone()),
            observation: Mutex::new(None),
            observation_enabled: true,
            bootstrap: Some(TrackingBootstrap {
                store: Arc::new(StoreAdapter {
                    store: store.clone(),
                    isolated: false,
                }),
                enqueue: Arc::new(move |_| {
                    queued.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    bail!("synthetic fixture cannot enqueue autosave")
                }),
                policy,
            }),
        }
    }

    fn enrollment(&self, excluded_child: Option<&Path>) -> Result<Value> {
        let protected_roots = std::iter::once(self.data.clone())
            .chain(excluded_child.map(Path::to_path_buf))
            .collect::<Vec<_>>();
        let scope = BundleInventoryScope {
            application_directories: vec![self.programs.clone()],
            protected_roots: protected_roots.clone(),
            ..Default::default()
        };
        let base = Arc::new(SafeRoot::open(&self.programs)?);
        let identity = base.identity()?;
        let mut backend = SyntheticRegistry {
            native: NativeApprovedBundleBackend::new(
                &scope,
                &[ApprovedDiscoveryBase::from_pinned(
                    self.programs.clone(),
                    base,
                    identity.clone(),
                )?],
            )?,
            installations: vec![WindowsInstallation {
                identity: WindowsProductIdentity::UninstallRegistry {
                    hive: "HKEY_CURRENT_USER".into(),
                    key: r"Software\Microsoft\Windows\CurrentVersion\Uninstall\QuickSaveProjectionFixture".into(),
                },
                display_name: "Synthetic projected installation".into(),
                installation_path: Some(self.installation.clone()),
                executable_path: None,
                reviewed_mappings: vec![],
            }],
        };
        let report = discover_software_bundles_with_backend(
            &mut backend,
            &scope,
            BundlePlanLimits::default(),
        )?;
        let report = serde_json::to_value(report)?;
        let candidate = only_projection_fixture_row(&report["bundlePlans"])?;
        let root = only_projection_fixture_row(&candidate["sourceRoots"])?;
        assert_eq!(root["path"], json!(self.installation));
        assert_eq!(root["status"], "verified_candidate");
        Ok(json!({"report":report,"replacePolicy":true,
            "nativeScope":{"baseDirectories":[self.programs],"installationDirectories":[self.programs],
                "excludedPaths":protected_roots},
            "_approvedPaths":[{"path":self.programs,"kind":"directory","identity":identity}],
            "roles":["installation"]}))
    }

    fn db(&self) -> Result<rusqlite::Connection> {
        Ok(rusqlite::Connection::open_with_flags(
            self.data.join("shared-storage/state/state.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?)
    }

    fn assert_revision_rows(&self, record: &Value, names: &[&str]) -> Result<()> {
        let db = self.db()?;
        let mut select = db.prepare(
            "SELECT n.relative_path, p.canonical_path FROM apps app
             JOIN native_metadata_v1 n ON n.app_id=app.app_id
             JOIN paths p ON p.path_id=n.path_id
             JOIN path_associations a ON a.path_id=p.path_id AND a.app_id=app.app_id
             JOIN file_state_index f ON f.app_id=app.app_id AND f.canonical_path=p.canonical_path
              AND f.relative_path=n.relative_path
              AND f.logical_root=printf('native-windows-v1:%d:%s%d:%s%d:%s',
               length(n.instance_id),n.instance_id,length(n.revision),n.revision,length(n.logical_root),n.logical_root)
             WHERE app.app_id=?1 AND n.instance_id=?2 AND n.revision=?3
              AND f.trust_state='VERIFY_REQUIRED' AND p.content_hash IS NULL AND f.content_hash IS NULL
             ORDER BY n.relative_path",
        )?;
        let app = record["sourceIdentity"]["app_id"]
            .as_str()
            .context("missing canonical source app ID")?;
        let instance = record["appId"].as_str().context("missing instance ID")?;
        let revision = dto::id(&record["bundleIndexSource"], "revisionId")?;
        let rows = select
            .query_map([app, instance, revision], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let count: i64 = db.query_row(
            "SELECT count(*) FROM native_metadata_v1 WHERE app_id=?1 AND instance_id=?2 AND revision=?3",
            [app, instance, revision],
            |row| row.get(0),
        )?;
        assert_eq!(count as usize, names.len());
        assert_eq!(
            rows.iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            names
        );
        for (name, path) in rows {
            assert_eq!(
                std::fs::canonicalize(path)?,
                std::fs::canonicalize(self.installation.join(name))?
            );
        }
        Ok(())
    }

    fn assert_projected_record(
        &self,
        store: &WorkspaceStore,
        software: &str,
        names: &[&str],
    ) -> Result<Value> {
        let record = store.software_record(software)?;
        let root = only_projection_fixture_row(&record["roots"])?;
        assert_eq!(root["path"], json!(self.installation));
        assert_eq!(root["role"], "installation");
        assert_eq!(root["allowedFiles"], json!(names));
        assert_eq!(record["bundleIndexSource"]["coverage"], "partial");
        assert_eq!(record["autoEnrollment"]["rootsComplete"], false);
        assert!(
            record["autoEnrollment"]["unresolvedRoots"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["code"] == "windows_installation_projected"
                    && entry["rootId"] == root["id"]
                    && entry["preventsFullScopeCapture"] == true),
            "{record}"
        );
        assert_eq!(record["authorizationPending"], false);
        assert!(store.verify_tracking_grant(software)?);
        assert_eq!(record["autosave"], false);
        assert_eq!(record["baselineFullScope"], false);
        assert!(record["pendingWork"].is_null());
        assert!(record["captureReceipt"].is_null());
        assert_ne!(record["status"], "saved");
        Ok(record)
    }

    fn assert_no_queued_work(&self) {
        assert_eq!(self.queued.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

fn only_projection_fixture_row(rows: &Value) -> Result<&Value> {
    let rows = rows.as_array().context("expected fixture rows")?;
    ensure!(rows.len() == 1, "expected one fixture row, got {rows:?}");
    Ok(&rows[0])
}

fn assert_metadata_only_source(observation: &Value, count: usize) {
    assert_eq!(
        observation["sourceIndexStatus"], "registered",
        "{observation}"
    );
    let graph = &observation["sourceGraph"];
    assert_eq!(graph["sourceIndexedInstances"], 1, "{graph}");
    assert_eq!(graph["sourceIndexedNodes"], count, "{graph}");
    assert_eq!(graph["fileStateTrust"], "VERIFY_REQUIRED");
    for key in ["coverageTrusted", "complete", "saved", "cloudWrite"] {
        assert_eq!(graph[key], false, "{graph}");
    }
}

#[tokio::test]
#[ignore = "requires Windows volume-flush service or privilege for synthetic durable workspace and source DB"]
async fn windows_installation_projection_indexes_only_fixed_direct_leaves() -> Result<()> {
    let fixture = InstallationProjectionFixture::new()?;
    let names = ["Alpha.EXE", "Support.dll"];
    for name in names {
        std::fs::write(fixture.installation.join(name), b"safe direct fixture file")?;
    }
    std::fs::write(
        fixture.installation.join("sample.pem"),
        b"excluded name; never opened by projection",
    )?;
    std::fs::create_dir(fixture.installation.join("Nested.exe"))?;
    std::fs::write(
        fixture.installation.join("Nested.exe/Child.exe"),
        b"not direct",
    )?;
    std::fs::write(
        fixture.outside.join("Target.exe"),
        b"outside the installation",
    )?;
    std::fs::hard_link(
        fixture.outside.join("Target.exe"),
        fixture.installation.join("Hard.exe"),
    )?;
    let junction = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J", "Junction.exe", r"..\..\Outside"])
        .current_dir(&fixture.installation)
        .output()?;
    ensure!(
        junction.status.success(),
        "isolated junction: {} {}",
        String::from_utf8_lossy(&junction.stdout),
        String::from_utf8_lossy(&junction.stderr)
    );

    let (store, engine) = fixture.open()?;
    let tracking = fixture.tracking(&store, &engine);
    let provider = store.connect_provider(&json!({
        "kind":"generic_s3","name":"Synthetic projection provider","bucket":"projection-fixture-bucket",
        "prefix":"projection-fixture","readOnly":true,"fields":{"endpoint":"https://projection.example.invalid"},
        "credentials":{"type":"s3","value":{"access_key_id":"SYNTHETIC","secret_access_key":"SYNTHETIC"}}
    }))?;
    let provider = dto::id(&provider["providers"][0], "id")?;
    store.record_provider_health(
        provider,
        &json!({"providerId":provider,"canList":true,
        "repositoryAccessible":true,"repositoryEmpty":true,"canRead":false,"keyVerified":false}),
    )?;
    store.grant_provider_write(provider)?;
    let mut input = fixture.enrollment(None)?;
    input["defaultProviderId"] = json!(provider);
    let result = tracking.call_inner("materialize_bundles", &input)?;
    let bundle = only_projection_fixture_row(&result["bundles"])
        .with_context(|| format!("initial projected materialization: {result}"))?;
    assert_eq!(bundle["fullScopeCaptureBlocked"], true, "{result}");
    assert_eq!(result["partialBundles"], 1, "{result}");
    let software = dto::id(bundle, "id")?;
    assert_metadata_only_source(&result["observation"], names.len());
    let record = fixture.assert_projected_record(&store, software, &names)?;
    fixture.assert_revision_rows(&record, &names)?;
    let counts: (i64, i64, i64, i64) = fixture.db()?.query_row(
        "SELECT (SELECT count(*) FROM apps), (SELECT count(*) FROM paths),
         (SELECT count(*) FROM path_associations), (SELECT count(*) FROM file_state_index)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    assert_eq!(counts, (1, 2, 2, 2));

    std::fs::write(
        fixture.installation.join("Later.exe"),
        b"not explicitly allowed",
    )?;
    input["replacePolicy"] = json!(false);
    input["explicitAuthorizationRecheck"] = json!(true);
    let refreshed = tracking.call_inner("materialize_bundles", &input)?;
    assert_metadata_only_source(&refreshed["observation"], names.len());
    let refreshed = fixture.assert_projected_record(&store, software, &names)?;
    assert_eq!(refreshed["roots"], record["roots"]);
    assert_eq!(refreshed["trackingGrant"], record["trackingGrant"]);
    fixture.assert_revision_rows(&refreshed, &names)?;
    tracking.shutdown()?;
    engine.shutdown().await?;
    drop((tracking, engine, store));
    fixture.assert_revision_rows(&refreshed, &names)?;

    let (store, engine) = fixture.open()?;
    let tracking = fixture.tracking(&store, &engine);
    let restarted = tracking.refresh_observation()?;
    assert_metadata_only_source(&restarted, names.len());
    let metrics = engine.native_index_import_metrics()?;
    assert_eq!(metrics["durableReuses"], 1, "{metrics}");
    assert_eq!(metrics["transactions"], 0, "{metrics}");
    assert_eq!(metrics["globalInvalidations"], 0, "{metrics}");
    let restored = fixture.assert_projected_record(&store, software, &names)?;
    assert_eq!(restored["roots"], record["roots"]);
    assert_eq!(restored["trackingGrant"], record["trackingGrant"]);
    fixture.assert_revision_rows(&restored, &names)?;
    let whole_app = tracking
        .tracker()?
        .prepare_upload_scope(software, provider, None);
    let error = whole_app.expect_err("A DB acknowledgement is not whole-app capture authority");
    assert!(
        format!("{error:#}").contains("full-scope save/head"),
        "{error:#}"
    );
    fixture.assert_projected_record(&store, software, &names)?;
    let tracker = tracking.tracker()?;
    let autosave = tracker.configure_autosave(software, provider, true);
    assert!(autosave
        .unwrap_err()
        .to_string()
        .contains("explicit file selection"));
    let root_id = dto::id(&restored["roots"][0], "id")?;
    let leaf = quicksave_tracking::file_id(root_id, names[0]);
    let work =
        tracker.prepare_upload_scope(software, provider, Some(std::slice::from_ref(&leaf)))?;
    assert_eq!(work["fileIds"], json!([leaf]));
    assert_eq!(work["deletedFileIds"], json!([]));
    assert_eq!(work["automatic"], false);
    assert_eq!(work["captureSource"]["selectionKind"], "selected_nodes");
    assert!(work["captureSource"]["expectedFullScope"].is_null());
    assert_eq!(tracker.performance_counters()["filesHashed"], 0);
    tracker.complete_upload(
        dto::id(&work, "workId")?,
        work["generation"].as_u64().unwrap(),
        false,
    )?;
    tracking.shutdown()?;
    engine.shutdown().await?;
    fixture.assert_no_queued_work();
    Ok(())
}

#[tokio::test]
#[ignore = "requires Windows volume-flush service or privilege for synthetic durable workspace and source DB"]
async fn windows_installation_projection_triggers_on_excluded_name_alone() -> Result<()> {
    let fixture = InstallationProjectionFixture::new()?;
    std::fs::write(
        fixture.installation.join("Safe.exe"),
        b"ordinary fixture file",
    )?;
    std::fs::write(
        fixture.installation.join("sample.pem"),
        b"excluded by name only",
    )?;
    let (store, engine) = fixture.open()?;
    let tracking = fixture.tracking(&store, &engine);
    let result = tracking.call_inner("materialize_bundles", &fixture.enrollment(None)?)?;
    let bundle = only_projection_fixture_row(&result["bundles"])
        .with_context(|| format!("excluded-name-only materialization: {result}"))?;
    assert_eq!(bundle["fullScopeCaptureBlocked"], true, "{result}");
    assert_metadata_only_source(&result["observation"], 1);
    let record = fixture.assert_projected_record(&store, dto::id(bundle, "id")?, &["Safe.exe"])?;
    fixture.assert_revision_rows(&record, &["Safe.exe"])?;
    tracking.shutdown()?;
    engine.shutdown().await?;
    fixture.assert_no_queued_work();
    Ok(())
}

#[tokio::test]
#[ignore = "requires Windows volume-flush service or privilege for synthetic durable workspace and source DB"]
async fn windows_installation_projection_rejects_explicit_protected_overlap() -> Result<()> {
    let fixture = InstallationProjectionFixture::new()?;
    let protected = fixture.installation.join("Protected");
    std::fs::create_dir(&protected)?;
    std::fs::write(
        fixture.installation.join("Safe.exe"),
        b"ordinary fixture file",
    )?;
    let (store, engine) = fixture.open()?;
    let tracking = fixture.tracking(&store, &engine);
    let result = tracking.call_inner(
        "materialize_bundles",
        &fixture.enrollment(Some(&protected))?,
    )?;
    assert_eq!(result["bundles"], json!([]), "{result}");
    assert_eq!(result["partialBundles"], 0, "{result}");
    let rejection = &result["diagnostics"][0];
    assert_eq!(
        rejection["code"], "bundle_materialization_rejected",
        "{result}"
    );
    let root = only_projection_fixture_row(&rejection["rootDiagnostics"])?;
    assert_eq!(root["code"], "native_scope_grant_violation", "{result}");
    assert_eq!(root["path"], json!(fixture.installation));
    assert_eq!(
        result["observation"]["sourceGraph"]["sourceIndexedInstances"],
        0
    );
    assert_eq!(engine.native_index_import_metrics()?["transactions"], 0);
    assert!(store.document()?.software.is_empty());
    tracking.shutdown()?;
    engine.shutdown().await?;
    fixture.assert_no_queued_work();
    Ok(())
}

#[tokio::test]
#[ignore = "requires Windows volume-flush service or privilege for synthetic durable workspace and source DB"]
async fn windows_installation_projection_narrows_pristine_tree_on_explicit_refresh() -> Result<()> {
    let fixture = InstallationProjectionFixture::new()?;
    let names = ["Drop.exe", "Keep.exe"];
    for name in names {
        std::fs::write(fixture.installation.join(name), b"initially single-linked")?;
    }
    let mut input = fixture.enrollment(None)?;
    let (store, engine) = fixture.open()?;
    let tracking = fixture.tracking(&store, &engine);
    let healthy = tracking.call_inner("materialize_bundles", &input)?;
    let bundle = only_projection_fixture_row(&healthy["bundles"])?;
    let software = dto::id(bundle, "id")?;
    assert_eq!(bundle["fullScopeCaptureBlocked"], false, "{healthy}");
    assert_metadata_only_source(&healthy["observation"], names.len());
    let original = store.software_record(software)?;
    assert!(only_projection_fixture_row(&original["roots"])?["allowedFiles"].is_null());
    assert_eq!(original["authorizationPending"], false);
    assert!(original["trackingGrant"]["nonce"].as_str().is_some());
    fixture.assert_revision_rows(&original, &names)?;
    let original_revision = &original["bundleIndexSource"]["revisionId"];
    let ack = tracking
        .saved_index_startup
        .source_ack(software)?
        .context("missing full-tree source DB acknowledgement")?;
    assert_eq!(*original_revision, ack.scope.revision_id);
    assert_eq!(engine.native_index_import_metrics()?["transactions"], 1);
    tracking.shutdown()?;
    drop(tracking);

    // Add both links offline so the first explicit attempt has no eligible leaves.
    std::fs::hard_link(
        fixture.installation.join("Drop.exe"),
        fixture.installation.join("Alias.exe"),
    )?;
    let keep_alias = fixture.installation.join("TemporaryAlias.exe");
    std::fs::hard_link(fixture.installation.join("Keep.exe"), &keep_alias)?;
    let tracking = fixture.tracking(&store, &engine);
    let (_, suspended) = tracking.open_startup_tracker(&|_, _| {}, &mut |_, _, _| {})?;
    let rejected = tracking.refresh_observation()?;
    assert_eq!(
        rejected["sourceIndexStatus"], "reconciliation_required",
        "{rejected}"
    );
    assert_eq!(
        rejected["sourceGraph"]["sourceIndexedInstances"], 0,
        "{rejected}"
    );
    let retained = store.software_record(software)?;
    assert_eq!(retained["roots"], original["roots"]);
    assert_eq!(retained["trackingGrant"], original["trackingGrant"]);
    assert_eq!(retained["bundleIndexSource"], original["bundleIndexSource"]);
    assert_eq!(engine.native_index_import_metrics()?["transactions"], 1);
    fixture.assert_revision_rows(&retained, &names)?;

    input["replacePolicy"] = json!(false);
    input["explicitAuthorizationRecheck"] = json!(true);
    let failed = tracking.call_inner("materialize_bundles", &input)?;
    assert_eq!(failed["bundles"], json!([]), "{failed}");
    let rejection = &failed["diagnostics"][0];
    assert_eq!(
        rejection["code"], "bundle_materialization_rejected",
        "{failed}"
    );
    assert!(
        rejection["message"].as_str().is_some_and(|message| {
            message.contains("no eligible direct installation files remain")
        }),
        "{failed}"
    );
    assert_eq!(
        failed["observation"]["sourceGraph"]["sourceIndexedInstances"],
        0
    );
    let retained = store.software_record(software)?;
    assert_eq!(retained["authorizationPending"], true);
    for field in ["roots", "trackingGrant", "bundleIndexSource"] {
        assert_eq!(retained[field], original[field], "{field}");
    }
    assert_eq!(engine.native_index_import_metrics()?["transactions"], 1);
    fixture.assert_revision_rows(&retained, &names)?;
    let other_revisions: i64 = fixture.db()?.query_row(
        "SELECT count(*) FROM native_metadata_v1 WHERE revision != ?1",
        [dto::id(&original["bundleIndexSource"], "revisionId")?],
        |row| row.get(0),
    )?;
    assert_eq!(other_revisions, 0);

    // Remove just one alias offline, then retry from the retained paused record.
    tracking.shutdown()?;
    drop((suspended, tracking));
    std::fs::remove_file(keep_alias)?;
    let tracking = fixture.tracking(&store, &engine);
    let (_, suspended) = tracking.open_startup_tracker(&|_, _| {}, &mut |_, _, _| {})?;
    let refreshed = tracking.call_inner("materialize_bundles", &input)?;
    let bundle = only_projection_fixture_row(&refreshed["bundles"])
        .with_context(|| format!("guarded narrowing materialization: {refreshed}"))?;
    assert_eq!(bundle["id"], software);
    assert_metadata_only_source(&refreshed["observation"], 1);
    let narrowed = fixture.assert_projected_record(&store, software, &["Keep.exe"])?;
    assert_ne!(
        &narrowed["bundleIndexSource"]["revisionId"],
        original_revision
    );
    for field in ["id", "appId", "sourceIdentity", "providerId"] {
        assert_eq!(narrowed[field], original[field]);
    }
    assert_eq!(narrowed["roots"][0]["id"], original["roots"][0]["id"]);
    assert_eq!(
        narrowed["roots"][0]["identity"],
        original["roots"][0]["identity"]
    );
    assert_ne!(narrowed["trackingGrant"], original["trackingGrant"]);
    for field in ["nonce", "authorityRef"] {
        assert_eq!(
            narrowed["trackingGrant"][field],
            original["trackingGrant"][field]
        );
    }
    assert_eq!(engine.native_index_import_metrics()?["transactions"], 2);
    // Admission advances to the narrow revision; the old DB observations remain
    // as unverified history and are not nodes of the current revision.
    let ack = tracking
        .saved_index_startup
        .source_ack(software)?
        .context("missing source DB acknowledgement")?;
    assert_eq!(
        narrowed["bundleIndexSource"]["revisionId"],
        ack.scope.revision_id
    );
    fixture.assert_revision_rows(&narrowed, &["Keep.exe"])?;
    fixture.assert_revision_rows(&original, &names)?;
    drop(suspended);
    tracking.shutdown()?;
    engine.shutdown().await?;
    fixture.assert_no_queued_work();
    Ok(())
}

fn assert_first_app_rows(data: &Path, record: &Value) -> Result<()> {
    let db = rusqlite::Connection::open_with_flags(
        data.join("shared-storage/state/state.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    for table in [
        "apps",
        "paths",
        "path_associations",
        "file_state_index",
        "native_metadata_v1",
    ] {
        let count: i64 = db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
        assert_eq!(count, 1, "{table}");
    }
    let path: String = db.query_row(
        "SELECT p.canonical_path FROM paths p JOIN path_associations a USING(path_id)
        JOIN file_state_index f ON f.canonical_path=p.canonical_path AND f.app_id=a.app_id
        JOIN native_metadata_v1 n ON n.path_id=p.path_id AND n.app_id=a.app_id
        WHERE a.app_id=?1 AND n.instance_id=?2 AND n.revision=?3 AND n.relative_path='application.bin'
        AND f.trust_state='VERIFY_REQUIRED' AND p.content_hash IS NULL AND f.content_hash IS NULL",
        rusqlite::params![record["sourceIdentity"]["app_id"].as_str(), record["appId"].as_str(),
            record["bundleIndexSource"]["revisionId"].as_str()],
        |row| row.get(0),
    )?;
    let expected = Path::new(record["roots"][0]["path"].as_str().unwrap()).join("application.bin");
    let expected = std::fs::canonicalize(expected)?;
    let actual = std::fs::canonicalize(path)?;
    assert_eq!(actual, expected);
    Ok(())
}

fn saved_index_startup(
    synthetic_source_opt_in: bool,
    fresh_index: bool,
    encrypted: bool,
    paused: bool,
    changed_discovery: bool,
) -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let data = temporary.path().join("Workspace");
    let home = temporary.path().join("Home");
    let programs = temporary.path().join("Programs");
    std::fs::create_dir(&home)?;
    let mut installations = Vec::new();
    for name in ["FixtureOne", "FixtureTwo"] {
        let application = programs.join(name);
        std::fs::create_dir_all(&application)?;
        std::fs::write(
            application.join("application.bin"),
            b"synthetic data, never executed",
        )?;
        installations.push(WindowsInstallation {
            identity: WindowsProductIdentity::UninstallRegistry {
                hive: "HKEY_CURRENT_USER".into(),
                key: format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\QuickSaveSourceIndex{name}"),
            },
            display_name: format!("Synthetic application {name}"),
            installation_path: Some(application), executable_path: None, reviewed_mappings: vec![],
        });
    }
    let root = Arc::new(SafeRoot::open(&programs)?);
    let identity = root.identity()?;
    let caps = vec![ApprovedDiscoveryBase::from_pinned(
        programs.clone(),
        root,
        identity.clone(),
    )?];
    let scope = BundleInventoryScope {
        application_directories: vec![programs.clone()],
        protected_roots: vec![data.clone()],
        ..Default::default()
    };
    let mut backend = SyntheticRegistry {
        native: NativeApprovedBundleBackend::new(&scope, &caps)?,
        installations,
    };
    let report =
        discover_software_bundles_with_backend(&mut backend, &scope, BundlePlanLimits::default())?;
    let vault = Arc::new(quicksave_state::MemoryVault::default());
    let store = WorkspaceStore::open_with_vault(&data, vault.clone())?;
    if encrypted {
        store.migrate_to_encrypted_state()?;
    }
    let mut tracking_policy = TrackingPolicy::new(&data);
    tracking_policy.supports_metadata_snapshots = cfg!(windows);
    let tracker = Arc::new(Tracker::open(
        Arc::new(StoreAdapter {
            store: store.clone(),
            isolated: false,
        }),
        Arc::new(|_| bail!("synthetic fixture cannot authorize autosave")),
        tracking_policy,
    )?);
    let mut input = json!({"report":report,"replacePolicy":true,
        "nativeScope":{"baseDirectories":[programs],"installationDirectories":[programs],"excludedPaths":[data]},
        "_approvedPaths":[{"path":programs,"kind":"directory","identity":identity}],
        "roles":["installation","runtime","save","config"]});
    if fresh_index {
        let candidate_ids: std::collections::BTreeMap<_, _> = input["report"]["bundlePlans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|candidate| {
                let app = candidate["appId"].as_str().unwrap();
                (
                    candidate["displayName"].as_str().unwrap().to_owned(),
                    format!("software-{}", blake3::hash(app.as_bytes()).to_hex()),
                )
            })
            .collect();
        // Register synthetic provider authority only. The test never opens a
        // provider session or invokes the storage transport.
        let configure = |name: &str, prefix: &str| -> Result<String> {
            let configured = store.connect_provider(&json!({
                "kind":"generic_s3","name":name,"bucket":"synthetic-fixture-bucket",
                "prefix":prefix,"readOnly":true,"fields":{"endpoint":"https://readiness.example.invalid"},
                "credentials":{"type":"s3","value":{"access_key_id":"SYNTHETIC","secret_access_key":"SYNTHETIC"}}
            }))?;
            let profile = configured["providers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|profile| profile["name"] == name)
                .context("missing fixture provider")?;
            let provider = dto::id(profile, "id")?.to_owned();
            store.record_provider_health(
                &provider,
                &json!({
                    "providerId":provider,"canList":true,"repositoryAccessible":true,
                    "repositoryEmpty":true,"canRead":false,"keyVerified":false,
                }),
            )?;
            store.grant_provider_write(&provider)?;
            Ok(provider)
        };
        let default_provider = configure("Synthetic default", "readiness-default")?;
        let provider = configure("Synthetic manual target", "readiness-manual")?;
        input["defaultProviderId"] = json!(default_provider);
        let engine = Arc::new(NativeEngine::open(&data, &home)?.with_workspace(store.clone())?);
        let (preparing, source_started, resume_preparation) = Pause::new();
        let (next, next_started, resume_next) = Pause::new();
        let adapter = Arc::new(TrackingAdapter {
            tracker: Mutex::new(Some(tracker.clone())),
            saved_index_startup: Default::default(),
            source_prepare_hook: Some(preparing.preparation_hook()),
            store: store.clone(),
            bootstrap: None,
            engine: Some(engine.clone()),
            observation: Mutex::new(None),
            observation_enabled: true,
        });
        return tokio::runtime::Runtime::new()?.block_on(async move {
            let probe = Arc::new(ReadinessProbe {
                engine: EngineAdapter(engine.clone()),
                submissions: Mutex::new(Vec::new()),
            });
            let service = WorkspaceService::with_components(
                Arc::new(StoreAdapter {
                    store: store.clone(),
                    isolated: false,
                }),
                probe.clone(),
                adapter.clone(),
                Arc::new(NativeDiscovery::new(&home, &data, true)?),
            )?;
            *service.app_tracking.lock().unwrap() = json!({"scanning":true});
            let worker = adapter.clone();
            let scan = tokio::task::spawn_blocking(move || {
                worker.call_inner_with_progress(
                    "materialize_bundles",
                    &input,
                    Some(&|progress| {
                        if progress.completed_applications == 1 {
                            if let Some(name) = progress.current_app.as_deref() {
                                let _ = next.at(name);
                            }
                        }
                    }),
                )
            });
            let first = entered(source_started).await?;
            let next_name = entered(next_started).await?;
            let record = store.software_record(&first)?;
            assert_ne!(record["name"], next_name);
            assert_eq!(engine.native_index_import_metrics()?["transactions"], 0);
            let params = json!({"softwareId":first,"providerId":provider});
            // The first source already has an authenticated Tracker index.
            // A slow source DB writer for this or another app is not a gate for review.
            assert!(adapter.review_manual_upload(&first, &provider)?.is_none());
            let rooted = service.approval_scope("upload", &params).await?;
            assert_eq!(rooted["provider"]["id"], provider);
            assert!(probe.submissions.lock().unwrap().is_empty());
            resume_preparation.send(())?;
            tokio::time::timeout(FIXTURE_WAIT, async {
                loop {
                    if service.app_tracking_status()?["manualUploadRevision"] == 1 {
                        break Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await??;
            assert!(!scan.is_finished());
            assert_eq!(engine.native_index_import_metrics()?["freshImports"], 1);
            assert_first_app_rows(&data, &record)?;
            let rows = service.query("software", json!({})).await?;
            assert_eq!(rows["software"][0]["manualUploadReady"], true, "{rows}");
            assert_eq!(rows["software"][0]["id"], first);
            assert_eq!(rows["software"][0]["autosave"], false);
            assert!(service.query("activity", json!({})).await?["activity"]
                .as_array()
                .unwrap()
                .is_empty());
            let approval = service.approval_scope("upload", &params).await?;
            assert_eq!(approval["provider"]["id"], provider);
            assert_eq!(
                adapter
                    .saved_index_startup
                    .source_ack(&first)?
                    .unwrap()
                    .provider_id
                    .as_deref(),
                Some(default_provider.as_str())
            );
            assert!(probe.submissions.lock().unwrap().is_empty());
            let second = &candidate_ids[&next_name];
            assert_ne!(second, &first);
            let other = json!({"softwareId":second,"providerId":provider});
            assert!(service.approval_scope("upload", &other).await.is_err());
            assert!(service.execute_authorized("upload", other).await.is_err());
            assert!(service
                .approval_scope(
                    "upload",
                    &json!({"softwareId":first,"providerId":"wrong-provider"})
                )
                .await
                .is_err());
            let readiness = adapter.manual_upload_revision(&first, &provider)?;
            let default_readiness = adapter.manual_upload_revision(&first, &default_provider)?;
            assert_eq!(
                readiness.snapshot_identity,
                default_readiness.snapshot_identity
            );
            assert_ne!(readiness.fingerprint, default_readiness.fingerprint);
            let mut forged = params.clone();
            forged["_manualUploadRevision"] = json!(readiness.fingerprint);
            assert!(service.execute_authorized("upload", forged).await.is_err());
            let mut approved = params.clone();
            approved["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
            let accepted = service.execute_authorized("upload", approved).await?;
            let id = dto::id(&accepted, "operationId")?;
            let terminal = tokio::time::timeout(FIXTURE_WAIT, async {
                loop {
                    let status = service
                        .query("operation", json!({"operationId":id}))
                        .await?;
                    if dto::terminal(&status) && !service.shutdown_blocked() {
                        break Ok::<_, anyhow::Error>(status);
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await??;
            assert_eq!(
                terminal["state"], "failed",
                "The probe must not claim cloud completion"
            );
            {
                let work = probe.submissions.lock().unwrap();
                assert_eq!(work.len(), 1, "{terminal}");
                assert_eq!(work[0]["softwareId"], first);
                assert_eq!(work[0]["providerId"], provider);
                assert_eq!(
                    work[0]["captureSource"]["snapshotIdentity"],
                    readiness.snapshot_identity
                );
                assert_eq!(work[0]["automatic"], false);
            }
            assert_eq!(
                store.software_record(&first)?["providerId"],
                default_provider
            );
            assert!(!scan.is_finished());
            let root = Path::new(record["roots"][0]["path"].as_str().unwrap());
            std::fs::write(
                root.join("application.bin"),
                b"new unacknowledged fixture revision",
            )?;
            adapter.call("scan_metadata", &json!({"softwareId":first}))?;
            // The new browse revision cannot use the old indexed admission.
            // It may still use rooted capture after a fresh native approval.
            assert!(adapter.review_manual_upload(&first, &provider)?.is_none());
            assert!(service.approval_scope("upload", &params).await.is_ok());
            resume_next.send(())?;
            let imported = tokio::time::timeout(FIXTURE_WAIT, scan).await???;
            assert_eq!(
                imported["observation"]["sourceGraph"]["sourceIndexedInstances"], 1,
                "{imported}"
            );
            assert_eq!(
                imported["observation"]["sourceGraph"]["incomplete"], true,
                "{imported}"
            );
            assert!(adapter.manual_upload_revision(second, &provider).is_ok());
            assert_eq!(engine.native_index_import_metrics()?["imports"], 2);
            service.shutdown().await
        });
    }
    let enrolled = crate::enrollment::materialize(&store, &tracker, &input)?;
    assert_eq!(
        enrolled["bundles"].as_array().map(Vec::len),
        Some(2),
        "{enrolled}"
    );
    let mut nodes = 0u64;
    let mut original_discovery = None;
    for bundle in enrolled["bundles"].as_array().unwrap() {
        let software = bundle["id"].as_str().unwrap();
        let record = tracker.bundle_record(software)?;
        let index = &record["bundleIndexSource"];
        nodes += ["fileCount", "directoryCount", "symlinkCount"]
            .iter()
            .map(|key| index[key].as_u64().unwrap())
            .sum::<u64>();
        let authority = tracker.root_authority(software)?;
        let row = store.software_record(software)?;
        let enrollment = &row["autoEnrollment"];
        let checks = [
            ("tracking", &authority["scope"], &authority["grant"]),
            (
                "app_tracking_policy",
                &enrollment["policyScope"],
                &enrollment["policyGrant"],
            ),
            (
                "bundle_discovery",
                &enrollment["discoveryScope"],
                &enrollment["discoveryGrant"],
            ),
        ];
        let ordered = checks.map(|(kind, scope, grant)| store.verify_grant(kind, scope, grant));
        for result in ordered {
            assert!(result?);
        }
        assert_eq!(store.verify_grant_batch(&checks)?, [true; 3]);
        if changed_discovery {
            original_discovery = Some(enrollment["discoveryScope"].clone());
        }
        if paused {
            store.pause_tracking_authorization(&row)?;
        }
    }
    assert!(nodes > 0);
    tracker.shutdown()?;
    drop(tracker);
    if let Some(scope) = original_discovery {
        store.revoke_grant("bundle_discovery", &scope)?;
        // A different inventory order changes the signed batch hash without
        // changing either app's individual proven source authority.
        input["report"]["bundlePlans"]
            .as_array_mut()
            .unwrap()
            .reverse();
    }
    drop(store);
    let store = WorkspaceStore::open_with_vault(&data, vault)?;
    // Private Tracker sidecars exist, but there is no source DB or prior owner.
    assert!(!data.join("shared-storage/state/state.db").try_exists()?);
    let engine = Arc::new(NativeEngine::open(&data, &home)?.with_workspace(store.clone())?);
    assert_eq!(engine.native_index_import_metrics()?["transactions"], 0);
    tokio::runtime::Runtime::new()?.block_on(async {
        let queue = Queue::new();
        let records = TrackingStore::load_records(&StoreAdapter { store: store.clone(), isolated: false })?;
        let (next, next_started, resume_next) = Pause::new();
        let exercise_partial_progress = synthetic_source_opt_in && !paused;
        let source_preparations = Arc::new(AtomicUsize::new(0));
        let count_preparations = source_preparations.clone();
        let mut policy = TrackingPolicy::new(&data);
        policy.defer_idle_rescans = true;
        let tracking = Arc::new(TrackingAdapter {
            tracker: Mutex::new(None),
            saved_index_startup: Default::default(),
            source_prepare_hook: Some(Arc::new(move |_| {
                count_preparations.fetch_add(1, Ordering::SeqCst);
            })),
            store: store.clone(),
            engine: Some(engine.clone()),
            observation: Mutex::new(None),
            // Enable the same source capability as production, while using
            // synthetic inventory and an in-memory vault.
            observation_enabled: synthetic_source_opt_in,
            bootstrap: Some(TrackingBootstrap {
                store: Arc::new(BlockNextStartupApp {
                    store: StoreAdapter { store: store.clone(), isolated: false },
                    second: records[1]["id"].as_str().unwrap().to_owned(),
                    gate: exercise_partial_progress.then_some(next),
                }),
                enqueue: queue.enqueue(),
                policy,
            }),
        });
        let service = WorkspaceService::assemble(
            Arc::new(StoreAdapter { store: store.clone(), isolated: false }),
            Arc::new(EngineAdapter(engine.clone())),
            tracking.clone(),
            Arc::new(NativeDiscovery::new(&home, &data, true)?),
            Arc::new(crate::interfaces::UnavailableOAuth),
            queue,
        )?;
        let blocked = tracking.tracker.lock().unwrap();
        service.resume_saved_tracking(tracking.clone(), true, true)?;
        let dashboard = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            service.query("dashboard", json!({})),
        )
        .await??;
        let rows = dashboard["software"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row["verificationPending"], true);
            assert_eq!(row["status"], "checking");
            assert_eq!(row["tracked"], false);
            assert!(row.get("roots").is_none() && row.get("fileCount").is_none());
        }
        assert_eq!(dashboard["summary"]["needsBackup"], 0);
        let joined = service.start_app_tracking(json!({}), false, true)?;
        assert_eq!(joined["appTracking"]["phase"], "verifying_saved_indices");
        drop(blocked);
        if exercise_partial_progress {
            let second = entered(next_started).await?;
            assert_eq!(second, records[1]["id"].as_str().unwrap());
            let startup = service.query("app_tracking", json!({})).await?;
            assert_eq!(startup["scanning"], true);
            assert_eq!(startup["refreshRecommended"], false);
            assert_eq!(startup["completedApps"], 1, "{startup}");
            assert_eq!(startup["indexedApplications"], 1, "{startup}");
            assert_eq!(startup["softwareRevision"], 1);
            assert_eq!(startup["manualUploadRevision"], 0);
            assert_eq!(source_preparations.load(Ordering::SeqCst), 0);
            assert_eq!(engine.native_index_import_metrics()?["transactions"], 0);
            let partial = service.query("dashboard", json!({})).await?;
            let rows = partial["software"].as_array().unwrap();
            let ready = rows.iter().find(|row| row["tracked"] == true).unwrap();
            assert_eq!(ready["startupReadOnly"], true);
            assert_eq!(ready["status"], "needs_backup");
            let pending = rows
                .iter()
                .find(|row| row["verificationPending"] == true)
                .unwrap();
            tracking
                .call_inner(
                    "file_listing",
                    &json!({"softwareId":ready["id"], "limit":1}),
                )
                .map_err(|error| anyhow!("synthetic early browse: {error:#}"))?;
            let page = service
                .query(
                    "software_files",
                    json!({"softwareId":ready["id"], "limit":1}),
                )
                .await?;
            assert_eq!(page["files"].as_array().unwrap().len(), 1);
            assert!(service
                .query(
                    "software_files",
                    json!({"softwareId":pending["id"], "limit":1})
                )
                .await
                .is_err());
            assert!(
                tracking.tracker().is_err(),
                "partial hydration cannot admit mutations"
            );
            resume_next.send(())?;
        }
        let checked = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                let status = service.app_tracking_status()?;
                if status["scanning"] == false && !service.shutdown_blocked() {
                    break Ok::<_, anyhow::Error>(status);
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await??;
        assert_eq!(checked["completedApps"], 2);
        assert!(checked.get("observation").is_none(), "{checked}");
        assert_eq!(source_preparations.load(Ordering::SeqCst), 0);
        assert_eq!(engine.native_index_import_metrics()?["transactions"], 0);
        if paused {
            assert_eq!(checked["phase"], "reconciliation_required", "{checked}");
            assert_eq!(checked["diagnostics"].as_array().unwrap().len(), 2);
            assert_eq!(checked["indexedApplications"], 0);
            assert_eq!(checked["canRefresh"], true);
            assert_eq!(checked["state"], "error");
            assert_eq!(checked["refreshRecommended"], false);
            assert_eq!(engine.native_index_import_metrics()?["transactions"], 0);
            for row in &records {
                let id = dto::id(row, "id")?;
                assert_eq!(store.software_record(id)?["authorizationPending"], true);
            }
            input["replacePolicy"] = json!(false);
            if changed_discovery {
                let passive = tracking.call_inner("materialize_bundles", &input)?;
                assert_eq!(passive["bundles"], json!([]), "{passive}");
                assert_eq!(engine.native_index_import_metrics()?["transactions"], 0);
            }
            input["explicitAuthorizationRecheck"] = json!(true);
            let refreshed = tracking.call_inner("materialize_bundles", &input)?;
            assert_eq!(refreshed["observation"]["sourceGraph"]["sourceIndexedInstances"], 2, "{refreshed}");
            for row in &records {
                let id = dto::id(row, "id")?;
                let restored = store.software_record(id)?;
                assert_eq!(restored["authorizationPending"], false);
                assert_eq!(restored["roots"], row["roots"]);
                assert_eq!(restored["autosave"], false);
                if changed_discovery {
                    assert_ne!(restored["autoEnrollment"]["discoveryScope"], row["autoEnrollment"]["discoveryScope"]);
                    assert_eq!(restored["trackingGrant"]["nonce"], row["trackingGrant"]["nonce"]);
                    assert_ne!(restored["bundleIndexSource"]["revisionId"], row["bundleIndexSource"]["revisionId"]);
                }
            }
            assert_eq!(engine.native_index_import_metrics()?["transactions"], 2);
            let db = rusqlite::Connection::open_with_flags(data.join("shared-storage/state/state.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let unhashed_links: i64 = db.query_row("SELECT count(*) FROM paths JOIN path_associations USING(path_id) WHERE paths.content_hash IS NULL", [], |row| row.get(0))?;
            assert_eq!(unhashed_links, 2);
            return service.shutdown().await;
        }
        assert_eq!(checked["phase"], "saved_index_check_complete", "{checked}");
        assert_eq!(checked["diagnostics"], json!([]), "{checked}");
        assert_eq!(checked["indexedApplications"], 2);
        assert_eq!(checked["refreshRecommended"], true);
        assert!(tracking.observation.lock().unwrap().is_none());
        let metrics = engine.native_index_import_metrics()?;
        assert_eq!(
            metrics["freshImports"], 0,
            "saved sidecars must not mint a fresh census"
        );
        if !synthetic_source_opt_in {
            assert!(checked.get("observation").is_none(), "{checked}");
            assert_eq!(metrics["transactions"], 0, "{metrics}");
            assert_eq!(
                tracking.refresh_observation()?,
                json!({"state":"disabled","sourceIndexMaterialized":false})
            );
            return service.shutdown().await;
        }
        // After startup, contention must wait for the verified projection
        // instead of replacing valid rows with the startup-only fallback.
        let ownership = tracking.tracker.lock().unwrap();
        let adapter = tracking.clone();
        let (reading, started_read) = oneshot::channel();
        let mut read = tokio::task::spawn_blocking(move || {
            let _ = reading.send(());
            adapter.call("software", &json!({}))
        });
        tokio::time::timeout(FIXTURE_WAIT, started_read).await??;
        let premature = tokio::time::timeout(Duration::from_millis(500), &mut read).await;
        drop(ownership);
        assert!(
            premature.is_err(),
            "contention returned startup rows: {premature:?}"
        );
        let rows = tokio::time::timeout(FIXTURE_WAIT, read).await???;
        let rows = rows.as_array().context("expected a software array")?;
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter().all(|row| row["localIndexReady"] == true
                && row["verificationPending"] != true
                && row["tracked"] == true),
            "{rows:?}"
        );

        // Registration is still available when deliberately requested, not
        // implicitly on startup or by app_tracking/software polling.
        let imported = tracking.refresh_observation()?;
        let metrics = engine.native_index_import_metrics()?;
        assert_eq!(imported["state"], "unsupported");
        assert_eq!(imported["running"], false);
        assert_eq!(imported["sourceIndexMaterialized"], true, "{imported}");
        assert_eq!(imported["sourceIndexStatus"], "registered", "{imported}");
        let graph = &imported["sourceGraph"];
        assert_eq!(graph["sourceIndexedInstances"], 2);
        assert_eq!(graph["sourceCanonicalApps"], 2);
        assert_eq!(graph["sourceIndexedNodes"], nodes);
        assert_eq!(graph["fileStateTrust"], "VERIFY_REQUIRED");
        for key in ["coverageTrusted", "complete", "saved", "cloudWrite"] {
            assert_eq!(graph[key], false, "{graph}");
        }
        assert_eq!(metrics["transactions"], 2, "{metrics}");
        assert_eq!(metrics["globalInvalidations"], 2, "{metrics}");
        assert_eq!(metrics["nodes"], nodes, "{metrics}");

        let again = tracking.refresh_observation()?;
        assert_eq!(&again["sourceGraph"], graph);
        assert_eq!(engine.native_index_import_metrics()?["transactions"], 2);

        // The next boot can project real linked history without a live
        // Tracker, grants, filesystem walk, or another SQLite write.
        let startup = Arc::new(SavedIndexStartup::default());
        let mut document = store.document()?;
        let inventory = startup.history.get_or_init(|| StartupIndexInventory::load(&engine, &document.software));
        assert_eq!(inventory.revisions.len(), 2);
        let reservation = startup.reserve()?;
        let cold = startup.cold_inventory()?.context("expected the DB-first inventory")?;
        assert_eq!(cold.as_array().unwrap().len(), 2);
        for row in cold.as_array().unwrap() {
            assert_eq!(row["previouslyIndexed"], true);
            assert_eq!(row["verificationPending"], true);
            assert_eq!(row["tracked"], false);
            for field in ["roots", "bundle", "fileCount", "manualUploadReady"] {
                assert!(row.get(field).is_none(), "historical projection leaked {field}");
            }
        }
        document.software[0].bundle_index_source.as_mut().unwrap()["revisionId"] = json!("unregistered-revision");
        assert!(StartupIndexInventory::pending_row(&document.software[0], Some(inventory)).get("previouslyIndexed").is_none());
        drop(reservation);
        assert!(startup.cold_inventory()?.is_none());
        assert_eq!(engine.native_index_import_metrics()?["transactions"], 2);

        // The cached receipt must not turn a changed frozen stamp into a success.
        std::fs::write(programs.join("FixtureOne/application.bin"), b"changed")?;
        let changed = tracking.refresh_observation()?;
        assert_eq!(changed["sourceIndexStatus"], "reconciliation_required");
        assert_eq!(changed["sourceGraph"]["sourceIndexedInstances"], 1);
        let failed = &changed["sourceGraph"]["diagnostics"][0];
        assert_eq!(failed["name"], "Synthetic application FixtureOne");
        assert_eq!(failed["code"], "native_source_index_unavailable_or_changed");
        assert!(failed["stage"]
            .as_str()
            .is_some_and(|stage| !stage.is_empty()));
        assert_eq!(engine.native_index_import_metrics()?["transactions"], 2);
        service.shutdown().await
    })
}
