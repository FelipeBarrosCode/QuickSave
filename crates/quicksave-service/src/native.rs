// SPDX-License-Identifier: GPL-3.0-only
//! Production adapters; tests inject their own boundaries instead.

#[cfg(windows)]
use crate::observation::AcknowledgedSource;
use crate::{
    boundary as dto,
    interfaces::{
        Enqueue, NativeDiscovery, NativeFuture, PublishGuard, ServiceEngine, ServiceStore,
        ServiceTracking, SourceGuard,
    },
    root_guard, Queue, WorkspaceService,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use quicksave_noland::NativeEngine;
use quicksave_state::{ProviderAccess, WorkspaceStore};
use quicksave_tracking::{Tracker, TrackingPolicy, TrackingStore};
use serde_json::{json, Value};
#[cfg(windows)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

#[cfg(all(test, windows))]
#[path = "native/windows_retry_tests.rs"]
mod windows_retry_tests;

#[cfg(all(test, unix))]
#[path = "native/capture_integration_tests.rs"]
mod capture_integration_tests;
#[cfg(all(test, unix))]
#[path = "native/encrypted_vault_integration_tests.rs"]
mod encrypted_vault_integration_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "native/linux_launcher_tracking_tests.rs"]
mod linux_launcher_tracking_tests;
#[cfg(all(test, unix))]
#[path = "native/macos_launcher_tracking_tests.rs"]
mod macos_launcher_tracking_tests;

pub(super) async fn open(
    data_dir: &Path,
    home: &Path,
    isolated: bool,
) -> Result<Arc<WorkspaceService>> {
    open_with_vault(data_dir, home, isolated, None, None).await
}

pub(super) async fn open_with_vault(
    data_dir: &Path,
    home: &Path,
    isolated: bool,
    injected_vault: Option<Arc<dyn quicksave_state::CredentialVault>>,
    discovery_home: Option<std::path::PathBuf>,
) -> Result<Arc<WorkspaceService>> {
    ensure!(
        isolated || (injected_vault.is_none() && discovery_home.is_none()),
        "native vault and discovery overrides are restricted to isolated workspaces"
    );
    let preview = discovery_home.is_some();
    let mut discovery = NativeDiscovery::new(
        discovery_home.as_deref().unwrap_or(home),
        data_dir,
        isolated && !preview,
    )?;
    let mut preview_protected = Vec::new();
    if let Some(host_home) = discovery_home {
        let directories = quicksave_platform::app_directories()?;
        for kind in ["data", "config", "cache", "state", "runtime"] {
            if let Some(path) = directories[kind].as_str() {
                preview_protected.push(std::path::PathBuf::from(path));
            }
        }
        for relative in [".ssh", ".gnupg", ".aws", ".azure", ".config/rclone"] {
            preview_protected.push(host_home.join(relative));
        }
        discovery.protect_paths(&preview_protected);
    }
    let staging = quicksave_state::mac_staging_profile().is_some();
    if staging || quicksave_state::fresh_mac_workspace() {
        let directories = quicksave_platform::app_directories()?;
        let previous = directories["data"]
            .as_str()
            .context("The standard QuickSave data directory is unavailable")?;
        let previous = std::path::PathBuf::from(previous);
        if staging {
            preview_protected.push(previous.with_file_name("QuickSave Local"));
        }
        preview_protected.push(previous);
        discovery.protect_paths(&preview_protected);
    }
    let discovery = Arc::new(discovery);
    let data = data_dir.to_path_buf();
    let home = home.to_path_buf();
    let (store, engine, policy, document, retry) = tokio::task::spawn_blocking(move || {
        let store = if isolated {
            WorkspaceStore::open_with_vault(
                &data,
                injected_vault.unwrap_or_else(|| Arc::new(quicksave_state::MemoryVault::default())),
            )?
        } else {
            WorkspaceStore::open(&data)?
        };
        let engine = NativeEngine::open(&data, &home)?.with_workspace(store.clone())?;
        let mut policy = TrackingPolicy::new(&data);
        policy.defer_idle_rescans = true;
        // These capabilities are implemented by the actual source capture
        // coordinator and publication receipt, including authenticated empty
        // roots and additive omission history. They are not folder-copy flags.
        policy.supports_metadata_snapshots = cfg!(any(unix, windows));
        policy.supports_deletion_snapshots = cfg!(any(unix, windows));
        // This compile-time workspace path is an exclusion, never a capture
        // candidate. Also reject native credential locations even if absent.
        let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .ok_or_else(|| anyhow!("QuickSave repository exclusion is unavailable"))?;
        policy.excluded_paths.push(repository.to_path_buf());
        for relative in [
            ".ssh",
            ".gnupg",
            ".aws",
            ".azure",
            ".config/rclone",
            "Library/Keychains",
        ] {
            policy.excluded_paths.push(home.join(relative));
        }
        policy.excluded_paths.extend(preview_protected);
        let document = store.document()?;
        #[cfg(any(unix, windows))]
        let retry = Arc::new(crate::ordinary_retry::Store::open(&data, store.clone())?);
        #[cfg(not(any(unix, windows)))]
        let retry = ();
        Ok::<_, anyhow::Error>((store, engine, policy, document, retry))
    })
    .await
    .map_err(|_| anyhow!("The native workspace initialization worker failed"))?
    .map_err(|error| {
        #[cfg(windows)]
        if let Some(reason) = error.downcast_ref::<quicksave_platform::WindowsVolumeFlushError>() {
            return (*reason).into();
        }
        let category = dto::engine_error(&error);
        if category == dto::NATIVE_FAILURE {
            anyhow!("The native QuickSave workspace could not be opened safely")
        } else {
            anyhow!(category)
        }
    })?;
    let queue = Queue::new();
    let callback = queue.enqueue();
    let adapter = Arc::new(StoreAdapter {
        store: store.clone(),
        isolated,
    });
    let tracking_store: Arc<dyn TrackingStore> = adapter.clone();
    let (resume_saved_indices, resume_tracking) = {
        let resume_saved_indices = document.software.iter().any(|software| {
            software.tracking_grant.is_some()
                && (!software.roots.is_empty()
                    || (software.autosave && software.autosave_grant.is_some()))
        });
        let resume_tracking = document
            .settings
            .app_tracking
            .as_ref()
            .is_some_and(|settings| settings.policy_scope.enabled);
        (resume_saved_indices, resume_tracking)
    };
    let engine = Arc::new(engine);
    #[cfg(unix)]
    let provider_diagnostics_only = false;
    #[cfg(windows)]
    let provider_diagnostics_only = !isolated
        && cfg!(debug_assertions)
        && std::env::var_os("QUICKSAVE_DEV_PROVIDER_DIAGNOSTICS_ONLY").as_deref()
            == Some(std::ffi::OsStr::new("1"));
    #[cfg(windows)]
    let saved_index_startup = {
        let startup = Arc::new(SavedIndexStartup {
            provider_diagnostics_only,
            ..SavedIndexStartup::default()
        });
        if resume_saved_indices && !isolated {
            let engine = engine.clone();
            let history_owner = startup.clone();
            // Read already-linked SQLite rows for the pending dashboard. They
            // are historical hints, never a current source acknowledgement.
            let _ = tokio::task::spawn_blocking(move || {
                use std::io::Write;
                let started = std::time::Instant::now();
                let inventory = history_owner
                    .history
                    .get_or_init(|| StartupIndexInventory::load(&engine, &document.software));
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "[QuickSave startup progress] phase=sqlite_history total_apps={} previously_indexed={} elapsed_ms={}",
                    inventory.pending_rows.len(),
                    inventory.revisions.len(),
                    started.elapsed().as_millis(),
                );
            })
            .await;
        }
        startup
    };
    #[cfg(not(windows))]
    let saved_index_startup = Arc::new(SavedIndexStartup::default());
    let tracking = Arc::new(TrackingAdapter {
        tracker: Mutex::new(None),
        saved_index_startup,
        #[cfg(all(test, windows))]
        source_prepare_hook: None,
        store: store.clone(),
        engine: Some(engine.clone()),
        observation: Mutex::new(None),
        observation_enabled: !isolated,
        bootstrap: Some(TrackingBootstrap {
            store: tracking_store,
            enqueue: callback,
            policy,
        }),
    });
    let service = WorkspaceService::assemble(
        adapter,
        Arc::new(EngineAdapter(engine.clone())),
        tracking.clone(),
        discovery,
        if isolated {
            Arc::new(crate::interfaces::UnavailableOAuth)
        } else {
            Arc::new(crate::oauth::NativeOAuth)
        },
        queue,
    )?;
    #[cfg(any(unix, windows))]
    service
        .ordinary_retry
        .set(retry)
        .ok()
        .context("Ordinary capture locator already installed")?;
    #[cfg(not(any(unix, windows)))]
    let _ = retry;
    if preview {
        // Host inspection starts only after the native tracking approval.
        return Ok(service);
    }
    #[cfg(any(unix, windows))]
    if !isolated && !provider_diagnostics_only {
        let group_store = engine.group_store();
        let adapters = Arc::new(crate::batch_adapter::NativeBatchAdapters::new(
            store.clone(),
            engine,
            tracking.clone(),
        ));
        let signer = Arc::new(crate::native_plans::WorkspaceOperationSigner::new(store));
        let runtime = crate::batch::NativeBatchRuntime::open(
            &service,
            &data_dir.join("native-batches"),
            signer,
            group_store,
            adapters.clone(),
            adapters,
        );
        match runtime {
            Ok(runtime) => {
                runtime.confirm_core_hooks_installed();
                service
                    .batch
                    .set(runtime)
                    .map_err(|_| anyhow!("Native batch ownership was already installed"))?;
            }
            Err(_) => {
                // Opening authenticated cloud-history metadata is not local
                // tracking authority. Quarantine this capability; never delete
                // its records or fabricate an empty/completed history.
                service
                    .history_initialization_failed
                    .store(true, std::sync::atomic::Ordering::Release);
            }
        }
    }
    #[cfg(windows)]
    if provider_diagnostics_only {
        *service
            .app_tracking
            .lock()
            .map_err(|_| anyhow!("Native tracking status lock failed"))? = json!({"enabled":false,"state":"disabled","scanning":false,"canRefresh":false,
                "phase":"provider_diagnostics_only","diagnostics":[]});
        use std::io::Write;
        let _ = writeln!(std::io::stderr().lock(),
            "[QuickSave startup progress] phase=provider_diagnostics_only app_verification=deferred");
        return Ok(service);
    }
    if resume_saved_indices || resume_tracking {
        service.resume_saved_tracking(tracking, resume_saved_indices, resume_tracking)?;
    }
    Ok(service)
}

impl WorkspaceService {
    fn resume_saved_tracking(
        &self,
        tracking: Arc<TrackingAdapter>,
        resume_indices: bool,
        resume_policy: bool,
    ) -> Result<()> {
        let service = self.strong()?;
        let active = super::Active::acquire(&self.lifetime, false)?;
        // Reserve before exposing the service so no lazy caller can start an
        // independent Tracker while authenticated local state is being loaded.
        let startup = resume_indices
            .then(|| tracking.saved_index_startup.reserve())
            .transpose()?;
        *self
            .app_tracking
            .lock()
            .map_err(|_| anyhow!("Native tracking status lock failed"))? = json!({
            "enabled":false,"state":"scanning","scanning":true,"canRefresh":false,
            "phase":if resume_indices { "verifying_saved_indices" } else { "authorizing_policy" },
            "completedApplications":0,"indexedApplications":0,"totalApplications":0,"diagnostics":[],
        });
        self.remember_task(tokio::spawn(async move {
            let _active = active;
            let enabled = resume_policy && service
                .tracking_call("verify_app_tracking_policy", json!({}))
                .await
                .is_ok();
            let result = if let Some(startup) = startup {
                let worker = service.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let _startup = startup;
                    // Hydrate signed sidecars and check pinned root identities.
                    // No discovery or live source DB preparation belongs here:
                    // a metadata import can verify every live file in a bundle.
                    let (_tracker, _admission) = tracking.open_startup_tracker(
                        &|completed, total| {
                            if let Ok(mut status) = worker.app_tracking.lock() {
                                status["completedApplications"] = json!(completed);
                                status["totalApplications"] = json!(total);
                            }
                        },
                        &mut |_tracker, _software, restored| {
                            if let Ok(mut status) = worker.app_tracking.lock() {
                                match restored {
                                    quicksave_tracking::RestoredIndex::Verified(_row) => {
                                        let verified = status["indexedApplications"].as_u64().unwrap_or(0);
                                        status["indexedApplications"] = json!(verified + 1);
                                        #[cfg(windows)]
                                        if tracking.saved_index_startup.publish(_tracker, _software, _row).is_ok() {
                                            bump_software_revision(&mut status);
                                        }
                                    }
                                    quicksave_tracking::RestoredIndex::Unavailable { name, reason } => {
                                        let diagnostics = status["diagnostics"].as_array_mut().expect("startup diagnostics");
                                        if diagnostics.len() < 256 {
                                            diagnostics.push(json!({"name":name,"code":"saved_index_unavailable","message":reason}));
                                        }
                                    }
                                }
                            }
                        },
                    )?;
                    Ok(())
                })
                .await
                .map_err(anyhow::Error::from)
                .and_then(|result| result)
            } else {
                // With no saved rows, proceed directly to the startup
                // reconciliation under the already approved discovery policy.
                Ok(())
            };
            if let Ok(mut status) = service.app_tracking.lock() {
                if resume_indices {
                    bump_software_revision(&mut status);
                }
                finish_saved_index_check(&mut status, result, resume_policy, enabled);
            }
            if enabled {
                // Once per native workspace open, not on dashboard polling.
                // Reuse the existing signed policy (replace_policy=false):
                // no scope expansion, upload, or new autosave approval.
                // Hydration and its reservation have drained before this task
                // starts discovery/reconciliation of the approved app roots.
                if let Err(error) = service.start_app_tracking(json!({}), false, false) {
                    if let Ok(mut status) = service.app_tracking.lock() {
                        finish_saved_index_check(&mut status, Err(error), true, true);
                    }
                }
            }
        }))
    }
}

fn bump_software_revision(status: &mut Value) {
    status["softwareRevision"] = json!(status["softwareRevision"]
        .as_u64()
        .unwrap_or(0)
        .saturating_add(1));
}

struct StoreAdapter {
    store: WorkspaceStore,
    isolated: bool,
}

// Cover the workspace commit as well as the account client's token rotation.
pub(super) static FASTSTORE_CHANGE: Mutex<()> = Mutex::new(());

impl ServiceStore for StoreAdapter {
    fn remember_placement(&self, key: &str, relative: &str) -> Result<()> {
        self.store.transaction(|document| {
            let hints = &mut document.settings.restore_placements;
            if hints.len() >= 128 && !hints.contains_key(key) {
                hints.pop_first();
            }
            hints.insert(key.to_owned(), relative.to_owned());
            Ok(())
        })
    }

    fn snapshot(&self) -> Result<Value> {
        Ok(serde_json::to_value(self.store.metadata_document()?)?)
    }
    fn provider_types(&self) -> Value {
        let mut types = self.store.provider_types();
        if self.allows_live_provider_connections() && super::faststore_available() {
            if let Some(entries) = types.as_array_mut() {
                entries.insert(0, json!({"kind":"faststore","label":"FastStore (staging)","isOauth":true,"credentialType":"o_auth2","fields":[]}));
            }
        }
        types
    }
    fn managed_key_binding(&self, profile: &Value) -> Result<quicksave_faststore::Binding> {
        ensure!(
            !self.isolated && super::faststore_available(),
            "Managed key setup unavailable"
        );
        self.store.faststore_enrollment_binding(profile)
    }
    fn connect_faststore(&self, approved_profile: &Value) -> Result<Value> {
        ensure!(
            self.allows_live_provider_connections() && super::faststore_available(),
            "Staging unavailable"
        );
        let _change = FASTSTORE_CHANGE
            .try_lock()
            .map_err(|_| anyhow!("FastStore account change in progress"))?;
        ensure!(
            &super::faststore_profile(&self.snapshot()?)? == approved_profile,
            "FastStore connection changed"
        );
        let expected = approved_profile["id"].as_str().map(str::to_owned);
        let binding = quicksave_faststore::connect(expected, crate::oauth::open_oauth_browser)?;
        match self.store.connect_faststore(&binding) {
            Ok(id) => Ok(json!({"id":id})),
            Err(error) => {
                quicksave_faststore::disconnect()?;
                Err(error)
            }
        }
    }
    fn allows_live_provider_connections(&self) -> bool {
        !self.isolated
    }
    fn connect_provider(&self, input: &Value) -> Result<Value> {
        ensure!(
            !self.isolated,
            "Isolated development workspaces cannot connect live storage accounts"
        );
        Ok(json!({"id":self.store.connect_provider_id(input)?}))
    }
    fn disconnect_provider(&self, id: &str) -> Result<Value> {
        if !id.starts_with("faststore-") {
            return self.store.disconnect_provider_with_result(id);
        }
        ensure!(
            self.allows_live_provider_connections() && super::faststore_available(),
            "Use the staging build to disconnect FastStore"
        );
        let _change = FASTSTORE_CHANGE
            .try_lock()
            .map_err(|_| anyhow!("FastStore account change in progress"))?;
        ensure!(
            super::faststore_profile(&self.snapshot()?)?["id"] == id,
            "FastStore account is not active"
        );
        quicksave_faststore::disconnect()?;
        self.store.disconnect_provider_with_result(id)
    }
    fn provider_profile(&self, id: &str) -> Result<Value> {
        self.store.provider_record(id)
    }
    fn provider_access(&self, id: &str, operation_id: &str) -> Result<ProviderAccess> {
        ensure!(
            !self.isolated,
            "Isolated development workspaces cannot access live storage accounts"
        );
        self.store.provider_access(id, operation_id)
    }
    fn provider_read_access(&self, id: &str, operation_id: &str) -> Result<ProviderAccess> {
        ensure!(
            self.allows_live_provider_connections(),
            "Isolated development workspaces cannot access live storage accounts"
        );
        self.store.provider_read_access(id, operation_id)
    }
    fn provider_setup_access(
        &self,
        id: &str,
        operation_id: &str,
        profile: &Value,
    ) -> Result<ProviderAccess> {
        ensure!(
            !self.isolated,
            "Isolated development workspaces cannot access live storage accounts"
        );
        self.store.provider_setup_access(id, operation_id, profile)
    }
    fn record_provider_health(&self, id: &str, report: &Value) -> Result<()> {
        self.store.record_provider_health(id, report)
    }
    fn record_provider_health_for_profile(
        &self,
        id: &str,
        profile: &Value,
        report: &Value,
    ) -> Result<()> {
        self.store
            .record_provider_health_for_profile(id, profile, report)
    }

    fn prepare_faststore_key(
        &self,
        target: &Value,
        source: &Value,
        operation: &str,
    ) -> Result<crate::interfaces::FastStoreProbe> {
        ensure!(
            self.allows_live_provider_connections() && super::faststore_available(),
            "FastStore recovery unavailable"
        );
        let (access, candidate) = self
            .store
            .prepare_faststore_key(target, source, operation)?;
        let store = self.store.clone();
        Ok(crate::interfaces::FastStoreProbe {
            access,
            commit: Box::new(move |report| store.commit_faststore_key(candidate, report)),
        })
    }
    fn grant_provider_write_for_profile(&self, id: &str, profile: &Value) -> Result<()> {
        ensure!(
            self.allows_live_provider_connections() && super::faststore_available(),
            "FastStore write approval unavailable"
        );
        self.store.grant_provider_write_for_profile(id, profile)
    }
    fn grant_provider_write(&self, id: &str) -> Result<()> {
        self.store.grant_provider_write(id)
    }
    fn provider_writable(&self, id: &str) -> Result<bool> {
        self.store.provider_writable(id)
    }
    fn oauth_reauthorization_profile(
        &self,
        id: &str,
    ) -> Result<quicksave_state::NativeOAuthProfile> {
        ensure!(
            !self.isolated,
            "Isolated development cannot reauthorize live storage accounts"
        );
        self.store.oauth_reauthorization_profile(id)
    }
    fn provider_credential_generation(&self, id: &str) -> Result<u64> {
        ensure!(
            !self.isolated,
            "Isolated development cannot reauthorize live storage accounts"
        );
        self.store.provider_credential_generation(id)
    }
    fn complete_provider_reauthorization(
        &self,
        id: &str,
        expected: u64,
        credentials: &Value,
    ) -> Result<()> {
        ensure!(
            !self.isolated,
            "Isolated development cannot reauthorize live storage accounts"
        );
        self.store
            .complete_provider_reauthorization(id, expected, credentials)
            .map(|_| ())
    }
    fn export_recovery_key(&self, input: &Value) -> Result<Value> {
        let destination = Path::new(dto::text(input, "destination", 4096)?);
        let parent = destination
            .parent()
            .ok_or_else(|| anyhow!("Recovery export needs a parent directory"))?;
        let proofs = input["_approvedPaths"]
            .as_array()
            .ok_or_else(|| anyhow!("Native recovery export proofs are missing"))?;
        let proof = proofs
            .iter()
            .find(|proof| proof["path"].as_str() == parent.to_str() && proof["kind"] == "directory")
            .ok_or_else(|| anyhow!("Native recovery export parent was not approved"))?;
        let parent_identity = serde_json::from_value(proof["identity"].clone())?;
        self.store
            .export_recovery_key(&quicksave_state::NativeRecoveryExport {
                provider_id: Some(dto::id(input, "providerId")?.into()),
                destination: destination.to_path_buf(),
                parent_identity,
            })
    }
}

fn tracking_grant_error(error: anyhow::Error) -> anyhow::Error {
    if error.is::<quicksave_state::MetadataProjectionChanged>() {
        quicksave_tracking::TrackingProjectionChanged.into()
    } else if quicksave_state::is_legacy_credential_deferred(&error) {
        quicksave_tracking::DeferredLegacyAuthority.into()
    } else {
        error
    }
}

impl TrackingStore for StoreAdapter {
    fn read_record(&self, software_id: &str) -> Result<Option<Value>> {
        Ok(self
            .store
            .document()?
            .software
            .iter()
            .find(|row| row.id == software_id)
            .map(serde_json::to_value)
            .transpose()?)
    }

    fn supports_guarded_reconcile(&self) -> bool {
        true
    }

    fn commit_reconcile(
        &self,
        expected: &Value,
        is_current: &dyn Fn() -> bool,
        build: &mut quicksave_tracking::ReconcileRecordBuilder<'_>,
    ) -> Result<bool> {
        self.store
            .commit_tracking_reconcile(expected, is_current, build)
            .map_err(tracking_grant_error)
    }

    fn load_records(&self) -> Result<Vec<Value>> {
        Ok(self
            .store
            .software()?
            .into_iter()
            .filter(|record| {
                record["trackingGrant"].is_object()
                    && record["roots"]
                        .as_array()
                        .is_some_and(|roots| !roots.is_empty())
            })
            .collect())
    }
    fn save_record(&self, record: &Value) -> Result<()> {
        if record["authorizationPending"] == true {
            return self.store.pause_tracking_authorization(record);
        }
        self.save_work_record(record).map(drop)
    }
    fn save_work_record(&self, record: &Value) -> Result<Value> {
        // Tracker writes a complete native record. State's public patch API
        // preserves omitted fields, so retirement must explicitly clear this
        // opaque pointer rather than resurrect the previous pending frame.
        if record.get("pendingWork").is_none() {
            let mut complete = record.clone();
            complete["pendingWork"] = Value::Null;
            self.store.update_software(&complete)
        } else {
            self.store.update_software(record)
        }
    }
    #[cfg(windows)]
    fn issue_new_tracking_bundle_grants(
        &self,
        tracking: &Value,
        build: &mut quicksave_tracking::ReconcileRecordBuilder<'_>,
    ) -> Result<Option<quicksave_tracking::NewTrackingBundleGrants>> {
        Ok(self
            .store
            .issue_new_tracking_bundle_grants(tracking, build)?
            .map(|issued| quicksave_tracking::NewTrackingBundleGrants {
                tracking_grant: issued.tracking_grant,
                bundle_index_source: issued.bundle_index_source,
            }))
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn commit_metadata_reenrollment(
        &self,
        expected: &Value,
        replacement: &Value,
        is_current: &dyn Fn() -> bool,
        build: &mut quicksave_tracking::ReconcileRecordBuilder<'_>,
    ) -> Result<Option<quicksave_tracking::NewTrackingBundleGrants>> {
        Ok(self
            .store
            .commit_metadata_reenrollment(expected, replacement, is_current, build)?
            .map(|issued| quicksave_tracking::NewTrackingBundleGrants {
                tracking_grant: issued.tracking_grant,
                bundle_index_source: issued.bundle_index_source,
            }))
    }
    fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
        self.store.issue_grant(kind, scope)
    }
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        self.store
            .verify_grant(kind, scope, grant)
            .map_err(tracking_grant_error)
    }
    fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
        if self.store.has_metadata_verification_snapshot() {
            anyhow::ensure!(checks.len() <= 256, "tracking grant batch exceeds limit");
            return checks
                .iter()
                .map(|&(kind, scope, grant)| self.verify_grant(kind, scope, grant))
                .collect();
        }
        self.store
            .verify_grant_batch(checks)
            .map_err(tracking_grant_error)
    }

    fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()> {
        self.store.revoke_grant(kind, scope)
    }
    fn provider_writable(&self, provider_id: &str) -> Result<bool> {
        self.store.provider_writable(provider_id)
    }
    fn provider_known(&self, provider_id: &str) -> Result<bool> {
        Ok(self
            .store
            .document()?
            .providers
            .iter()
            .any(|provider| provider.id == provider_id))
    }
}

struct TrackingBootstrap {
    store: Arc<dyn TrackingStore>,
    enqueue: Enqueue,
    policy: TrackingPolicy,
}
fn prepend_source_diagnostic(diagnostics: &mut Vec<Value>, diagnostic: Value) {
    // Discovery may have exhausted the shared display bound before DB import.
    // The independent sourceGraph retains the full bounded import diagnostics.
    diagnostics.truncate(255);
    diagnostics.insert(0, diagnostic);
}

#[cfg(windows)]
fn windows_observation_status() -> Value {
    json!({"state":"unsupported","enabled":false,"running":false,
        "sourceGraphBridge":"unsupported","incomplete":true,
        "observationsAreHints":true,"coverageTrusted":false,"saved":false,"cloudWrite":false})
}

#[cfg(any(unix, windows))]
fn attach_source_index_status(status: &mut Value, graph: &Value) {
    status["sourceIndexMaterialized"] = json!(graph["sourceIndexedInstances"]
        .as_u64()
        .is_some_and(|count| count > 0));
    status["sourceIndexStatus"] = json!(if graph["incomplete"] == true {
        "reconciliation_required"
    } else if graph["sourceIndexedInstances"] == 0 {
        "empty"
    } else {
        "registered"
    });
    status["sourceGraph"] = dto::copy_fields(
        graph,
        &[
            "indexedBundles",
            "sourceIndexedInstances",
            "sourceCanonicalApps",
            "sourceIndexedNodes",
            "diagnostics",
            "omittedDiagnostics",
            "incomplete",
            "fileStateTrust",
            "coverageTrusted",
            "complete",
            "saved",
            "cloudWrite",
        ],
    );
}

fn finish_saved_index_check(
    status: &mut Value,
    result: Result<()>,
    resume_policy: bool,
    enabled: bool,
) {
    let verified = status["indexedApplications"].as_u64().unwrap_or(0);
    let total = status["totalApplications"].as_u64().unwrap_or(0);
    let unverified = verified < total;
    let error = if result.is_err() {
        Some("Saved local indexes could not be verified. Existing records are retained.")
    } else if resume_policy && !enabled {
        Some("App tracking policy could not be verified. Enable app tracking again to renew native approval.")
    } else if unverified && verified == 0 {
        Some("No saved local indexes could be verified. Existing records are retained.")
    } else {
        None
    };
    status["enabled"] = json!(enabled);
    status["incomplete"] = json!(error.is_some() || unverified);
    status["scanning"] = json!(false);
    status["canRefresh"] = json!(enabled);
    status["refreshRecommended"] = json!(enabled && error.is_none());
    status["state"] = json!(if error.is_some() {
        "error"
    } else if enabled {
        "ready"
    } else {
        "disabled"
    });
    status["phase"] = if error.is_some() || unverified {
        json!("reconciliation_required")
    } else if total > 0 {
        json!("saved_index_check_complete")
    } else {
        // There was no app inventory to check or report.
        Value::Null
    };
    if let Some(error) = error {
        status["error"] = json!(error);
    }
}

#[cfg(test)]
#[test]
fn saved_index_warnings_preserve_partial_readiness_but_not_fatal_results() {
    let mut partial = json!({"indexedApplications":1,"totalApplications":2,"scanning":true});
    finish_saved_index_check(&mut partial, Ok(()), true, true);
    assert_eq!(partial["state"], "ready");
    assert_eq!(partial["phase"], "reconciliation_required");
    assert_eq!(partial["incomplete"], true);
    assert_eq!(partial["scanning"], false);
    assert_eq!(partial["refreshRecommended"], true);
    assert!(partial.get("error").is_none());

    let mut empty = json!({"indexedApplications":0,"totalApplications":2});
    finish_saved_index_check(&mut empty, Ok(()), true, true);
    assert_eq!(empty["state"], "error");
    assert_eq!(empty["refreshRecommended"], false);
    let mut worker_failed = json!({"indexedApplications":1,"totalApplications":2});
    finish_saved_index_check(
        &mut worker_failed,
        Err(anyhow!("fixture worker failure")),
        true,
        true,
    );
    assert_eq!(worker_failed["state"], "error");
    assert_eq!(worker_failed["refreshRecommended"], false);
    let mut policy_failed = json!({"indexedApplications":1,"totalApplications":2});
    finish_saved_index_check(&mut policy_failed, Ok(()), true, false);
    assert_eq!(policy_failed["state"], "error");
    assert_eq!(policy_failed["refreshRecommended"], false);
}

#[cfg(windows)]
type SavedSourceRevision = (String, String, String);

#[cfg(windows)]
fn historical_source_revision(
    record: &quicksave_state::StateSoftware,
) -> Option<(SavedSourceRevision, usize)> {
    let checked_id = |value: &str| {
        (!value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control))
            .then(|| value.to_owned())
    };
    if record.tracking_grant.is_none() || record.roots.is_empty() {
        return None;
    }
    let index = record.bundle_index_source.as_ref()?;
    if index["version"] != 1 {
        return None;
    }
    let count = ["fileCount", "directoryCount", "symlinkCount"]
        .into_iter()
        .try_fold(0usize, |n, key| {
            n.checked_add(usize::try_from(index[key].as_u64()?).ok()?)
        })?;
    if !(1..=250_000).contains(&count) {
        return None;
    }
    Some((
        (
            checked_id(record.source_identity.as_ref()?["app_id"].as_str()?)?,
            checked_id(record.app_id.as_deref()?)?,
            checked_id(index["revisionId"].as_str()?)?,
        ),
        count,
    ))
}

#[cfg(windows)]
struct StartupIndexInventory {
    revisions: std::collections::BTreeSet<(SavedSourceRevision, usize)>,
    pending_rows: Vec<Value>,
}

#[cfg(windows)]
impl StartupIndexInventory {
    fn load(engine: &NativeEngine, records: &[quicksave_state::StateSoftware]) -> Self {
        let (scopes, expected): (Vec<_>, Vec<_>) = records
            .iter()
            .filter_map(historical_source_revision)
            .unzip();
        let counts = engine
            .native_metadata_history_counts(&scopes)
            .unwrap_or_default();
        let revisions = scopes
            .into_iter()
            .zip(expected)
            .zip(counts)
            .filter_map(|((scope, expected), count)| (count == expected).then_some((scope, count)))
            .collect();
        let mut inventory = Self {
            revisions,
            pending_rows: Vec::new(),
        };
        inventory.pending_rows = records
            .iter()
            .filter(|record| record.tracking_grant.is_some() && !record.roots.is_empty())
            .map(|record| Self::pending_row(record, Some(&inventory)))
            .collect();
        inventory
    }

    fn pending_row(record: &quicksave_state::StateSoftware, inventory: Option<&Self>) -> Value {
        // The boot snapshot must not expose paths, counts, grants or a live
        // source capability, even when SQLite holds the exact revision.
        let mut row = json!({"id":record.id,"name":record.name,"status":"checking",
            "verificationPending":true,"tracked":false,"autosave":false,"dirty":false});
        if inventory.is_some_and(|inventory| {
            historical_source_revision(record)
                .is_some_and(|scope| inventory.revisions.contains(&scope))
        }) {
            row["previouslyIndexed"] = json!(true);
        }
        row
    }
}

#[derive(Default)]
struct SavedIndexStartup {
    provider_diagnostics_only: bool,
    pending: AtomicBool,
    #[cfg(windows)]
    history: std::sync::OnceLock<StartupIndexInventory>,
    #[cfg(windows)]
    browse: Mutex<StartupBrowse>,
    #[cfg(windows)]
    source_acks: Mutex<std::collections::BTreeMap<String, AcknowledgedSource>>,
    #[cfg(windows)]
    manual_progress: AtomicU64,
}

#[cfg(windows)]
#[derive(Default)]
struct StartupBrowse {
    tracker: Option<Arc<Tracker>>,
    rows: std::collections::BTreeMap<String, Value>,
    hydrated: bool,
}

impl SavedIndexStartup {
    fn reserve(self: &Arc<Self>) -> Result<SavedIndexStartupReservation> {
        self.ensure_available()?;
        self.pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| anyhow!("Saved index verification is already active"))?;
        Ok(SavedIndexStartupReservation(self.clone()))
    }

    #[cfg(windows)]
    fn publish(&self, tracker: &Arc<Tracker>, software: &str, mut row: Value) -> Result<()> {
        let mut browse = self
            .browse
            .lock()
            .map_err(|_| anyhow!("Startup browse lock failed"))?;
        browse.tracker.get_or_insert_with(|| tracker.clone());
        row["status"] = json!("needs_backup");
        browse.rows.insert(software.to_owned(), row);
        Ok(())
    }

    #[cfg(windows)]
    fn cold_inventory(&self) -> Result<Option<Value>> {
        let Some(history) = self.history.get() else {
            return Ok(None);
        };
        let browse = self
            .browse
            .lock()
            .map_err(|_| anyhow!("Startup browse lock failed"))?;
        Ok(
            ((self.provider_diagnostics_only || self.pending.load(Ordering::Acquire))
                && browse.rows.is_empty()
                && !browse.hydrated)
                .then(|| Value::Array(history.pending_rows.clone())),
        )
    }

    #[cfg(windows)]
    fn browse_tracker(&self, software: &str) -> Result<Option<Arc<Tracker>>> {
        let browse = self
            .browse
            .lock()
            .map_err(|_| anyhow!("Startup browse lock failed"))?;
        Ok(browse
            .rows
            .contains_key(software)
            .then(|| browse.tracker.clone())
            .flatten())
    }

    #[cfg(windows)]
    fn acknowledgements(self: &Arc<Self>) -> crate::observation::SourceAcknowledgement {
        let state = self.clone();
        Arc::new(move |ack, current| {
            if let Ok(mut acks) = state.source_acks.lock() {
                let software = &ack.scope.software_id;
                let changed = if current {
                    acks.insert(software.clone(), ack.clone()).as_ref() != Some(ack)
                } else if acks.get(software) == Some(ack) {
                    acks.remove(software);
                    true
                } else {
                    false
                };
                if changed {
                    state.manual_progress.fetch_add(1, Ordering::AcqRel);
                }
            }
        })
    }

    #[cfg(windows)]
    fn source_ack(&self, software: &str) -> Result<Option<AcknowledgedSource>> {
        Ok(self
            .source_acks
            .lock()
            .map_err(|_| anyhow!("Source acknowledgement lock failed"))?
            .get(software)
            .cloned())
    }

    fn ensure_available(&self) -> Result<()> {
        ensure!(
            !self.provider_diagnostics_only,
            "Local index verification is paused for this provider diagnostics launch"
        );
        ensure!(
            !self.pending.load(Ordering::Acquire),
            "Saved index verification is still active"
        );
        Ok(())
    }
}

#[cfg(all(test, windows))]
#[test]
fn provider_diagnostics_opens_only_historical_index_rows() {
    let state = Arc::new(SavedIndexStartup {
        provider_diagnostics_only: true,
        ..SavedIndexStartup::default()
    });
    state.history.get_or_init(|| StartupIndexInventory {
        revisions: Default::default(),
        pending_rows: vec![json!({"id":"fixture","verificationPending":true,
            "previouslyIndexed":true,"tracked":false})],
    });
    let rows = state.cold_inventory().unwrap().unwrap();
    assert_eq!(rows[0]["previouslyIndexed"], true);
    assert_eq!(rows[0]["tracked"], false);
    assert!(state.ensure_available().is_err());
    assert!(state.reserve().is_err());
    assert!(state.browse_tracker("fixture").unwrap().is_none());
}

struct SavedIndexStartupReservation(Arc<SavedIndexStartup>);

impl Drop for SavedIndexStartupReservation {
    fn drop(&mut self) {
        // Hold the Windows browse lock through the transition so a reader
        // cannot see a cleared startup cache while startup remains pending.
        #[cfg(windows)]
        let mut browse = self.0.browse.lock().ok();
        #[cfg(windows)]
        if let Some(browse) = browse.as_deref_mut() {
            *browse = StartupBrowse::default();
        }
        self.0.pending.store(false, Ordering::Release);
    }
}

struct TrackingAdapter {
    tracker: Mutex<Option<Arc<Tracker>>>,
    saved_index_startup: Arc<SavedIndexStartup>,
    #[cfg(all(test, windows))]
    source_prepare_hook: Option<crate::observation::WindowsSourcePrepareHook>,
    store: WorkspaceStore,
    bootstrap: Option<TrackingBootstrap>,
    engine: Option<Arc<NativeEngine>>,
    observation: Mutex<Option<crate::observation::ObservationSession>>,
    observation_enabled: bool,
}
impl TrackingAdapter {
    fn stop_observation(&self) -> Result<()> {
        // Never hold the Tracker/store locks while joining a callback that uses
        // them. The observer's only owner stays retained if draining fails.
        let mut session = self
            .observation
            .lock()
            .map_err(|_| anyhow!("Native observation ownership lock failed"))?;
        if let Some(active) = &*session {
            active.shutdown()?;
        }
        session.take();
        Ok(())
    }

    fn refresh_observation(&self) -> Result<Value> {
        self.stop_observation()?;
        if !self.observation_enabled {
            return Ok(json!({"state":"disabled","sourceIndexMaterialized":false}));
        }
        #[cfg(any(unix, windows))]
        {
            let engine = self
                .engine
                .as_ref()
                .ok_or_else(|| anyhow!("The native source graph owner is unavailable"))?;
            let tracker = self.tracker()?;
            #[cfg(unix)]
            let bootstrap = self
                .bootstrap
                .as_ref()
                .ok_or_else(|| anyhow!("Native observation policy is unavailable"))?;
            // This explicit materialization uses the already authenticated
            // immutable metadata index, never a new content walk or hashing.
            let graph = crate::observation::materialize_source_indices(
                self.store.clone(),
                tracker.clone(),
                engine.clone(),
                vec![],
            )?;
            #[cfg(unix)]
            if !cfg!(debug_assertions)
                || std::env::var_os("QUICKSAVE_DEV_PROCESS_OBSERVATION").as_deref()
                    != Some(std::ffi::OsStr::new("1"))
            {
                // File tracking uses the Tracker's native filesystem watches.
                // A process observer is not needed to index, attribute or back up files.
                let mut status = json!({"state":"disabled"});
                attach_source_index_status(&mut status, &graph);
                return Ok(status);
            }
            #[cfg(unix)]
            let session = crate::observation::ObservationSession::start_with_source_engine(
                self.store.clone(),
                tracker,
                bootstrap.policy.clone(),
                bootstrap.policy.excluded_paths.clone(),
                vec![],
                engine.clone(),
            )?;
            #[cfg(unix)]
            let mut status = session.status()?;
            #[cfg(windows)]
            let mut status = windows_observation_status();
            attach_source_index_status(&mut status, &graph);
            #[cfg(unix)]
            {
                *self
                    .observation
                    .lock()
                    .map_err(|_| anyhow!("Native observation ownership lock failed"))? =
                    Some(session);
            }
            Ok(status)
        }
        #[cfg(not(any(unix, windows)))]
        {
            anyhow::bail!("Native source graph observation is unavailable on this platform")
        }
    }

    fn tracker(&self) -> Result<Arc<Tracker>> {
        let mut slot = self
            .tracker
            .lock()
            .map_err(|_| anyhow!("Native tracker ownership lock failed"))?;
        if let Some(tracker) = &*slot {
            return Ok(tracker.clone());
        }
        // Only browse-specific routes can use the partial Tracker during hydration.
        self.saved_index_startup.ensure_available()?;
        let bootstrap = self
            .bootstrap
            .as_ref()
            .ok_or_else(|| anyhow!("Native tracker initialization is unavailable"))?;
        let tracker = Arc::new(Tracker::open(
            bootstrap.store.clone(),
            bootstrap.enqueue.clone(),
            bootstrap.policy.clone(),
        )?);
        *slot = Some(tracker.clone());
        Ok(tracker)
    }

    fn open_startup_tracker(
        &self,
        progress: &dyn Fn(usize, usize),
        on_index: &mut dyn FnMut(&Arc<Tracker>, &str, quicksave_tracking::RestoredIndex),
    ) -> Result<(Arc<Tracker>, quicksave_tracking::StartupAdmission)> {
        let slot = self
            .tracker
            .lock()
            .map_err(|_| anyhow!("Native tracker ownership lock failed"))?;
        ensure!(
            slot.is_none(),
            "Native tracker was started before saved index verification"
        );
        // The startup reservation excludes lazy opens; no adapter lock is
        // needed while Tracker hydrates or the source callback takes its locks.
        drop(slot);
        let bootstrap = self
            .bootstrap
            .as_ref()
            .ok_or_else(|| anyhow!("Native tracker initialization is unavailable"))?;
        let (tracker, background) = Tracker::open_suspended_with_verification_progress(
            bootstrap.store.clone(),
            bootstrap.enqueue.clone(),
            bootstrap.policy.clone(),
            progress,
            on_index,
        )?;
        // Only publish the mutable owner after all saved records and index
        // accounting have finished hydrating.
        *self
            .tracker
            .lock()
            .map_err(|_| anyhow!("Native tracker ownership lock failed"))? = Some(tracker.clone());
        #[cfg(windows)]
        {
            self.saved_index_startup
                .browse
                .lock()
                .map_err(|_| anyhow!("Startup browse lock failed"))?
                .hydrated = true;
        }
        Ok((tracker, background))
    }

    #[cfg(windows)]
    fn windows_dashboard_software(&self) -> Result<Value> {
        let mut result = self.windows_software_rows()?;
        let acks = self
            .saved_index_startup
            .source_acks
            .lock()
            .map_err(|_| anyhow!("Source acknowledgement lock failed"))?;
        if let Some(rows) = result.as_array_mut() {
            for row in rows {
                let current = row["tracked"] == true
                    && row["startupReadOnly"] != true
                    && row["id"]
                        .as_str()
                        .and_then(|id| acks.get(id))
                        .is_some_and(|ack| {
                            row["appId"] == ack.scope.instance_id
                                && row["bundle"]["revisionId"] == ack.scope.revision_id
                                && row["bundle"]["snapshotIdentity"] == ack.scope.snapshot_identity
                        });
                if current {
                    row["manualUploadReady"] = json!(true);
                }
            }
        }
        Ok(result)
    }

    #[cfg(windows)]
    fn windows_software_rows(&self) -> Result<Value> {
        if self.saved_index_startup.pending.load(Ordering::Acquire) {
            let rows = self.windows_startup_software();
            // Startup may have released its browse rows while this read waited.
            if self.saved_index_startup.pending.load(Ordering::Acquire) {
                return rows;
            }
        }
        let tracker = self
            .tracker
            .lock()
            .map_err(|_| anyhow!("Native tracker ownership lock failed"))?
            .clone();
        match tracker {
            // This runs off the async executor. Contention is not evidence that
            // an app became unverified; wait for the authoritative projection.
            Some(tracker) => Ok(json!(tracker.software()?)),
            None => self.windows_startup_software(),
        }
    }

    #[cfg(windows)]
    fn windows_startup_software(&self) -> Result<Value> {
        let (mut rows, hydrated) = {
            let browse = self
                .saved_index_startup
                .browse
                .lock()
                .map_err(|_| anyhow!("Startup browse lock failed"))?;
            (browse.rows.clone(), browse.hydrated)
        };
        let snapshot = if rows.is_empty() {
            None
        } else {
            Some(self.store.read_snapshot()?)
        };
        let document;
        let software = if let Some(snapshot) = &snapshot {
            snapshot.software_records()
        } else {
            document = self.store.document()?;
            &document.software
        };
        Ok(Value::Array(
            software
                .iter()
                .filter(|software| software.tracking_grant.is_some() && !software.roots.is_empty())
                .map(|software| {
                    if !software.authorization_pending && software.tracked {
                        if let Some(mut ready) = rows.remove(&software.id).filter(|row| {
                            software.bundle_index_source.as_ref().is_some_and(|index| {
                                index["revisionId"] == row["bundle"]["revisionId"]
                                    && index["snapshotIdentity"]
                                        == row["bundle"]["snapshotIdentity"]
                            }) && snapshot.as_ref().is_some_and(|view| {
                                view.verify_tracking_grant(&software.id).unwrap_or(false)
                            })
                        }) {
                            ready["startupReadOnly"] = json!(!hydrated);
                            ready["providerId"] = json!(software.provider_id);
                            return ready;
                        }
                    }
                    StartupIndexInventory::pending_row(
                        software,
                        self.saved_index_startup.history.get(),
                    )
                })
                .collect(),
        ))
    }

    fn verified(&self, software: &str) -> Result<Value> {
        self.verify_with_tracker(software, || self.tracker())
            .map(|(record, _)| record)
    }

    fn verify_with_tracker(
        &self,
        software: &str,
        get_tracker: impl FnOnce() -> Result<Arc<Tracker>>,
    ) -> Result<(Value, Arc<Tracker>)> {
        let record = serde_json::to_value(
            self.store
                .verified_tracking_record(software)?
                .context("Persisted manual tracking authority is invalid or revoked")?,
        )?;
        let tracker = get_tracker()?;
        let authority = tracker.root_authority(software)?;
        ensure!(
            authority_roots(&authority)? == authority_roots(&record)?,
            "Tracker/persisted root or individual-file scope mismatch"
        );
        Ok((record, tracker))
    }

    fn verify_work(&self, work: &Value) -> Result<()> {
        self.tracker()?.verify_autosave_work(work)?;
        let software = dto::id(work, "softwareId")?;
        let provider = dto::id(work, "providerId")?;
        let record = self.verified(software)?;
        ensure!(
            authority_roots(work)? == authority_roots(&record)? && record["providerId"] == provider,
            "Autosave work scope changed"
        );
        self.verify_autosave_authorization(software, provider, &record, work)
    }

    fn verify_autosave_authorization(
        &self,
        software: &str,
        provider: &str,
        record: &Value,
        work: &Value,
    ) -> Result<()> {
        let authorization = work
            .get("authorization")
            .ok_or_else(|| anyhow!("Autosave work lacks signed authority"))?;
        ensure!(
            record["trackingGrant"] == authorization["trackingGrant"]
                && record["autosaveGrant"] == authorization["autosaveGrant"],
            "The original native autosave authority was replaced"
        );
        ensure!(
            self.store
                .verify_frozen_autosave_grant(software, provider, authorization)?,
            "Autosave work no longer matches the native grant"
        );
        Ok(())
    }

    fn verify_upload_scope(
        &self,
        software: &str,
        provider: &str,
        automatic: bool,
        work: &Value,
    ) -> Result<()> {
        let record = self.verified(software)?;
        ensure!(
            (!automatic || record["providerId"] == provider)
                && self.store.provider_writable(provider)?,
            "Provider write authority was revoked"
        );
        if automatic {
            ensure!(
                record["autosave"] == true,
                "Persistent autosave was disabled"
            );
            // Revocation polling checks fresh small authority only. Exact node
            // inventories are verified at admission; the actual source receipt
            // is revalidated at COMMITTED/catalog publication barriers. Do not
            // rewalk 250k original IDs on every 250 ms progress tick.
            self.verify_autosave_authorization(software, provider, &record, work)?;
        }
        Ok(())
    }
}

impl TrackingAdapter {
    fn call_inner(&self, method: &str, input: &Value) -> Result<Value> {
        self.call_inner_with_progress(method, input, None)
    }

    fn call_inner_with_progress(
        &self,
        method: &str,
        input: &Value,
        progress: Option<
            &(dyn Fn(quicksave_tracking::BundleMaterializationProgress) + Send + Sync),
        >,
    ) -> Result<Value> {
        match method {
            "app_discovery_authority" => crate::enrollment::discovery_authority(&self.store, input),
            "materialize_bundles" => {
                let tracker = self.tracker()?;
                #[cfg(windows)]
                let (mut result, source) = if let Some(engine) =
                    self.engine.as_ref().filter(|_| self.observation_enabled)
                {
                    let mut source = crate::observation::WindowsSourceHandoff::new(
                        self.store.clone(),
                        engine.clone(),
                        Vec::new(),
                        #[cfg(test)]
                        self.source_prepare_hook.clone(),
                    )
                    .with_acknowledgements(self.saved_index_startup.acknowledgements());
                    let candidates = input["report"]["bundlePlans"]
                        .as_array()
                        .map_or(0, Vec::len);
                    let name = Mutex::new(None);
                    let result = crate::enrollment::materialize_with_handoff(
                        &self.store,
                        &tracker,
                        input,
                        &|update| {
                            if let Some(current) = &update.current_app {
                                *name.lock().expect("source candidate name") =
                                    Some(current.clone());
                            }
                            if let Some(progress) = progress {
                                progress(update);
                            }
                        },
                        &mut |software, census| {
                            // The preceding start update carries the validated display
                            // name. Use it even if later source admission can't load the record.
                            let display_name = name.lock().expect("source candidate name").take();
                            source.submit_observation(
                                &tracker,
                                software,
                                &json!(display_name),
                                candidates,
                                census,
                            );
                        },
                    )?;
                    let status = source.finish_submitted().map(|graph| {
                        let mut status = windows_observation_status();
                        attach_source_index_status(&mut status, &graph);
                        status
                    });
                    (result, status)
                } else {
                    let result = crate::enrollment::materialize_with_progress(
                        &self.store,
                        &tracker,
                        input,
                        progress.unwrap_or(&|_| {}),
                    )?;
                    (result, self.refresh_observation())
                };
                #[cfg(not(windows))]
                let mut result = match progress {
                    Some(progress) => crate::enrollment::materialize_with_progress(
                        &self.store,
                        tracker.as_ref(),
                        input,
                        progress,
                    )?,
                    None => crate::enrollment::materialize(&self.store, tracker.as_ref(), input)?,
                };
                #[cfg(not(windows))]
                let source = self.refresh_observation();
                match source {
                    Ok(status) => {
                        if status["sourceGraph"]["incomplete"] == true {
                            result["incomplete"] = json!(true);
                            if let Some(diagnostics) = result["diagnostics"].as_array_mut() {
                                prepend_source_diagnostic(
                                    diagnostics,
                                    json!({"code":"native_source_graph_incomplete",
                                    "message":"Some native source indices could not be imported. Existing data is retained and coverage remains unconfirmed."}),
                                );
                                for detail in status["sourceGraph"]["diagnostics"]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .take(256usize.saturating_sub(diagnostics.len()))
                                {
                                    diagnostics.push(json!({"softwareId":detail["softwareId"],
                                        "name":detail["name"],"code":"native_source_index_reconciliation_required",
                                        "message":format!("Native source-index stage {}: {} Existing revisions are retained; upload readiness is not confirmed.",
                                            detail["stage"].as_str().unwrap_or("unavailable"),
                                            detail["reason"].as_str().unwrap_or("Native validation failed."))}));
                                }
                            }
                        }
                        result["observation"] = status;
                    }
                    Err(_) => {
                        result["incomplete"] = json!(true);
                        result["observation"] = json!({"state":"reconciliation_required",
                            "sourceIndexStatus":"reconciliation_required","sourceIndexMaterialized":false});
                        if let Some(diagnostics) = result["diagnostics"].as_array_mut() {
                            prepend_source_diagnostic(
                                diagnostics,
                                json!({"code":"native_source_graph_reconciliation_required",
                                "message":"Native source index or process evidence could not be admitted. Indexed local roots remain available; coverage is not confirmed."}),
                            );
                        }
                    }
                }
                Ok(result)
            }
            "disable_app_tracking" => {
                self.store.clear_app_tracking_policy()?;
                self.stop_observation()?;
                if let Some(tracker) = self
                    .tracker
                    .lock()
                    .map_err(|_| anyhow!("Native tracker ownership lock failed"))?
                    .clone()
                {
                    tracker.disable_automatic_tracking()?;
                }
                Ok(json!({}))
            }
            "mark_unknown_dirty" => {
                let software = dto::id(input, "softwareId")?;
                let before = self.store.software_record(software)?;
                ensure!(
                    self.store.verify_tracking_grant(software)?,
                    "Unknown-state recovery needs the original signed tracking authority"
                );
                ensure!(
                    before["appId"] == input["appId"]
                        && before["providerId"] == input["providerId"]
                        && before["trackingGrant"] == input["record"]["trackingGrant"]
                        && before["sourceIdentity"] == input["record"]["sourceIdentity"]
                        && authority_roots(&before)? == authority_roots(&input["record"])?
                        && crate::native_plans::root_authority_revision(&before)?
                            == dto::text(input, "rootAuthorityRevision", 64)?,
                    "The frozen native root/instance authority changed"
                );
                let unknown = self.tracker()?.mark_unknown_dirty(software)?;
                let persisted = self.store.software_record(software)?;
                ensure!(
                    persisted["dirty"] == true
                        && persisted["reconciliationRequired"] == true
                        && persisted["dirtyGeneration"] == unknown["dirtyGeneration"]
                        && persisted["unknownGeneration"] == unknown["unknownGeneration"]
                        && persisted["status"] != "saved"
                        && persisted["confirmedGeneration"].is_null(),
                    "Unknown native state was not durably retained"
                );
                let message = serde_json::to_vec(&json!({
                    "domain":"QuickSave/native-batch-unknown/v1",
                    "softwareId":software,"rootAuthorityRevision":input["rootAuthorityRevision"],
                    "sourceId":input["sourceId"],"workId":input["workId"],"reason":input["reason"],
                    "dirtyGeneration":persisted["dirtyGeneration"],"unknownGeneration":persisted["unknownGeneration"],
                }))?;
                let mac = self.store.operation_mac_existing(&message)?;
                Ok(
                    json!({"softwareId":software,"rootAuthorityRevision":input["rootAuthorityRevision"],
                    "persisted":true,"state":"unknown_dirty",
                    "proofDigest":blake3::hash(&mac).to_hex().to_string(),
                    "dirtyGeneration":persisted["dirtyGeneration"],"unknownGeneration":persisted["unknownGeneration"],
                    "acknowledgement":unknown}),
                )
            }
            "verify_app_tracking_policy" => {
                ensure!(
                    self.store.app_tracking_policy()?.is_some(),
                    "Native application tracking policy is disabled or revoked"
                );
                Ok(json!({}))
            }
            "app_tracking" => {
                // Pure startup/status projection; signed policy verification
                // occurs in the owned tracking worker, not on each UI poll.
                let status = self.store.sanitized()?;
                Ok(status
                    .pointer("/settings/appTracking")
                    .cloned()
                    .unwrap_or(Value::Null))
            }
            #[cfg(windows)]
            "software" => self.windows_dashboard_software(),
            #[cfg(not(windows))]
            "software" => {
                // Idle/dashboard startup must not unlock a vault or start
                // watchers for unverified manual records. Explicit source
                // browsing/mutation initializes and validates the tracker.
                let tracker = match self.tracker.try_lock() {
                    Ok(slot) => slot.clone(),
                    Err(std::sync::TryLockError::WouldBlock) => None,
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        bail!("Native tracker ownership lock failed")
                    }
                };
                if let Some(tracker) = tracker {
                    // Tracker validates each signed scope before returning an indexed DTO.
                    return Ok(json!(tracker.software()?));
                }
                // Show only a pending label, never persisted roots or saved
                // state as live authority while this owner is initializing.
                Ok(json!(self
                    .store
                    .document()?
                    .software
                    .iter()
                    .filter(|record| record.tracking_grant.is_some() && !record.roots.is_empty())
                    .map(
                        |record| json!({"id":record.id,"name":record.name,"status":"checking",
                        "verificationPending":true,"tracked":false,"autosave":false,"dirty":false})
                    )
                    .collect::<Vec<_>>()))
            }
            "approve_software" => self.tracker()?.approve_software(input),
            "add_files" => {
                let added = self.tracker()?.add_files(input)?;
                let id = dto::id(&added, "id")?;
                let record = self.store.software_record(id)?;
                if record["appId"].is_null() {
                    let mut roots = authority_roots(&record)?;
                    for root in roots.as_array_mut().unwrap() {
                        // null is whole tree in persisted state, while the
                        // native approval API uses an omitted allowlist.
                        if root["allowedFiles"].is_null() {
                            root.as_object_mut().unwrap().remove("allowedFiles");
                        }
                        root.as_object_mut().unwrap().remove("identity");
                    }
                    // This is the same already-native-consented pinned scope;
                    // only a durable software identity is assigned. Reapproval
                    // rechecks native handles and signs the exact new app ID.
                    let mut approval = json!({
                        "softwareId":id,"appId":format!("quicksave.manual.{}",uuid::Uuid::new_v4()),
                        "name":record["name"],"providerId":record["providerId"],"roots":roots,
                    });
                    if let Some(proofs) = input.get("_approvedPaths") {
                        approval["_approvedPaths"] = proofs.clone();
                    }
                    self.tracker()?.approve_software(&approval)
                } else {
                    Ok(added)
                }
            }
            "set_provider" => self.tracker()?.set_provider(
                dto::id(input, "softwareId")?,
                Some(dto::id(input, "providerId")?),
            ),
            "configure_autosave" => self.tracker()?.configure_autosave(
                dto::id(input, "softwareId")?,
                dto::id(input, "providerId")?,
                dto::boolean(input, "enabled")?,
            ),
            "file_listing" => {
                let software = dto::id(input, "softwareId")?;
                let (record, tracker) = self.verify_with_tracker(software, || {
                    #[cfg(windows)]
                    if let Some(tracker) = self.saved_index_startup.browse_tracker(software)? {
                        return Ok(tracker);
                    }
                    self.tracker()
                })?;
                let cursor = input.get("cursor").and_then(Value::as_str);
                let mut listing = tracker.file_listing(software, cursor, dto::limit(input)?)?;
                if let Some(files) = listing["files"].as_array_mut() {
                    for file in files {
                        if let Some(root) = record["roots"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .find(|root| root["id"] == file["rootId"])
                        {
                            file["role"] = root["role"].clone();
                        }
                    }
                }
                Ok(listing)
            }
            "scan_metadata" => {
                let software = dto::id(input, "softwareId")?;
                if self.store.software_record(software)?["authorizationPending"] == true {
                    // Only an explicit scan may attempt recovery. Tracker checks
                    // the original signed scope and historical proofs before
                    // source IO, then clears the latch only after reconciliation.
                    let value = self.tracker()?.scan_metadata(software)?;
                    self.verified(software)?;
                    return Ok(value);
                }
                self.verified(software)?;
                self.tracker()?.scan_metadata(software)
            }
            "begin_upload" | "prepare_upload_scope" => {
                let software = dto::id(input, "softwareId")?;
                let (record, tracker) = self
                    .verify_with_tracker(software, || self.tracker())
                    .map_err(|error| {
                        error
                            .context(quicksave_tracking::UploadPreparationFailure::TrackingApproval)
                    })?;
                let ids = input
                    .get("fileIds")
                    .filter(|value| !value.is_null())
                    .map(|value| {
                        let values = value
                            .as_array()
                            .ok_or_else(|| anyhow!("Retry selection is invalid"))?;
                        ensure!(
                            !values.is_empty() && values.len() <= 250_000,
                            "Retry selection exceeds the bounded exact scope"
                        );
                        values
                            .iter()
                            .map(|value| {
                                value
                                    .as_str()
                                    .map(str::to_owned)
                                    .ok_or_else(|| anyhow!("Invalid file identity"))
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                    .transpose()?;
                let provider = dto::id(input, "providerId")?;
                if method == "prepare_upload_scope" {
                    // Use the verified destination record already in this worker.
                    // Only StateAgent can release a failed, unpublished capture.
                    let mut replace = None;
                    #[cfg(any(unix, windows))]
                    if input["_freshUpload"] == true {
                        if let (Some(engine), Some(reference)) = (
                            self.engine.as_ref(),
                            crate::ordinary_retry::pending_reference(&record, provider),
                        ) {
                            let work = dto::id(&reference["scope"], "workId")?;
                            let app = quicksave_tracking::capture_storage_key(
                                dto::text(&record, "appId", 512)?,
                                record.get("sourceIdentity"),
                            )?;
                            if engine
                                .failed_capture_can_be_replaced(app, uuid::Uuid::parse_str(work)?)?
                            {
                                replace = Some(work);
                            }
                        }
                    }
                    tracker.prepare_upload_scope_replacing_failed(
                        software,
                        provider,
                        ids.as_deref(),
                        replace,
                    )
                } else {
                    tracker.begin_upload(software, provider, ids.as_deref())
                }
            }
            "prepared_node_listing" => self.tracker()?.prepared_node_listing(
                dto::id(input, "workId")?,
                input.get("cursor").and_then(Value::as_str),
                dto::limit(input)?,
            ),
            "verify_capture_receipt" => self
                .tracker()?
                .verify_capture_receipt(dto::id(input, "workId")?),
            "capture_reuse_epoch" => {
                Ok(json!({"epoch":self.tracker()?.capture_reuse_epoch(dto::id(input,"workId")?)?}))
            }
            "full_scope_evidence" => self
                .tracker()?
                .full_scope_evidence(dto::id(input, "workId")?),
            "capture_completion_binding" => self
                .tracker()?
                .capture_completion_binding(dto::id(input, "workId")?),
            "complete_upload" => self.tracker()?.complete_upload(
                dto::id(input, "workId")?,
                input["generation"]
                    .as_u64()
                    .ok_or_else(|| anyhow!("Missing captured generation"))?,
                dto::boolean(input, "success")?,
            ),
            "verify_autosave_work" => {
                self.verify_work(input)?;
                Ok(json!({}))
            }
            "verify_upload_authority" => {
                self.verify_upload_scope(
                    dto::id(input, "softwareId")?,
                    dto::id(input, "providerId")?,
                    input["automatic"] == true,
                    &input["work"],
                )?;
                Ok(json!({}))
            }

            _ => bail!("This native tracker operation is not supported"),
        }
    }
}
impl ServiceTracking for TrackingAdapter {
    #[cfg(all(test, target_os = "linux"))]
    fn open_for_explicit_scans(&self) -> Result<quicksave_tracking::StartupAdmission> {
        let (_, admission) = self.open_startup_tracker(&|_, _| {}, &mut |_, _, _| {})?;
        Ok(admission)
    }

    #[cfg(unix)]
    fn release_failed_upload(&self, work: &str, generation: u64) -> Result<()> {
        self.tracker()?.release_failed_upload(work, generation)
    }

    fn disconnect_provider(
        &self,
        provider: &str,
        commit: Box<dyn FnOnce() -> Result<Value> + '_>,
    ) -> Result<Value> {
        // Hold ownership while choosing the path, so first-time Tracker
        // startup cannot load pre-disconnect records concurrently.
        let tracker = self
            .tracker
            .lock()
            .map_err(|_| anyhow!("Native tracker ownership lock failed"))?;
        if let Some(tracker_ref) = tracker.clone() {
            drop(tracker);
            tracker_ref.disconnect_provider(provider, commit)
        } else {
            commit()
        }
    }

    fn materialize_with_progress(
        &self,
        input: &Value,
        progress: &(dyn Fn(quicksave_tracking::BundleMaterializationProgress) + Send + Sync),
    ) -> Result<Value> {
        self.call_inner_with_progress("materialize_bundles", input, Some(progress))
    }

    fn call(&self, method: &str, input: &Value) -> Result<Value> {
        #[cfg(windows)]
        if method == "software" {
            // The DB-first inventory contains only display rows. Do not make
            // opening it wait for the live verifier's workspace grant reads.
            if let Some(inventory) = self.saved_index_startup.cold_inventory()? {
                return Ok(inventory);
            }
        }
        if matches!(method, "software" | "file_listing") {
            // One synchronous, request-scoped document view. Grant MACs and
            // vault revocation checks remain real, and a fresh end-of-read
            // comparison discards projections that raced a state mutation.
            // Never apply this frame to capture, workers, or publication.
            let first = self
                .store
                .with_metadata_verification_snapshot(|| self.call_inner(method, input));
            match first {
                Err(error) if error.is::<quicksave_state::MetadataProjectionChanged>() => self
                    .store
                    .with_metadata_verification_snapshot(|| self.call_inner(method, input)),
                result => result,
            }
        } else {
            self.call_inner(method, input)
        }
    }
    fn review_manual_upload(
        &self,
        software: &str,
        _provider: &str,
    ) -> Result<Option<crate::interfaces::ManualUploadRevision>> {
        // No directory walk, transfer or source DB registration in review.
        // The fully hydrated native owner must already have a verified index.
        let (_, tracker) = self.verify_with_tracker(software, || {
            self.tracker
                .try_lock()
                .ok()
                .and_then(|slot| slot.clone())
                .context("The approved file index is not ready for backup review")
        })?;
        tracker.bundle_record(software)?;
        #[cfg(windows)]
        if self.saved_index_startup.source_ack(software)?.is_some() {
            // An outdated DB index is never used for capture, but the normal
            // native rooted path can reconcile the verified source itself.
            if let Ok(revision) = self.manual_upload_revision(software, _provider) {
                return Ok(Some(revision));
            }
        }
        Ok(None)
    }

    #[cfg(windows)]
    fn manual_upload_revision(
        &self,
        software: &str,
        provider: &str,
    ) -> Result<crate::interfaces::ManualUploadRevision> {
        ensure!(
            self.observation_enabled,
            "Native source DB registration is unavailable"
        );
        let ack = self
            .saved_index_startup
            .source_ack(software)?
            .ok_or_else(|| {
                anyhow!(
                    "The current application revision is not acknowledged by the native source DB"
                )
            })?;
        // The source DB acknowledges a source revision and tracking grant,
        // not the destination for an independently approved manual upload.
        // Do not hand out mutable access to the startup Tracker until its
        // inventory and aggregate accounting have completed hydration.
        let (record, tracker) = self.verify_with_tracker(software, || self.tracker())?;
        let current = tracker.bundle_record(software)?;
        let scope = crate::observation::source_index_scope(&current)?;
        ensure!(
            crate::observation::source_index_scope(&record)? == scope
                && scope == ack.scope
                && current["trackingGrant"] == record["trackingGrant"]
                && dto::fingerprint(&record["trackingGrant"])? == ack.tracking_grant_digest
                && self
                    .saved_index_startup
                    .source_ack(software)?
                    .is_some_and(|current_ack| {
                        current_ack.scope == ack.scope
                            && current_ack.tracking_grant_digest == ack.tracking_grant_digest
                    }),
            "The current application revision is not acknowledged by the native source DB"
        );
        bound_manual_upload_revision(&record, provider)
    }

    #[cfg(windows)]
    fn manual_upload_progress(&self) -> Option<u64> {
        self.observation_enabled.then(|| {
            self.saved_index_startup
                .manual_progress
                .load(Ordering::Acquire)
        })
    }

    #[cfg(windows)]
    fn check_manual_upload_revision(
        &self,
        software: &str,
        provider: &str,
        expected: &str,
    ) -> Result<()> {
        // After a receipt is accepted, Tracker can advance the browse index.
        // Recheck the original indexed admission and current grant, not that
        // mutable browse revision. The capture guard verifies the work separately.
        let ack = self
            .saved_index_startup
            .source_ack(software)?
            .context("The original native source acknowledgement is unavailable")?;
        let current = self.store.software_record(software)?;
        let grant_digest = dto::fingerprint(&current["trackingGrant"])?;
        ensure!(
            ack.tracking_grant_digest == grant_digest
                && current["appId"] == ack.scope.instance_id
                && manual_upload_fingerprint(&ack.scope, provider, &grant_digest)? == expected,
            "The original indexed upload authority changed"
        );
        Ok(())
    }

    fn pin_scope(&self, record: &Value) -> Result<Arc<dyn SourceGuard>> {
        let verified = self.verified(dto::id(record, "id")?)?;
        ensure!(
            authority_roots(&verified)? == authority_roots(record)?,
            "Native source approval changed"
        );
        root_guard::pin(&verified)
    }
    fn accept_capture_receipt(
        &self,
        work_id: &str,
        receipt: Arc<dyn quicksave_tracking::NativeCaptureReceipt>,
    ) -> Result<Value> {
        self.tracker()?.accept_capture_receipt(work_id, receipt)
    }
    fn original_work(
        &self,
        record: &Value,
        work_id: &str,
        generation: u64,
    ) -> Result<Arc<quicksave_tracking::NativeFrozenWork>> {
        let software = dto::id(record, "id")?;
        let current = self.verified(software)?;
        ensure!(
            authority_roots(&current)? == authority_roots(record)?
                && current["appId"] == record["appId"]
                && current["providerId"] == record["providerId"]
                && current["sourceIdentity"] == record["sourceIdentity"]
                && current["trackingGrant"] == record["trackingGrant"],
            "Original native root/provider/instance authority changed"
        );
        let authority = self.tracker()?.root_authority(software)?;
        self.tracker()?.original_work(
            software,
            work_id,
            generation,
            &dto::fingerprint(&authority["scope"])?,
        )
    }
    fn resume_pending(
        &self,
        original: Arc<quicksave_tracking::NativeFrozenWork>,
        receipt: Arc<dyn quicksave_tracking::NativeCaptureReceipt>,
    ) -> Result<Value> {
        self.tracker()?.resume_pending(original, receipt)
    }
    fn verify_upload_authority(
        &self,
        software: &str,
        provider: &str,
        automatic: bool,
        work: &Value,
    ) -> Result<()> {
        self.verify_upload_scope(software, provider, automatic, work)
    }
    fn shutdown(&self) -> Result<()> {
        self.stop_observation()?;
        let tracker = self
            .tracker
            .lock()
            .map_err(|_| anyhow!("Native tracker ownership lock failed"))?
            .clone();
        if let Some(tracker) = tracker {
            tracker.shutdown()?;
        }
        Ok(())
    }
}

#[cfg(any(unix, windows))]
pub(super) fn bound_manual_upload_revision(
    record: &Value,
    provider: &str,
) -> Result<crate::interfaces::ManualUploadRevision> {
    let scope = crate::observation::source_index_scope(record)?;
    Ok(crate::interfaces::ManualUploadRevision {
        fingerprint: manual_upload_fingerprint(
            &scope,
            provider,
            &dto::fingerprint(&record["trackingGrant"])?,
        )?,
        snapshot_identity: scope.snapshot_identity,
    })
}

#[cfg(any(unix, windows))]
fn manual_upload_fingerprint(
    scope: &impl serde::Serialize,
    provider: &str,
    grant_digest: &str,
) -> Result<String> {
    dto::fingerprint(&json!({"scope":scope, "providerId":provider, "trackingGrant":grant_digest}))
}

pub(super) fn upload_registration(
    record: &Value,
    _provider: &str,
    expected_revision: Option<&str>,
) -> Result<Value> {
    // Registration is about the approved source, not destination authority.
    // Keep the saved default unchanged and omit projected backup history; the
    // signed capture receipt binds the selected destination in the engine.
    let mut registration = record.clone();
    if let Some(object) = registration.as_object_mut() {
        object.remove("backupDestinations");
    }
    if let Some(expected) = expected_revision {
        use quicksave_tracking::UploadPreparationFailure::SourceDbRevision;
        #[cfg(any(unix, windows))]
        {
            let revision =
                bound_manual_upload_revision(record, _provider).map_err(|_| SourceDbRevision)?;
            ensure!(revision.fingerprint == expected, SourceDbRevision);
            registration["revisionId"] = record["bundleIndexSource"]["revisionId"].clone();
        }
        #[cfg(not(any(unix, windows)))]
        bail!(SourceDbRevision);
    }
    Ok(registration)
}

/// Lossless authority projection shared by service comparisons and the tracker.
/// Source/display metadata is deliberately not part of filesystem authority.
pub(super) fn authority_roots(record: &Value) -> Result<Value> {
    let roots = record["roots"]
        .as_array()
        .ok_or_else(|| anyhow!("Approved native roots are missing"))?;
    Ok(Value::Array(roots.iter().map(|root| json!({
        "id":root["id"],"path":root["path"],"role":root["role"],
        "identity":root["identity"],"allowedFiles":root.get("allowedFiles").unwrap_or(&Value::Null),
    })).collect()))
}

struct EngineAdapter(Arc<NativeEngine>);
impl ServiceEngine for EngineAdapter {
    #[cfg(any(unix, windows))]
    fn cache_placements(&self, hints: Option<&Value>) {
        self.0.cache_placements(hints)
    }
    #[cfg(unix)]
    fn register_group_child(
        &self,
        child: uuid::Uuid,
        registration: Value,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async move {
            self.0
                .register_for_child(&registration, Some(child))
                .await?;
            Ok(json!({}))
        })
    }
    #[cfg(unix)]
    fn retry_storage_supported(&self) -> bool {
        true
    }
    #[cfg(unix)]
    fn retry_roots_fingerprint(&self, app: &str) -> Result<String> {
        self.0.retry_roots_fingerprint(app)
    }
    #[cfg(unix)]
    fn bind_retry_operation(
        &self,
        operation: uuid::Uuid,
        approval: Arc<dyn quicksave_noland::retry_control::NativeRetryApproval>,
    ) -> Result<()> {
        self.0.set_retry_operation_authority(operation, approval)
    }
    #[cfg(unix)]
    fn release_retry_operation(&self, operation: uuid::Uuid) -> Result<()> {
        self.0.release_retry_operation_authority(operation)
    }
    #[cfg(any(unix, windows))]
    fn original_capture_retryable(&self, operation: uuid::Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async move { self.0.original_capture_retryable(operation) })
    }
    #[cfg(unix)]
    fn original_unix_completion_ready(&self, operation: uuid::Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async move { self.0.original_unix_completion_ready(operation) })
    }
    #[cfg(unix)]
    fn recover_completed_ordinary_capture(
        &self,
        access: ProviderAccess,
        binding: Value,
        original: Arc<quicksave_tracking::NativeFrozenWork>,
        tracking: Arc<dyn ServiceTracking>,
        guard: PublishGuard,
    ) -> NativeFuture<'_, ()> {
        Box::pin(crate::batch_adapter::recover_completed_ordinary(
            self.0.clone(),
            access,
            binding,
            original,
            tracking,
            guard,
        ))
    }
    #[cfg(windows)]
    fn windows_capture_lookup(&self, operation: uuid::Uuid) -> Result<Option<Value>> {
        self.0.windows_capture_lookup(operation)
    }
    #[cfg(windows)]
    fn original_windows_completion_ready(&self, operation: uuid::Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async move { self.0.original_windows_completion_ready(operation) })
    }
    #[cfg(windows)]
    fn recover_completed_windows_capture(
        &self,
        access: ProviderAccess,
        operation: uuid::Uuid,
        original: Arc<quicksave_tracking::NativeFrozenWork>,
        guard: PublishGuard,
    ) -> NativeFuture<'_, Arc<dyn quicksave_tracking::NativeCaptureReceipt>> {
        Box::pin(async move {
            self.0
                .recover_completed_capture_guarded(access, operation, original, guard)
                .await
        })
    }
    #[cfg(windows)]
    fn retry_windows_capture(
        &self,
        access: ProviderAccess,
        operation: uuid::Uuid,
        original: Arc<quicksave_tracking::NativeFrozenWork>,
        guard: PublishGuard,
        controller: Arc<dyn quicksave_noland::capture_control::NativeCaptureController>,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async move {
            self.0
                .retry_original_capture_guarded(access, operation, original, guard, controller)
                .await
        })
    }
    #[cfg(unix)]
    fn retry_recovered_ordinary_capture(
        &self,
        access: ProviderAccess,
        binding: Value,
        original: Arc<quicksave_tracking::NativeFrozenWork>,
        tracking: Arc<dyn ServiceTracking>,
        guard: PublishGuard,
        reconcile_missing_catalog: bool,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async move {
            use quicksave_noland::NativeUploadFailure as Failure;
            let capture_error =
                |error: anyhow::Error| Failure::RetryCaptureUnverified.at_admission(&error);
            let work = original.work().map_err(capture_error)?;
            let frozen = original.header().map_err(capture_error)?["frameReference"].clone();
            let receipt_seal = original.accepted_receipt().map_err(capture_error)?;
            let controller = Arc::new(
                crate::batch_adapter::OriginalRecoveryController::new(
                    tracking,
                    self.0.clone(),
                    Arc::new(binding.clone()),
                    original,
                    &work,
                    receipt_seal.clone(),
                )
                .map_err(capture_error)?,
            );
            self.0.retry_recovered_ordinary_capture(
                access,
                json!({"binding":binding,"work":work,"frozenWork":frozen,"captureReceipt":receipt_seal}),
                guard,
                controller,
                reconcile_missing_catalog,
            ).await
        })
    }
    #[cfg(unix)]
    fn verify_ordinary_retry_commit<'a>(&'a self, binding: &'a Value) -> NativeFuture<'a, ()> {
        Box::pin(async move { self.0.verify_ordinary_retry_commit(binding).await })
    }
    #[cfg(any(unix, windows))]
    fn verify_capture_completion<'a>(
        &'a self,
        operation_id: &'a str,
        binding: Value,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            self.0
                .verify_capture_completion(operation_id, binding)
                .await
        })
    }
    #[cfg(any(unix, windows))]
    fn recover_restore_local<'a>(
        &'a self,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            // Local recovery is synchronous and fully owned. Keep its native
            // filesystem work off the async/GUI executor and await its drain.
            let engine = self.0.clone();
            tokio::task::spawn_blocking(move || engine.recover_restore_local(selection, guard))
                .await
                .map_err(|_| anyhow!("Native restore recovery worker failed"))?
        })
    }
    fn shutdown<'a>(&'a self) -> NativeFuture<'a, ()> {
        Box::pin(async move { self.0.shutdown().await })
    }
    #[cfg(any(unix, windows))]
    fn delete_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move { self.0.delete_guarded(access, selection, guard).await })
    }
    fn rich_catalog_supported(&self) -> bool {
        cfg!(any(unix, windows))
    }
    fn native_capture_supported(&self) -> bool {
        cfg!(any(unix, windows))
    }
    #[cfg(any(unix, windows))]
    fn download_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move { self.0.download_guarded(access, selection, guard).await })
    }
    #[cfg(any(unix, windows))]
    fn upload_captured_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
        capture: Arc<dyn quicksave_noland::capture_control::NativeCaptureController>,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            self.0
                .upload_captured_guarded(access, selection, guard, capture)
                .await
        })
    }
    fn prepare_provider_destination<'a>(
        &'a self,
        access: ProviderAccess,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        #[cfg(any(unix, windows))]
        return Box::pin(async move { self.0.prepare_provider_destination(&access, guard).await });
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (access, guard);
            Box::pin(async {
                anyhow::bail!(quicksave_noland::ProviderRootCreationFailure::UnsupportedPlatform)
            })
        }
    }
    fn upload_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move { self.0.upload_guarded(access, selection, guard).await })
    }
    fn retry_guarded<'a>(
        &'a self,
        operation_id: &'a str,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move { self.0.retry_guarded(operation_id, guard).await })
    }
    fn call<'a>(
        &'a self,
        method: &'a str,
        access: Option<ProviderAccess>,
        input: Value,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async move {
            match method {
                "preflight" => self.0.preflight().await,
                "register" => {
                    self.0.register(&input).await?;
                    Ok(json!({}))
                }
                "catalog" => {
                    #[cfg(windows)]
                    return self
                        .0
                        .catalog_projection(
                            &access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                        )
                        .await;
                    #[cfg(not(windows))]
                    self.0
                        .catalog(
                            &access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                        )
                        .await
                }
                "files" => {
                    self.0
                        .files(
                            &access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                            &input,
                        )
                        .await
                }
                "health_check" => {
                    let report = self
                        .0
                        .health(
                            &access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                        )
                        .await?;
                    // Empty-root list + absent-head evidence is distinct from
                    // a read/authenticated encrypted catalog. Never invent
                    // authenticated/canRead/keyVerified flags.
                    let mut output = dto::copy_fields(
                        &report,
                        &[
                            "canList",
                            "canRead",
                            "repositoryAccessible",
                            "repositoryEmpty",
                            "keyVerified",
                            "evidence",
                            "observedAt",
                            "providerId",
                        ],
                    );
                    if !report["error"].is_null() {
                        output["error"] = json!(true);
                    }
                    Ok(output)
                }
                "upload" => {
                    self.0
                        .upload(
                            access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                            input,
                        )
                        .await
                }
                #[cfg(any(unix, windows))]
                "preview_restore" => {
                    self.0
                        .preview_restore(
                            access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                            input,
                        )
                        .await
                }
                #[cfg(any(unix, windows))]
                "restore_preview_scope" => self
                    .0
                    .restore_preview_scope(dto::id(&input, "restorePreviewId")?),
                #[cfg(any(unix, windows))]
                "restore_recovery_scope" => self
                    .0
                    .restore_recovery_scope(dto::id(&input, "operationId")?),
                #[cfg(not(any(unix, windows)))]
                "preview_restore" | "restore_preview_scope" | "restore_recovery_scope" => bail!(
                    "Authenticated frozen restore controls are unsupported on this native backend"
                ),
                "download" => {
                    bail!("A native restore needs its frozen preview and publication authority")
                }
                "preview_delete" => {
                    self.0
                        .preview_delete(
                            &access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                            input,
                        )
                        .await
                }
                "delete" => {
                    bail!("Native cloud deletion needs exact frozen provider/publication authority")
                }
                "status" => self.0.status(dto::id(&input, "operationId")?).await,
                "joined_status" => {
                    let id = dto::id(&input, "operationId")?;
                    self.0
                        .wait_stopped(dto::canonical_operation_uuid(id)?)
                        .await;
                    self.0.status(id).await
                }
                "recent" => Ok(json!(self.0.recent().await?)),
                "cancel" => self.0.cancel(dto::id(&input, "operationId")?).await,
                "retry" => self.0.retry(dto::id(&input, "operationId")?).await,
                "reattach" => {
                    self.0
                        .reattach(
                            access.ok_or_else(|| anyhow!("Native provider access is required"))?,
                            dto::id(&input, "operationId")?,
                        )
                        .await?;
                    Ok(json!({}))
                }
                _ => bail!("This native engine operation is not supported"),
            }
        })
    }
}

#[cfg(all(test, windows))]
#[path = "native/windows_enrollment_tests.rs"]
mod windows_enrollment_tests;

#[cfg(all(test, windows))]
#[path = "native/windows_source_index_tests.rs"]
mod windows_source_index_tests;

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn producer_platform_wire_value_enforces_data_only_container_policy() {
        use quicksave_platform::SafeRoot;
        use std::os::unix::fs::symlink;
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let data = base.join("private-data");
        let owned = base.join("approved");
        let app = owned.join("Fixture.app");
        let container = owned.join("Containers/synthetic.fixture");
        let documents = container.join("Data/Documents");
        let outside = base.join("outside");
        for directory in [&app, &documents, &outside] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::write(documents.join("save"), b"owned save").unwrap();
        symlink(&outside, container.join("Data/Desktop")).unwrap();
        let vault = Arc::new(quicksave_state::MemoryVault::default());
        let store = WorkspaceStore::open_with_vault(&data, vault.clone()).unwrap();
        let tracker = Tracker::open(
            Arc::new(StoreAdapter {
                store: store.clone(),
                isolated: false,
            }),
            Arc::new(|_| bail!("no autosave in this fixture")),
            TrackingPolicy::new(&data),
        )
        .unwrap();
        let identity = |path: &Path| {
            let id = SafeRoot::open(path).unwrap().identity().unwrap();
            json!({"platform":"unix","device":id.device,"inode":id.file_id[0],"kind":"directory"})
        };
        let root = |id: &str, path: &Path, classification: &str| {
            json!({
                "rootId":id,"path":path,"classification":classification,"roles":[classification],
                "nativeIdentity":identity(path),"status":"verified_candidate",
                "ownership":"reviewed_exact_product_mapping",
                "evidence":[{"kind":"reviewed_exact_product_mapping","identifier":"synthetic.fixture"}],
            })
        };
        let producer_platform =
            serde_json::to_value(quicksave_integrations::profiles::Platform::MacOs).unwrap();
        let report = json!({"bundlePlans":[{
            "platform":producer_platform,"appId":"mac-bundle:synthetic.fixture","productId":"synthetic.fixture",
            "displayName":"Synthetic fixture",
            "sourceIdentity":{"app_id":"mac-bundle:synthetic.fixture","display_name":"Synthetic fixture",
                "canonical_executable":null,"desktop_entry_id":null,"steam_app_id":null,
                "launcher":"native","aliases":[],"identity_confidence":1.0,"icon_path":null},
            "identityEvidence":[{"kind":"native_installation_handle","identifier":"synthetic.fixture"}],
            "sourceRoots":[root("installation",&app,"install"),root("container",&container,"container"),
                root("documents",&documents,"save")],
            "rootsComplete":true,"unresolvedRoots":[],"unresolvedReasons":[],
        }],"diagnostics":[],"unresolvedApplications":[],"inventoryIncomplete":false});
        let result = crate::enrollment::materialize(&store,&tracker,&json!({
            "report":report,"roles":["save","config"],"replacePolicy":true,
            "nativeScope":{"baseDirectories":[owned],"excludedPaths":[data]},
            "_approvedPaths":[{"path":owned,"kind":"directory","identity":SafeRoot::open(&owned).unwrap().identity().unwrap()}],
        })).unwrap();
        assert_eq!(result["bundles"].as_array().unwrap().len(), 1, "{result}");
        let id = result["bundles"][0]["id"].as_str().unwrap();
        let record = store.software_record(id).unwrap();
        assert_eq!(record["roots"].as_array().unwrap().len(), 1);
        assert_eq!(record["roots"][0]["path"], json!(documents));
        assert_eq!(record["fileCount"], 1);
        assert!(record["error"].is_null(), "{record}");
        assert_eq!(result["partialBundles"], 1);
        assert!(tracker
            .prepare_upload_scope(id, "provider-a", None)
            .is_err());
        assert_eq!(tracker.performance_counters()["bytesRead"], 0);
        assert_eq!(tracker.performance_counters()["filesHashed"], 0);
        tracker.shutdown().unwrap();

        // Real deferred-state protocol, still MemoryVault and temporary roots.
        // Refresh may renew this never-captured exact local scope, not demand a
        // bulk credential import or treat deferred repository keys as absent.
        let scope = store.encrypted_vault_migration_scope().unwrap();
        store
            .setup_local_tracking_scoped(
                scope["generation"].as_u64().unwrap(),
                scope["workspaceIdentity"].as_str().unwrap(),
            )
            .unwrap();
        let read_offset = vault.access_log().unwrap()["reads"]
            .as_array()
            .unwrap()
            .len();
        let refreshed = Tracker::open(
            Arc::new(StoreAdapter {
                store: store.clone(),
                isolated: false,
            }),
            Arc::new(|_| bail!("no autosave in this fixture")),
            TrackingPolicy::new(&data),
        )
        .unwrap();
        let result = crate::enrollment::materialize(&store,&refreshed,&json!({
            "report":report,"roles":["save","config"],"replacePolicy":true,
            "explicitAuthorizationRecheck":true,
            "nativeScope":{"baseDirectories":[owned],"excludedPaths":[data]},
            "_approvedPaths":[{"path":owned,"kind":"directory","identity":SafeRoot::open(&owned).unwrap().identity().unwrap()}],
        })).unwrap();
        assert_eq!(result["bundles"].as_array().unwrap().len(), 1, "{result}");
        let renewed = store.software_record(id).unwrap();
        assert_eq!(renewed["roots"][0]["id"], record["roots"][0]["id"]);
        assert_eq!(
            renewed["roots"][0]["identity"],
            record["roots"][0]["identity"]
        );
        assert_eq!(renewed["authorizationPending"], false);
        assert_eq!(renewed["autosave"], false);
        assert!(renewed["baseline"].is_null());
        assert_ne!(renewed["status"], "saved");
        let reads = vault.access_log().unwrap();
        assert!(
            reads["reads"].as_array().unwrap()[read_offset..]
                .iter()
                .all(|entry| entry[1] == "QuickSaveEncryptedStateVault.v1"),
            "refresh must read only the active encryption item, never old credentials"
        );
        refreshed.shutdown().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_reviewed_zed_discovery_creates_one_real_indexed_bundle() {
        use crate::interfaces::{NativeDiscovery, ServiceDiscovery};
        use std::os::unix::fs::PermissionsExt;

        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let data = base.join("workspace-data");
        let home = base.join("fixture-home");
        let xdg_data = home.join(".local/share");
        let desktop = xdg_data.join("applications");
        let config = home.join(".config");
        let installation = home.join(".local/zed.app");
        let executable = installation.join("bin/zed");
        for path in [
            desktop.clone(),
            config.join("zed"),
            installation.join("bin"),
            installation.join("lib"),
            installation.join("libexec"),
            installation.join("share"),
        ] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::write(&executable, b"synthetic executable").unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(installation.join("share/resource"), b"synthetic resource").unwrap();
        std::fs::write(config.join("zed/settings.json"), b"{}\n").unwrap();
        std::fs::write(
            desktop.join("dev.zed.Zed.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Synthetic Zed\nExec={} %U\n",
                executable.display()
            ),
        )
        .unwrap();

        let discovery = NativeDiscovery::new(&home, &data, true).unwrap();
        let mut scope = discovery.tracking_scope().unwrap();
        assert!(scope["baseDirectories"]
            .as_array()
            .unwrap()
            .contains(&json!(installation)));
        let paths = [xdg_data, config, installation];
        scope["baseDirectories"] = json!(paths);
        let proofs = paths.iter().map(|path| json!({"path":path,"kind":"directory",
            "identity":quicksave_platform::SafeRoot::open(path).unwrap().identity().unwrap(),
        })).collect::<Vec<_>>();
        let report = discovery
            .software_bundles_approved(&json!({
                "baseDirectories":proofs,"excludedPaths":scope["excludedPaths"],
            }))
            .unwrap();
        let store = WorkspaceStore::open_with_vault(
            &data,
            Arc::new(quicksave_state::MemoryVault::default()),
        )
        .unwrap();
        let tracker = Tracker::open(
            Arc::new(StoreAdapter {
                store: store.clone(),
                isolated: false,
            }),
            Arc::new(|_| bail!("no autosave in this fixture")),
            TrackingPolicy::new(&data),
        )
        .unwrap();
        let result = crate::enrollment::materialize(
            &store,
            &tracker,
            &json!({
                "report":report,"replacePolicy":true,"nativeScope":scope,"_approvedPaths":proofs,
            }),
        )
        .unwrap();
        let bundles = result["bundles"].as_array().unwrap();
        assert_eq!(bundles.len(), 1, "{result}");
        let id = bundles[0]["id"].as_str().unwrap();
        assert!(store.verify_tracking_grant(id).unwrap());
        let record = store.software_record(id).unwrap();
        assert_eq!(record["fileCount"], 3);
        let roots = record["roots"].as_array().unwrap();
        assert!(roots.iter().any(|root| root["role"] == "installation"));
        assert!(roots.iter().any(|root| {
            root["role"] == "runtime"
                || root["source"]["roles"]
                    .as_array()
                    .is_some_and(|roles| roles.contains(&json!("runtime")))
        }));
        assert!(record["bundleIndexSource"].is_object());
        assert_eq!(record["autosave"], false);
        assert_ne!(record["status"], "saved");
        tracker.shutdown().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_text_editor_exact_session_and_drafts_index_together_but_aliases_fail() -> Result<()> {
        use quicksave_platform::SafeRoot;

        for alias in [false, true] {
            let temporary = tempfile::tempdir()?;
            let base = temporary.path().canonicalize()?;
            let data = base.join("workspace");
            let bin = base.join("usr/bin");
            let resources = base.join("usr/share/gnome-text-editor");
            let styles = resources.join("styles");
            let xdg = base.join("home/.local/share");
            let app_data = xdg.join("org.gnome.TextEditor");
            let drafts = app_data.join("drafts");
            for path in [&bin, &styles, &drafts] {
                std::fs::create_dir_all(path)?;
            }
            let executable = bin.join("gnome-text-editor");
            let session = app_data.join("session.gvariant");
            std::fs::write(&executable, b"synthetic executable")?;
            std::fs::write(styles.join("style.xml"), b"synthetic style")?;
            std::fs::write(&session, b"synthetic session")?;
            std::fs::write(app_data.join("unrelated.txt"), b"not approved")?;
            std::fs::write(bin.join("another-tool"), b"not approved")?;
            if alias {
                std::fs::hard_link(&session, drafts.join("draft.txt"))?;
            } else {
                std::fs::write(drafts.join("draft.txt"), b"synthetic draft")?;
            }

            let app_id = "xdg-desktop:org.gnome.TextEditor.desktop";
            let evidence = json!([{"kind":"reviewed_exact_product_mapping","identifier":app_id}]);
            let root = |id: &str, path: &Path, kind: &str, class: &str| -> Result<Value> {
                let (device, inode) = if kind == "directory" {
                    let id = SafeRoot::open(path)?.identity()?;
                    (id.device, id.file_id[0])
                } else {
                    let parent = SafeRoot::open(path.parent().unwrap())?;
                    let file = parent.file_metadata(path.file_name().unwrap().to_str().unwrap())?;
                    (file.device, file.file_id[0])
                };
                Ok(
                    json!({"rootId":id,"path":path,"classification":class,"roles":[class],
                    "nativeIdentity":{"platform":"unix","device":device,"inode":inode,"kind":kind},
                    "status":"verified_candidate","ownership":"reviewed_exact_product_mapping",
                    "evidence":evidence}),
                )
            };
            let report = json!({"bundlePlans":[{
                "platform":"linux","appId":app_id,"productId":app_id,"displayName":"Text Editor",
                "sourceIdentity":{"app_id":"desktop:org.gnome.TextEditor.desktop","display_name":"Text Editor",
                    "canonical_executable":executable,"desktop_entry_id":"org.gnome.TextEditor.desktop",
                    "steam_app_id":null,"launcher":"native","aliases":[],"identity_confidence":1.0,"icon_path":null},
                "identityEvidence":evidence,"sourceRoots":[
                    root("runtime", &executable, "regular_file", "runtime")?,
                    root("styles", &styles, "directory", "install")?,
                    root("drafts", &drafts, "directory", "save")?,
                    root("session", &session, "regular_file", "save")?,
                ],"rootsComplete":false,"unresolvedRoots":[],"unresolvedReasons":[],
            }]});
            let paths = [&bin, &resources, &xdg];
            let proofs = paths
                .iter()
                .map(|path| {
                    Ok(json!({"path":path,"kind":"directory",
                        "identity":SafeRoot::open(path)?.identity()?,
                    }))
                })
                .collect::<Result<Vec<_>>>()?;
            let store = WorkspaceStore::open_with_vault(
                &data,
                Arc::new(quicksave_state::MemoryVault::default()),
            )?;
            let tracker = Tracker::open(
                Arc::new(StoreAdapter {
                    store: store.clone(),
                    isolated: false,
                }),
                Arc::new(|_| bail!("no autosave in this fixture")),
                TrackingPolicy::new(&data),
            )?;
            let result = crate::enrollment::materialize(
                &store,
                &tracker,
                &json!({
                    "report":report,"replacePolicy":true,"_approvedPaths":proofs,
                    "nativeScope":{"baseDirectories":paths,"excludedPaths":[data]},
                    "roles":["installation","runtime","save","config"],
                }),
            )?;
            let bundles = result["bundles"].as_array().unwrap();
            if alias {
                assert!(bundles.is_empty(), "{result}");
                assert!(
                    result["diagnostics"]
                        .to_string()
                        .contains("a selected native file aliases another bundle root"),
                    "{result}"
                );
            } else {
                assert_eq!(bundles.len(), 1, "{result}");
                let id = dto::id(&bundles[0], "id")?;
                let record = store.software_record(id)?;
                assert!(store.verify_tracking_grant(id)?);
                assert_eq!(record["fileCount"], 4);
                assert_eq!(record["roots"].as_array().unwrap().len(), 4);
                assert!(record["roots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|root| root["path"] == json!(app_data)
                        && root["allowedFiles"] == json!(["session.gvariant"])));
                let files = tracker.file_listing(id, None, 20)?;
                let files: std::collections::BTreeSet<_> = files["files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|file| file["path"].as_str().unwrap())
                    .collect();
                assert_eq!(
                    files,
                    [
                        "gnome-text-editor",
                        "style.xml",
                        "draft.txt",
                        "session.gvariant"
                    ]
                    .into_iter()
                    .collect()
                );
            }
            tracker.shutdown()?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_debian_steam_indexes_client_game_manifest_and_saves_from_pinned_roots() -> Result<()> {
        use crate::interfaces::{NativeDiscovery, ServiceDiscovery};
        use quicksave_platform::SafeRoot;
        use std::os::unix::fs::{symlink, PermissionsExt};

        let temporary = tempfile::tempdir()?;
        let base = temporary.path().canonicalize()?;
        let home = base.join("fixture-home");
        let data = base.join("workspace");
        let steam = home.join(".steam/debian-installation");
        let steamapps = steam.join("steamapps");
        let install = steamapps.join("common/Fixture Game");
        let manifest = steamapps.join("appmanifest_480.acf");
        let save = steam.join("userdata/100/480/remote");
        let launchers = home.join(".local/share/applications");
        for path in [
            &install,
            &save,
            &launchers,
            &steam.join("ubuntu12_32"),
            &steam.join("deb-installer"),
        ] {
            std::fs::create_dir_all(path)?;
        }
        std::fs::write(install.join("game.exe"), b"synthetic game")?;
        std::fs::write(save.join("slot.sav"), b"synthetic slot")?;
        std::fs::write(
            steam.join("userdata/100/private-fixture"),
            b"not a game root",
        )?;
        std::fs::write(
            &manifest,
            r#""AppState" { "appid" "480" "name" "Fixture Game" "installdir" "Fixture Game" "InstalledDepots" { "481" { "manifest" "451261312" } } }"#,
        )?;
        let client = steam.join("ubuntu12_32/steam");
        std::fs::write(&client, b"synthetic client")?;
        std::fs::set_permissions(&client, std::fs::Permissions::from_mode(0o755))?;
        let reviewed = steam.join("deb-installer/steam.desktop");
        let launcher = launchers.join("steam.desktop");
        let desktop = "[Desktop Entry]\nName=Steam\nType=Application\nExec=/usr/games/steam %U\n";
        std::fs::write(&reviewed, desktop)?;
        symlink(&reviewed, &launcher)?;
        symlink(&steam, home.join(".steam/steam"))?;
        let tool = steamapps.join("common/Proton - Experimental");
        std::fs::create_dir(&tool)?;
        std::fs::write(tool.join("proton"), b"not part of the game")?;
        std::fs::write(
            steamapps.join("appmanifest_1493710.acf"),
            r#""AppState" { "appid" "1493710" "name" "Proton Experimental" "installdir" "Proton - Experimental" }"#,
        )?;
        let discovery = NativeDiscovery::new(&home, &data, true)?;
        let paths = [&launchers, &steam];
        let proofs = paths
            .iter()
            .map(|path| {
                Ok(json!({
                    "path":path,"kind":"directory","identity":SafeRoot::open(path)?.identity()?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        let scan = |bases: &[Value]| {
            discovery.software_bundles_approved(&json!({
                "baseDirectories":bases,"excludedPaths":[],
            }))
        };
        let report = scan(&proofs)?;
        let plans = report["bundlePlans"].as_array().unwrap();
        assert_eq!(plans.len(), 2, "{report}");
        let game = plans
            .iter()
            .find(|plan| plan["sourceIdentity"]["steam_app_id"] == 480)
            .unwrap();
        for path in [&install, &manifest] {
            assert!(game["sourceRoots"]
                .as_array()
                .unwrap()
                .iter()
                .any(|root| root["path"] == json!(path)));
        }
        assert_eq!(
            plans[0]["sourceIdentity"]["canonical_executable"],
            json!(client)
        );
        assert!(
            scan(&proofs[..1])?["bundlePlans"]
                .as_array()
                .unwrap()
                .is_empty(),
            "No Steam base grant"
        );

        let store = WorkspaceStore::open_with_vault(
            &data,
            Arc::new(quicksave_state::MemoryVault::default()),
        )?;
        let tracker = Tracker::open(
            Arc::new(StoreAdapter {
                store: store.clone(),
                isolated: false,
            }),
            Arc::new(|_| bail!("no autosave in this fixture")),
            TrackingPolicy::new(&data),
        )?;
        let result = crate::enrollment::materialize(
            &store,
            &tracker,
            &json!({
                "report":report,"replacePolicy":true,"_approvedPaths":proofs,
                "nativeScope":{"baseDirectories":paths,"excludedPaths":[data]},
            }),
        )?;
        let bundles = result["bundles"].as_array().unwrap();
        assert_eq!(bundles.len(), 2, "{result}");
        let game_bundle = bundles
            .iter()
            .find(|bundle| bundle["name"] == "Fixture Game")
            .unwrap();
        let game_id = dto::id(game_bundle, "id")?;
        let record = store.software_record(game_id)?;
        assert!(store.verify_tracking_grant(game_id)?);
        assert_eq!(
            record["fileCount"], 3,
            "only game, one manifest and one app-owned save"
        );
        assert!(record["roots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|root| root["path"] == json!(steamapps)
                && root["allowedFiles"] == json!(["appmanifest_480.acf"])));
        tracker.shutdown()?;

        // A different symlink must not inherit the Steam launcher exception.
        let other = steam.join("deb-installer/lookalike.desktop");
        std::fs::write(&other, desktop)?;
        std::fs::remove_file(&launcher)?;
        symlink(other, launcher)?;
        assert_eq!(scan(&proofs)?["bundlePlans"].as_array().unwrap().len(), 1);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_flatpak_steam_library_needs_its_own_retained_base() -> Result<()> {
        use crate::interfaces::{NativeDiscovery, ServiceDiscovery};
        use quicksave_platform::SafeRoot;

        let temporary = tempfile::tempdir()?;
        let base = temporary.path().canonicalize()?;
        let home = base.join("fixture-home");
        let sandbox = home.join(".var/app");
        let flatpak = sandbox.join("com.valvesoftware.Steam/data/Steam");
        let game = flatpak.join("steamapps/common/Fixture Game");
        std::fs::create_dir_all(&game)?;
        std::fs::write(game.join("game"), b"synthetic game")?;
        std::fs::write(
            flatpak.join("steamapps/appmanifest_480.acf"),
            r#""AppState" { "appid" "480" "name" "Fixture Game" "installdir" "Fixture Game" }"#,
        )?;
        let discovery = NativeDiscovery::new(&home, &base.join("workspace"), true)?;
        assert!(discovery.tracking_scope()?["baseDirectories"]
            .as_array()
            .unwrap()
            .contains(&json!(flatpak)));
        let scan = |path: &Path| {
            discovery.software_bundles_approved(&json!({
            "baseDirectories":[{"path":path,"kind":"directory","identity":SafeRoot::open(path)?.identity()?}],
            "excludedPaths":[],
        }))
        };
        assert!(scan(&sandbox)?["bundlePlans"]
            .as_array()
            .unwrap()
            .is_empty());
        let report = scan(&flatpak)?;
        assert_eq!(
            report["bundlePlans"][0]["sourceIdentity"]["steam_app_id"],
            480
        );
        Ok(())
    }

    #[tokio::test]
    async fn native_enrollment_persists_real_index_and_polling_never_hashes_app_data() {
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let data = base.join("private-data");
        let home = base.join("fixture-home");
        std::fs::create_dir(&home).unwrap();
        let applications = home.join("Applications");
        std::fs::create_dir(&applications).unwrap();
        let app = applications.join("Synthetic.app");
        std::fs::create_dir(&app).unwrap();
        std::fs::write(
            app.join("application.bin"),
            b"real isolated fixture payload",
        )
        .unwrap();
        let store = WorkspaceStore::open_with_vault(
            &data,
            Arc::new(quicksave_state::MemoryVault::default()),
        )
        .unwrap();
        let policy = TrackingPolicy::new(&data);
        // Measure polling independently of asynchronous watcher reconciliation.
        let (tracker, _startup_admission) = Tracker::open_suspended_with_verification_progress(
            Arc::new(StoreAdapter {
                store: store.clone(),
                isolated: false,
            }),
            Arc::new(|_| bail!("synthetic autosave is not enabled")),
            policy,
            &|_, _| {},
            &mut |_, _, _| {},
        )
        .unwrap();
        let app_identity = quicksave_platform::SafeRoot::open(&app)
            .unwrap()
            .identity()
            .unwrap();
        let base_identity = quicksave_platform::SafeRoot::open(&applications)
            .unwrap()
            .identity()
            .unwrap();
        let source_identity = json!({"app_id":"mac-bundle:synthetic.fixture","display_name":"Synthetic",
            "canonical_executable":null,"desktop_entry_id":null,"steam_app_id":null,"launcher":"native",
            "aliases":[],"identity_confidence":1.0,"icon_path":null});
        let report = json!({"bundlePlans":[{
            "appId":"mac-bundle:synthetic.fixture","productId":"synthetic.fixture","displayName":"Synthetic",
            "sourceIdentity":source_identity,
            "identityEvidence":[{"kind":"native_installation_handle","identifier":"synthetic.fixture"}],
            "sourceRoots":[{"rootId":"fixture-install","path":app,"classification":"install","roles":["install"],
                "nativeIdentity":{"platform":"unix","device":app_identity.device,"inode":app_identity.file_id[0],"kind":"directory"},
                "status":"verified_candidate","ownership":"exclusive_native_installation",
                "evidence":[{"kind":"native_installation_handle","identifier":"synthetic.fixture"}]}],
            "rootsComplete":true,"unresolvedRoots":[],"unresolvedReasons":[],
        }],"diagnostics":[],"unresolvedApplications":[],"inventoryIncomplete":false});
        let result = crate::enrollment::materialize(&store, &tracker, &json!({
            "report":report,"replacePolicy":true,
            "nativeScope":{"baseDirectories":[applications],"excludedPaths":[data]},
            "_approvedPaths":[{"path":applications,"kind":"directory","identity":base_identity}],
        })).unwrap();
        assert_eq!(result["bundles"].as_array().unwrap().len(), 1, "{result}");
        let id = result["bundles"][0]["id"].as_str().unwrap();
        let record = store.software_record(id).unwrap();
        assert!(store.verify_tracking_grant(id).unwrap());
        assert_eq!(record["sourceIdentity"], source_identity);
        assert_eq!(record["fileCount"], 1);
        assert_eq!(record["logicalBytes"], 29);
        assert!(record["bundleIndexSource"].is_object());
        assert_ne!(record["status"], "saved");
        // Materialization already committed the metadata inventory. No second
        // filesystem pass or duplicate record write is needed before browsing.
        let before = tracker.performance_counters();
        for _ in 0..20 {
            tracker.software().unwrap();
            tracker.file_listing(id, None, 20).unwrap();
        }
        let after = tracker.performance_counters();
        assert_eq!(before["bytesRead"], after["bytesRead"]);
        assert_eq!(before["filesHashed"], after["filesHashed"]);
        assert_eq!(before["fsWalks"], after["fsWalks"]);
        assert_eq!(after["bytesRead"], 0);
        for _ in 0..2 {
            let refreshed = crate::enrollment::materialize(
                &store,
                &tracker,
                &json!({
                    "report":report,"replacePolicy":false,"explicitAuthorizationRecheck":true,
                }),
            )
            .unwrap();
            assert_eq!(
                refreshed["bundles"].as_array().unwrap().len(),
                1,
                "{refreshed}"
            );
            let next = store.software_record(id).unwrap();
            assert_eq!(next["trackingGrant"], record["trackingGrant"]);
            assert_eq!(
                next["autoEnrollment"]["discoveryGrant"],
                record["autoEnrollment"]["discoveryGrant"]
            );
        }
        // Reproduce the former refresh bug: issue the same batch scope again,
        // invalidating its old certificate but NOT the original tracking grant.
        store
            .issue_grant(
                "bundle_discovery",
                &record["autoEnrollment"]["discoveryScope"],
            )
            .unwrap();
        tracker.software().unwrap();
        let recovered = crate::enrollment::materialize(
            &store,
            &tracker,
            &json!({
                "report":report,"replacePolicy":false,"explicitAuthorizationRecheck":true,
            }),
        )
        .unwrap();
        assert_eq!(
            recovered["bundles"].as_array().unwrap().len(),
            1,
            "{recovered}"
        );
        let retained = store.software_record(id).unwrap();
        assert_eq!(retained["trackingGrant"], record["trackingGrant"]);
        assert_eq!(retained["roots"], record["roots"]);
        assert_eq!(retained["authorizationPending"], false);
        let engine = NativeEngine::open(&data, &home).unwrap();
        engine.register(&retained).await.unwrap();
        tracker.shutdown().unwrap();
    }

    #[test]
    fn production_tracking_adapter_preserves_signed_individual_file_scope_in_memory_vault() {
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let data = base.join("private-data");
        let source = base.join("source");
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("approved.txt"), b"synthetic selected data").unwrap();
        std::fs::write(
            source.join("not-approved.txt"),
            b"synthetic unselected data",
        )
        .unwrap();
        let store = WorkspaceStore::open_with_vault(
            &data,
            Arc::new(quicksave_state::MemoryVault::default()),
        )
        .unwrap();
        let persistence = Arc::new(StoreAdapter {
            store: store.clone(),
            isolated: false,
        });
        let tracker = Tracker::open(
            persistence,
            Arc::new(|_| bail!("synthetic autosave is not enabled")),
            TrackingPolicy::new(&data),
        )
        .unwrap();
        let adapter = TrackingAdapter {
            tracker: Mutex::new(Some(Arc::new(tracker))),
            saved_index_startup: Default::default(),
            store: store.clone(),
            bootstrap: None,
            engine: None,
            observation: Mutex::new(None),
            observation_enabled: false,
        };
        let parent = quicksave_platform::SafeRoot::open(&source).unwrap();
        let (_, stamp) = parent.read_file("approved.txt").unwrap();
        let result = adapter
            .call(
                "add_files",
                &json!({
                    "paths":[source.join("approved.txt")],
                    "_approvedPaths":[{
                        "path":source.join("approved.txt"),"kind":"file",
                        "identity":quicksave_state::NativeFileStampID::from(&stamp),
                        "stamp":stamp,"parentIdentity":parent.identity().unwrap(),
                    }],
                }),
            )
            .unwrap();
        let id = dto::id(&result, "id").unwrap();
        let record = store.software_record(id).unwrap();
        assert_eq!(record["roots"][0]["allowedFiles"], json!(["approved.txt"]));
        assert!(store.verify_tracking_grant(id).unwrap());
        assert!(record["appId"]
            .as_str()
            .is_some_and(|id| id.starts_with("quicksave.manual.")));
        let guard = adapter.pin_scope(&record).unwrap();
        guard.verify().unwrap();
        let loaded = StoreAdapter {
            store: store.clone(),
            isolated: false,
        }
        .load_records()
        .unwrap();
        assert_eq!(loaded[0]["trackingGrant"], record["trackingGrant"]);
        assert_eq!(
            loaded[0]["roots"][0]["allowedFiles"],
            json!(["approved.txt"])
        );
        adapter.shutdown().unwrap();
    }

    #[test]
    fn lazy_manual_dashboard_does_not_read_vault_or_grant_edited_state() {
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let data = base.join("private-data");
        let source = base.join("unapproved-source");
        std::fs::create_dir(&source).unwrap();
        let vault = Arc::new(quicksave_state::MemoryVault::default());
        let store = WorkspaceStore::open_with_vault(&data, vault.clone()).unwrap();
        let native = quicksave_platform::SafeRoot::open(&source).unwrap();
        store.update_software(&json!({
            "id":"synthetic-edited-record","name":"Unverified manual record","tracked":true,
            "roots":[{"id":"synthetic-root","path":source,"role":"manual","identity":native.identity().unwrap(),"allowedFiles":null}],
        })).unwrap();
        vault.deny_access(true).unwrap();
        let adapter = TrackingAdapter {
            tracker: Mutex::new(None),
            saved_index_startup: Default::default(),
            store: store.clone(),
            engine: None,
            observation: Mutex::new(None),
            observation_enabled: false,
            bootstrap: Some(TrackingBootstrap {
                store: Arc::new(StoreAdapter {
                    store,
                    isolated: false,
                }),
                enqueue: Arc::new(|_| bail!("no synthetic autosave authority")),
                policy: TrackingPolicy::new(&data),
            }),
        };
        let software = adapter.call("software", &json!({})).unwrap();
        assert!(
            software.as_array().unwrap().is_empty(),
            "Unsigned edited rows are not approved file sources"
        );
        assert!(adapter.tracker.lock().unwrap().is_none());
        assert!(vault.access_log().unwrap()["reads"]
            .as_array()
            .unwrap()
            .is_empty());
        adapter.shutdown().unwrap();
    }
}
