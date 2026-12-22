// SPDX-License-Identifier: GPL-3.0-only
//! Injectable native-only boundaries. No default implementation is a fake.

use anyhow::Result;
use quicksave_state::ProviderAccess;
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc};

pub type NativeFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;
pub type Enqueue = Arc<dyn Fn(Value) -> Result<()> + Send + Sync>;
pub type PublishGuard = Arc<dyn Fn() -> Result<()> + Send + Sync>;

pub type ProbeCommit = Box<dyn FnOnce(&Value) -> Result<()> + Send>;

/// The one-shot commit owns the opaque key candidate paired with this probe.
pub struct FastStoreProbe {
    pub access: ProviderAccess,
    pub commit: ProbeCommit,
}

/// `snapshot` reads only non-secret QuickSave state, never a credential vault.
/// Provider references and tracking records are private to the service.
pub trait ServiceStore: Send + Sync + 'static {
    fn snapshot(&self) -> Result<Value>;
    fn remember_placement(&self, _key: &str, _relative: &str) -> Result<()> {
        anyhow::bail!("Restore placement memory unavailable")
    }
    fn provider_types(&self) -> Value;
    fn allows_live_provider_connections(&self) -> bool {
        true
    }
    fn connect_provider(&self, input: &Value) -> Result<Value>;
    fn managed_key_binding(&self, _profile: &Value) -> Result<quicksave_faststore::Binding> {
        anyhow::bail!("Managed key setup unavailable")
    }
    fn connect_faststore(&self, _approved_profile: &Value) -> Result<Value> {
        anyhow::bail!("Native FastStore sign-in is unavailable")
    }
    /// Durable disconnect receipt: sanitized provider row and affected software IDs.
    fn disconnect_provider(&self, id: &str) -> Result<Value>;
    fn provider_profile(&self, id: &str) -> Result<Value> {
        Ok(crate::boundary::provider_record(&self.snapshot()?, id)?.clone())
    }
    fn provider_access(&self, id: &str, operation_id: &str) -> Result<ProviderAccess>;
    fn provider_read_access(&self, id: &str, operation_id: &str) -> Result<ProviderAccess> {
        self.provider_access(id, operation_id)
    }
    fn provider_setup_access(
        &self,
        id: &str,
        operation_id: &str,
        profile: &Value,
    ) -> Result<ProviderAccess> {
        anyhow::ensure!(
            self.provider_profile(id)? == *profile,
            "The approved provider profile changed before opening access"
        );
        self.provider_access(id, operation_id)
    }
    fn record_provider_health(&self, id: &str, report: &Value) -> Result<()>;
    fn record_provider_health_for_profile(
        &self,
        id: &str,
        profile: &Value,
        report: &Value,
    ) -> Result<()> {
        anyhow::ensure!(
            self.provider_profile(id)? == *profile,
            "The provider profile changed before health readback"
        );
        self.record_provider_health(id, report)
    }

    fn prepare_faststore_key(
        &self,
        _target: &Value,
        _source: &Value,
        _operation: &str,
    ) -> Result<FastStoreProbe> {
        anyhow::bail!("Native FastStore recovery is unavailable")
    }
    fn grant_provider_write_for_profile(&self, _id: &str, _profile: &Value) -> Result<()> {
        anyhow::bail!("Native FastStore write approval is unavailable")
    }
    fn grant_provider_write(&self, id: &str) -> Result<()>;
    fn provider_writable(&self, id: &str) -> Result<bool>;
    fn oauth_reauthorization_profile(
        &self,
        _id: &str,
    ) -> Result<quicksave_state::NativeOAuthProfile> {
        anyhow::bail!("Native OAuth reauthorization is unavailable")
    }
    fn provider_credential_generation(&self, _id: &str) -> Result<u64> {
        anyhow::bail!("Native provider reauthorization is unavailable")
    }
    fn complete_provider_reauthorization(
        &self,
        _id: &str,
        _expected: u64,
        _credentials: &Value,
    ) -> Result<()> {
        anyhow::bail!("Native provider reauthorization is unavailable")
    }
    fn export_recovery_key(&self, _input: &Value) -> Result<Value> {
        anyhow::bail!("Native external recovery-key export is unavailable")
    }
}

/// Access credentials are moved directly into a private native operation. The
/// interface never serializes them, returns them to JS, or stores them in plans.
/// A submission error must mean definitive admission failure. Ambiguous
/// acceptance must return an operation ID with a retained native journal.
pub trait ServiceEngine: Send + Sync + 'static {
    fn cache_placements(&self, _hints: Option<&Value>) {}
    #[cfg(unix)]
    fn register_group_child(
        &self,
        _child: uuid::Uuid,
        registration: Value,
    ) -> NativeFuture<'_, Value> {
        self.call("register", None, registration)
    }
    #[cfg(unix)]
    fn retry_storage_supported(&self) -> bool {
        false
    }
    #[cfg(unix)]
    fn retry_provider_binding(
        &self,
        access: &ProviderAccess,
    ) -> Result<quicksave_noland::retry_control::RetryProviderBinding> {
        quicksave_noland::retry_control::retry_provider_binding(access)
    }
    #[cfg(unix)]
    fn retry_roots_fingerprint(&self, _app: &str) -> Result<String> {
        anyhow::bail!("Native retry root authority unavailable")
    }
    #[cfg(unix)]
    fn bind_retry_operation(
        &self,
        _operation: uuid::Uuid,
        _approval: Arc<dyn quicksave_noland::retry_control::NativeRetryApproval>,
    ) -> Result<()> {
        anyhow::bail!("Native retry operation authority unavailable")
    }
    #[cfg(unix)]
    fn release_retry_operation(&self, _operation: uuid::Uuid) -> Result<()> {
        anyhow::bail!("Native retry operation drain proof unavailable")
    }
    #[cfg(any(unix, windows))]
    fn original_capture_retryable(&self, _operation: uuid::Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async { anyhow::bail!("Exact native capture status unavailable") })
    }
    #[cfg(unix)]
    fn retry_recovered_ordinary_capture(
        &self,
        _access: ProviderAccess,
        _binding: Value,
        _original: Arc<quicksave_tracking::NativeFrozenWork>,
        _tracking: Arc<dyn ServiceTracking>,
        _guard: PublishGuard,
        _reconcile_missing_catalog: bool,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async { anyhow::bail!("Original ordinary capture recovery unavailable") })
    }
    #[cfg(unix)]
    fn verify_ordinary_retry_commit<'a>(&'a self, _binding: &'a Value) -> NativeFuture<'a, ()> {
        Box::pin(async {
            anyhow::bail!("Original ordinary capture commit verification unavailable")
        })
    }
    #[cfg(windows)]
    fn retry_windows_capture(
        &self,
        _access: ProviderAccess,
        _operation: uuid::Uuid,
        _original: Arc<quicksave_tracking::NativeFrozenWork>,
        _guard: PublishGuard,
        _controller: Arc<dyn quicksave_noland::capture_control::NativeCaptureController>,
    ) -> NativeFuture<'_, Value> {
        Box::pin(async { anyhow::bail!("Original Windows capture recovery unavailable") })
    }
    #[cfg(unix)]
    fn original_unix_completion_ready(&self, _operation: uuid::Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async { Ok(false) })
    }
    /// Authenticate and reattach the already accepted source receipt. This
    /// method may read publication metadata but must not dispatch a worker.
    #[cfg(unix)]
    fn recover_completed_ordinary_capture(
        &self,
        _access: ProviderAccess,
        _binding: Value,
        _original: Arc<quicksave_tracking::NativeFrozenWork>,
        _tracking: Arc<dyn ServiceTracking>,
        _guard: PublishGuard,
    ) -> NativeFuture<'_, ()> {
        Box::pin(async { anyhow::bail!("Ordinary Unix completion recovery unavailable") })
    }
    #[cfg(windows)]
    fn windows_capture_lookup(&self, _operation: uuid::Uuid) -> Result<Option<Value>> {
        Ok(None)
    }
    #[cfg(windows)]
    fn original_windows_completion_ready(&self, _operation: uuid::Uuid) -> NativeFuture<'_, bool> {
        Box::pin(async { Ok(false) })
    }
    /// Completion-only: no scheduling, publication or provider writes. The
    /// returned typed receipt has already passed the Windows COMMITTED barrier.
    #[cfg(windows)]
    fn recover_completed_windows_capture(
        &self,
        _access: ProviderAccess,
        _operation: uuid::Uuid,
        _original: Arc<quicksave_tracking::NativeFrozenWork>,
        _guard: PublishGuard,
    ) -> NativeFuture<'_, Arc<dyn quicksave_tracking::NativeCaptureReceipt>> {
        Box::pin(async { anyhow::bail!("Windows completion recovery unavailable") })
    }
    fn shutdown<'a>(&'a self) -> NativeFuture<'a, ()>;
    /// Once at successful native upload finalization, never on status polling.
    /// Prepared bytes alone do not prove that COMMITTED was durably published.
    fn verify_capture_completion<'a>(
        &'a self,
        _operation_id: &'a str,
        _binding: Value,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async {
            anyhow::bail!("Authenticated native committed-capture verification is unavailable")
        })
    }
    fn rich_catalog_supported(&self) -> bool {
        false
    }
    fn native_capture_supported(&self) -> bool {
        false
    }
    #[cfg(any(unix, windows))]
    fn upload_captured_guarded<'a>(
        &'a self,
        _access: ProviderAccess,
        _selection: Value,
        _guard: PublishGuard,
        _capture: Arc<dyn quicksave_noland::capture_control::NativeCaptureController>,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async { anyhow::bail!("Actual native source capture receipts are unavailable") })
    }
    fn call<'a>(
        &'a self,
        method: &'a str,
        access: Option<ProviderAccess>,
        input: Value,
    ) -> NativeFuture<'a, Value>;
    /// Probe and prepare only the destination bound to this native approval.
    fn prepare_provider_destination<'a>(
        &'a self,
        access: ProviderAccess,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        if access.session["provider"] == "google_drive" {
            return self.create_drive_folder(access, guard);
        }
        Box::pin(async {
            anyhow::bail!(quicksave_noland::ProviderRootCreationFailure::UnsupportedPlatform)
        })
    }

    /// Compatibility for existing injectable Drive engines. The production
    /// adapter implements `prepare_provider_destination` directly.
    fn create_drive_folder<'a>(
        &'a self,
        _access: ProviderAccess,
        _guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async {
            anyhow::bail!(quicksave_noland::ProviderRootCreationFailure::UnsupportedPlatform)
        })
    }
    fn upload_guarded<'a>(
        &'a self,
        access: ProviderAccess,
        selection: Value,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value>;
    /// Replace the trusted callback before an exact native retry. An old
    /// cancelled operation's callback must not authorize a new attempt.
    fn retry_guarded<'a>(
        &'a self,
        operation_id: &'a str,
        guard: PublishGuard,
    ) -> NativeFuture<'a, Value>;
    fn download_guarded<'a>(
        &'a self,
        _access: ProviderAccess,
        _selection: Value,
        _guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async { anyhow::bail!("Authenticated frozen native restore is unavailable") })
    }
    /// Recover retained local outputs/journals only. This does not reconnect a
    /// provider, retry a download, or require cloud credentials.
    fn recover_restore_local<'a>(
        &'a self,
        _selection: Value,
        _guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async { anyhow::bail!("Authenticated local restore recovery is unavailable") })
    }
    fn delete_guarded<'a>(
        &'a self,
        _access: ProviderAccess,
        _selection: Value,
        _guard: PublishGuard,
    ) -> NativeFuture<'a, Value> {
        Box::pin(async { anyhow::bail!("Exact guarded native cloud deletion is unavailable") })
    }
}

/// Private binding to an exact source DB revision for indexed manual capture.
pub struct ManualUploadRevision {
    pub fingerprint: String,
    pub snapshot_identity: String,
}

/// Implementations verify authenticated tracking grants even for manual reads,
/// revalidate native identities, and finalize exact captured generations.
pub trait ServiceTracking: Send + Sync + 'static {
    #[cfg(all(test, target_os = "linux"))]
    fn open_for_explicit_scans(&self) -> Result<quicksave_tracking::StartupAdmission> {
        anyhow::bail!("explicit scan fixture requires native tracking")
    }

    fn call(&self, method: &str, input: &Value) -> Result<Value>;
    /// Hold native Tracker ownership through the durable provider update, then
    /// invalidate affected in-memory autosave entries without saving them again.
    fn disconnect_provider(
        &self,
        _provider: &str,
        commit: Box<dyn FnOnce() -> Result<Value> + '_>,
    ) -> Result<Value> {
        commit()
    }
    fn materialize_with_progress(
        &self,
        input: &Value,
        _progress: &(dyn Fn(quicksave_tracking::BundleMaterializationProgress) + Send + Sync),
    ) -> Result<Value> {
        self.call("materialize_bundles", input)
    }
    fn pin_scope(&self, record: &Value) -> Result<Arc<dyn SourceGuard>>;
    #[cfg(unix)]
    fn release_failed_upload(&self, _work: &str, _generation: u64) -> Result<()> {
        Ok(())
    }
    /// Verify this source's local index for review, independently of other scans.
    /// An exact source DB acknowledgement, when available, selects indexed
    /// capture; otherwise the worker uses the ordinary rooted reconciliation.
    fn review_manual_upload(
        &self,
        _software: &str,
        _provider: &str,
    ) -> Result<Option<ManualUploadRevision>> {
        Ok(None)
    }
    fn check_manual_upload_revision(
        &self,
        software: &str,
        provider: &str,
        expected: &str,
    ) -> Result<()> {
        anyhow::ensure!(
            self.manual_upload_revision(software, provider)?.fingerprint == expected,
            "The acknowledged native source revision changed"
        );
        Ok(())
    }
    /// Exact indexed-mode admission; not required by rooted capture.
    fn manual_upload_revision(
        &self,
        _software: &str,
        _provider: &str,
    ) -> Result<ManualUploadRevision> {
        anyhow::bail!(
            "Native upload readiness is not verified while application indexing is active"
        )
    }
    fn manual_upload_progress(&self) -> Option<u64> {
        None
    }

    fn shutdown(&self) -> Result<()>;
    fn accept_capture_receipt(
        &self,
        _work_id: &str,
        _receipt: Arc<dyn quicksave_tracking::NativeCaptureReceipt>,
    ) -> Result<Value> {
        anyhow::bail!("Native source capture receipt admission is unavailable")
    }
    fn original_work(
        &self,
        _record: &Value,
        _work_id: &str,
        _generation: u64,
    ) -> Result<Arc<quicksave_tracking::NativeFrozenWork>> {
        anyhow::bail!("Original authenticated native frozen work is unavailable")
    }
    fn resume_pending(
        &self,
        _original: Arc<quicksave_tracking::NativeFrozenWork>,
        _receipt: Arc<dyn quicksave_tracking::NativeCaptureReceipt>,
    ) -> Result<Value> {
        anyhow::bail!("Original authenticated native capture reattachment is unavailable")
    }
    fn verify_upload_authority(
        &self,
        software: &str,
        provider: &str,
        automatic: bool,
        work: &Value,
    ) -> Result<()> {
        // Native revocation check, not inventory/capture verification. The real
        // source callback separately verifies its immutable prepared receipt at
        // publication. `work` may contain only frozen small grant envelopes.
        self.call(
            "verify_upload_authority",
            &serde_json::json!({
                "softwareId":software,"providerId":provider,"automatic":automatic,"work":work,
            }),
        )?;
        Ok(())
    }
}

/// Owned native handles live until the real async operation is terminal and its
/// baseline has been durably finalized, not merely until submission returns.
pub trait SourceGuard: Send + Sync + 'static {
    fn verify(&self) -> Result<()>;
}

pub trait ServiceDiscovery: Send + Sync + 'static {
    fn applications(&self) -> Result<Value>;
    fn software_bundles(&self) -> Result<Value> {
        anyhow::bail!("Verified native software bundle planning is unavailable")
    }
    /// Native-only, verified policy handoff. Never supplied by a webview.
    fn software_bundles_approved(&self, _authority: &Value) -> Result<Value> {
        anyhow::bail!("Pinned native discovery policy is unavailable")
    }
    /// Pure native path/rule description for consent, not a content grant.
    fn tracking_scope(&self) -> Result<Value> {
        anyhow::bail!("Native application enrollment scope is unavailable")
    }
}

/// Returns a private native provider-input document containing OAuth credentials.
/// Never pass this result to a webview, log, or generic operation history.
pub trait ServiceOAuth: Send + Sync + 'static {
    fn supports(&self, kind: &str) -> bool;
    fn authorize<'a>(&'a self, input: Value) -> NativeFuture<'a, Value>;
}

pub struct UnavailableOAuth;
impl ServiceOAuth for UnavailableOAuth {
    fn supports(&self, _kind: &str) -> bool {
        false
    }
    fn authorize<'a>(&'a self, _input: Value) -> NativeFuture<'a, Value> {
        Box::pin(async {
            anyhow::bail!("Native OAuth PKCE is not available in this injected environment")
        })
    }
}

pub struct NativeDiscovery {
    scope: quicksave_integrations::bundles::BundleInventoryScope,
    bases: Vec<std::path::PathBuf>,
    isolated: bool,
}
impl NativeDiscovery {
    pub(crate) fn protect_paths(&mut self, paths: &[std::path::PathBuf]) {
        self.scope.protected_roots.extend_from_slice(paths);
    }

    pub fn new(home: &std::path::Path, data: &std::path::Path, isolated: bool) -> Result<Self> {
        use std::path::{Path, PathBuf};
        let mut scope = quicksave_integrations::bundles::BundleInventoryScope {
            home: Some(home.to_path_buf()),
            protected_roots: vec![
                data.to_path_buf(),
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .and_then(Path::parent)
                    .ok_or_else(|| anyhow::anyhow!("Native repository exclusion is unavailable"))?
                    .to_path_buf(),
            ],
            ..Default::default()
        };
        let mut bases = Vec::new();
        if cfg!(target_os = "macos") {
            scope
                .application_directories
                .push(home.join("Applications"));
            if !isolated {
                scope
                    .application_directories
                    .insert(0, PathBuf::from("/Applications"));
            }
            bases.extend(scope.application_directories.iter().cloned());
            for relative in [
                "Library/Application Support",
                "Library/Preferences",
                "Library/Containers",
                "Library/Group Containers",
            ] {
                bases.push(home.join(relative));
            }
            scope
                .steam_roots
                .push(home.join("Library/Application Support/Steam"));
        } else if cfg!(target_os = "linux") {
            let data_home = if isolated {
                home.join(".local/share")
            } else {
                let dirs = quicksave_platform::app_directories()?;
                PathBuf::from(
                    dirs["data"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("Native data base is unavailable"))?,
                )
                .parent()
                .ok_or_else(|| anyhow::anyhow!("Native data base has no parent"))?
                .to_path_buf()
            };
            let config_home = if isolated {
                home.join(".config")
            } else {
                let dirs = quicksave_platform::app_directories()?;
                PathBuf::from(
                    dirs["config"]
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("Native config base is unavailable"))?,
                )
                .parent()
                .ok_or_else(|| anyhow::anyhow!("Native config base has no parent"))?
                .to_path_buf()
            };
            scope
                .desktop_directories
                .push(data_home.join("applications"));
            if !isolated {
                scope.desktop_directories.extend([
                    PathBuf::from("/usr/local/share/applications"),
                    PathBuf::from("/usr/share/applications"),
                    PathBuf::from(quicksave_integrations::bundles::LINUX_SNAP_DESKTOP_DIRECTORY),
                ]);
                bases.extend(scope.desktop_directories.iter().cloned());
                bases.extend([
                    PathBuf::from("/usr/bin"),
                    PathBuf::from("/usr/local/bin"),
                    PathBuf::from("/usr/lib"),
                    PathBuf::from("/usr/local/lib"),
                    PathBuf::from("/opt"),
                ]);
                bases.extend(
                    quicksave_integrations::bundles::LINUX_REVIEWED_LINK_BASES
                        .iter()
                        .chain(quicksave_integrations::bundles::LINUX_REVIEWED_RESOURCE_BASES)
                        .chain(quicksave_integrations::bundles::LINUX_REVIEWED_SNAP_RUNTIME_BASES)
                        .map(PathBuf::from),
                );
            }
            bases.extend([
                data_home.clone(),
                config_home.clone(),
                home.join(".var/app"),
                home.join("Applications"),
                // The reviewed Zed layout needs only its dedicated install
                // base; do not authorize the enclosing ~/.local directory.
                home.join(".local/zed.app"),
            ]);
            scope.xdg_data_home = Some(data_home);
            scope.xdg_config_home = Some(config_home);
            scope.steam_roots.extend(
                quicksave_integrations::bundles::LINUX_STEAM_HOME_BASES
                    .iter()
                    .map(|base| home.join(base)),
            );
            if !isolated {
                scope.steam_roots.push(PathBuf::from(
                    quicksave_integrations::bundles::LINUX_STEAM_SYSTEM_BASE,
                ));
            }
        }
        if cfg!(windows) {
            super::windows_discovery::configure(&mut scope, &mut bases, home, isolated)?;
        }
        // Keep No Land data out of application tracking even when absent.
        scope.protected_roots.push(if cfg!(target_os = "macos") {
            home.join("Library/Application Support/com.noland.connect")
        } else if cfg!(windows) {
            home.join("AppData/Roaming/com.noland.connect")
        } else {
            scope
                .xdg_data_home
                .clone()
                .unwrap_or_else(|| home.join(".local/share"))
                .join("com.noland.connect")
        });
        bases.extend(scope.steam_roots.iter().cloned());
        Ok(Self {
            scope,
            bases,
            isolated,
        })
    }
}
impl ServiceDiscovery for NativeDiscovery {
    fn applications(&self) -> Result<Value> {
        anyhow::ensure!(
            !self.isolated,
            "Live application inventory is disabled in isolated mode"
        );
        quicksave_integrations::discover_applications()
    }
    fn software_bundles(&self) -> Result<Value> {
        anyhow::ensure!(
            !(cfg!(windows) && self.isolated),
            "Live Windows inventory is disabled in isolated mode; inject synthetic discovery"
        );
        let report = quicksave_integrations::discover_software_bundles_in_scope(&self.scope)?;
        let mut scope = self.scope.clone();
        // This method runs only after native inventory consent, whose exact-ID
        // policy allows verified Steam apps, not title/path ownership guesses.
        // An initial metadata pass supplies numeric IDs for the explicit
        // inventory allowlist. Neither pass reads saved-file payloads.
        for app in report["bundlePlans"].as_array().into_iter().flatten() {
            if let Some(id) = app
                .pointer("/sourceIdentity/steam_app_id")
                .and_then(Value::as_u64)
            {
                if let Ok(id) = u32::try_from(id) {
                    scope.inventory_approved_steam_app_ids.insert(id);
                }
            }
        }
        if scope.inventory_approved_steam_app_ids.is_empty() {
            return Ok(report);
        }
        quicksave_integrations::discover_software_bundles_in_scope(&scope)
    }
    fn software_bundles_approved(&self, authority: &Value) -> Result<Value> {
        anyhow::ensure!(
            !(cfg!(windows) && self.isolated),
            "Live Windows inventory is disabled in isolated mode; inject synthetic discovery"
        );
        use quicksave_integrations::bundles::ApprovedDiscoveryBase;
        let proofs = authority["baseDirectories"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Native discovery base capabilities are missing"))?;
        anyhow::ensure!(
            !proofs.is_empty() && proofs.len() <= 32,
            "Native discovery base capability count is invalid"
        );
        let mut caps = Vec::new();
        for proof in proofs {
            let path = std::path::PathBuf::from(
                proof["path"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("Native discovery base path is missing"))?,
            );
            anyhow::ensure!(
                proof["kind"] == "directory",
                "Native discovery needs pinned directory capabilities"
            );
            let identity: quicksave_platform::RootIdentity =
                serde_json::from_value(proof["identity"].clone())?;
            let root = Arc::new(quicksave_platform::SafeRoot::open(&path)?);
            caps.push(ApprovedDiscoveryBase::from_pinned(path, root, identity)?);
        }
        let mut scope = self.scope.clone();
        if cfg!(target_os = "linux") {
            // Snap is optional and older policies do not include its launcher directory.
            let snap =
                std::path::Path::new(quicksave_integrations::bundles::LINUX_SNAP_DESKTOP_DIRECTORY);
            if !caps.iter().any(|base| base.path() == snap) {
                scope.desktop_directories.retain(|path| path != snap);
            }
            // An optional Steam base must have its own consent pin. In
            // particular, don't reopen alias paths through a broader XDG base.
            scope
                .steam_roots
                .retain(|path| caps.iter().any(|base| base.path() == path));
        }
        let exclusions = authority["excludedPaths"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Native discovery exclusions are missing"))?;
        anyhow::ensure!(
            exclusions.len() <= 128,
            "Native discovery exclusions exceeded their bound"
        );
        for excluded in exclusions {
            let path =
                std::path::PathBuf::from(excluded.as_str().ok_or_else(|| {
                    anyhow::anyhow!("Native discovery exclusion path is missing")
                })?);
            anyhow::ensure!(path.is_absolute(), "Native exclusions must be absolute");
            if !scope.protected_roots.contains(&path) {
                scope.protected_roots.push(path);
            }
        }
        let report =
            quicksave_integrations::bundles::discover_software_bundles_with_approved_bases(
                &scope, &caps,
            )?;
        for app in report["bundlePlans"].as_array().into_iter().flatten() {
            if let Some(id) = app
                .pointer("/sourceIdentity/steam_app_id")
                .and_then(Value::as_u64)
            {
                if let Ok(id) = u32::try_from(id) {
                    scope.inventory_approved_steam_app_ids.insert(id);
                }
            }
        }
        if scope.inventory_approved_steam_app_ids.is_empty() {
            return Ok(report);
        }
        quicksave_integrations::bundles::discover_software_bundles_with_approved_bases(
            &scope, &caps,
        )
    }
    fn tracking_scope(&self) -> Result<Value> {
        Ok(serde_json::json!({
            "baseDirectories":self.bases, "excludedPaths":self.scope.protected_roots,
            "installationDirectories": if cfg!(windows) { &self.scope.application_directories } else { &self.bases },
            "summary":"Allow future verified applications only inside these pinned native bases and exact product/container/Steam ownership rules. Installation, save, configuration and runtime roots are indexed without following links. Reviewed Linux package links can suggest exact targets under separately approved bases. Unknown app names never authorize data roots. This does not enable uploads or autosave.",
        }))
    }
}
