// SPDX-License-Identifier: GPL-3.0-only
//! Native-authorized software/provider workspace orchestration.
//!
//! The desktop gateway owns one-use exact approval tickets. This crate must
//! never be exposed as an unprotected IPC dispatcher. There is no JSON
//! `"approved": true` escape hatch. Original QuickSave code; no copied engine
//! formats, cryptography, remote provisioning or No Land state migration.
#![deny(unsafe_code)]

mod batch;
mod batch_adapter;
mod boundary;
#[cfg(any(unix, windows))]
mod capture;
mod catalog;
mod enrollment;
pub mod interfaces;
mod native;
mod native_plans;
mod oauth;
mod observation;
pub mod operations;
#[cfg(any(unix, windows))]
mod ordinary_retry;
mod provider_control;
#[cfg(unix)]
mod retry_authority;
mod root_guard;
#[cfg(unix)]
mod unix_completion;
mod upload_trace;
#[cfg(windows)]
mod windows_retry;
mod workspace_restore;
// The only unsafe boundary is the bounded, allocation-owned Known Folder FFI.
#[allow(unsafe_code)]
mod windows_discovery;
pub use oauth::open_oauth_browser;
#[doc(hidden)]
pub use upload_trace::UploadTrace;

use anyhow::{anyhow, bail, ensure, Context, Result};
use boundary as dto;
use interfaces::{
    Enqueue, PublishGuard, ServiceDiscovery, ServiceEngine, ServiceOAuth, ServiceStore,
    ServiceTracking, SourceGuard, UnavailableOAuth,
};
use quicksave_noland::NativeUploadFailure;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};
use upload_trace::{NativeCancelCause, StatusOutage};
use uuid::Uuid;

fn faststore_available() -> bool {
    cfg!(all(debug_assertions, feature = "faststore-staging")) && quicksave_faststore::available()
}

fn faststore_profile(snapshot: &Value) -> Result<Value> {
    let mut active = snapshot["providers"]
        .as_array()
        .context("Missing providers")?
        .iter()
        .filter(|p| p["kind"] == "faststore" && p["status"] != "disconnected");
    let profile = active
        .next()
        .map(|p| dto::copy_fields(p, &["id", "authorityRevision"]))
        .unwrap_or(Value::Null);
    ensure!(active.next().is_none(), "Ambiguous FastStore account");
    Ok(profile)
}

const AUTOSAVE_QUEUE: usize = 16;
const PREVIEW_LIMIT: usize = 32;
const PREVIEW_LIFETIME: Duration = Duration::from_secs(10 * 60);

#[derive(Default)]
struct Lifetime {
    outstanding: AtomicUsize,
    active: AtomicUsize,
    queued: AtomicUsize,
    queued_bytes: AtomicUsize,
    admitted: AtomicBool,
    stopping: AtomicBool,
    finalization_blocked: AtomicBool,
    changed: tokio::sync::Notify,
    shutdown_complete: AtomicBool,
}

struct Active {
    lifetime: Arc<Lifetime>,
    admitted: bool,
}
impl Active {
    fn acquire(lifetime: &Arc<Lifetime>, admitted: bool) -> Result<Self> {
        ensure!(
            !lifetime.stopping.load(Ordering::SeqCst),
            "The workspace is shutting down"
        );
        ensure!(
            !lifetime.finalization_blocked.load(Ordering::Acquire),
            "A native operation needs durable finalization; keep QuickSave open"
        );
        if admitted {
            ensure!(
                lifetime
                    .admitted
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok(),
                "A storage operation is already active; retry after it completes"
            );
        }
        lifetime.outstanding.fetch_add(1, Ordering::SeqCst);
        lifetime.active.fetch_add(1, Ordering::SeqCst);
        let guard = Self {
            lifetime: lifetime.clone(),
            admitted,
        };
        ensure!(
            !lifetime.stopping.load(Ordering::SeqCst),
            "The workspace is shutting down"
        );
        Ok(guard)
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        if self.admitted {
            self.lifetime.admitted.store(false, Ordering::Release);
        }
        self.lifetime.active.fetch_sub(1, Ordering::SeqCst);
        self.lifetime.outstanding.fetch_sub(1, Ordering::SeqCst);
        self.lifetime.changed.notify_waiters();
    }
}

struct OperationGuard {
    active: Active,
    finalized: bool,
}
impl Drop for OperationGuard {
    fn drop(&mut self) {
        // Panic/abort after the task starts is an unknown finalization state.
        if !self.finalized {
            self.active
                .lifetime
                .finalization_blocked
                .store(true, Ordering::Release);
        }
    }
}

#[derive(Clone)]
struct RetryPlan {
    action: String,
    params: Value,
    captured: Option<Value>,
    scope: String,
}

struct ManualUploadApproval {
    source_scope: String,
    revision: Option<String>,
}

struct Operation {
    activity: Value,
    native_id: Option<String>,
    cancelled: bool,
    retry: Option<RetryPlan>,
}

#[derive(Clone)]
struct Preview {
    provider_id: String,
    provider_scope: String,
    summary: Value,
    created: Instant,
}

#[derive(Clone)]
struct RestorePreview {
    params: Value,
    summary: Value,
    created: Instant,
}

struct PublicationPayload {
    params: Value,
    scope: String,
    work: Value,
    pin: Arc<dyn SourceGuard>,
}
struct PublicationLease {
    payload: Arc<Mutex<Option<Arc<PublicationPayload>>>>,
}
impl Drop for PublicationLease {
    fn drop(&mut self) {
        // The native engine may retain its callback for a later exact retry.
        // Release large work evidence and pinned handles after this attempt;
        // retry must install a fresh authenticated callback, never reuse it.
        if let Ok(mut payload) = self.payload.lock() {
            payload.take();
        }
    }
}

enum QueueItem {
    Work(Value, usize),
    Barrier(oneshot::Sender<()>),
}

struct Queue {
    sender: mpsc::Sender<QueueItem>,
    receiver: mpsc::Receiver<QueueItem>,
    lifetime: Arc<Lifetime>,
}
impl Queue {
    fn new() -> Self {
        let (sender, receiver) = mpsc::channel(AUTOSAVE_QUEUE);
        Self {
            sender,
            receiver,
            lifetime: Arc::new(Lifetime::default()),
        }
    }
    fn enqueue(&self) -> Enqueue {
        enqueue(self.sender.clone(), self.lifetime.clone())
    }
}

fn enqueue(sender: mpsc::Sender<QueueItem>, lifetime: Arc<Lifetime>) -> Enqueue {
    Arc::new(move |request| {
        // This callback executes on the watcher worker. Never call the engine,
        // store or tracker here, and never block waiting for queue capacity.
        let bytes = dto::bounded_size(&request, dto::MAX_WORK_BYTES)?;
        ensure!(
            !lifetime.stopping.load(Ordering::SeqCst),
            "The autosave worker is stopping"
        );
        let mut current = lifetime.queued_bytes.load(Ordering::SeqCst);
        // A watcher callback never waits for queue capacity. Contention and
        // budget exhaustion both retain the caller's reconciliation obligation.
        let mut reserved = false;
        for _ in 0..64 {
            let next = current.checked_add(bytes).filter(|total| *total <= dto::MAX_WORK_BYTES)
                .ok_or_else(|| anyhow!("The bounded autosave queue byte budget is busy; reconciliation remains pending"))?;
            match lifetime.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    reserved = true;
                    break;
                }
                Err(observed) => current = observed,
            }
        }
        ensure!(
            reserved,
            "The bounded autosave queue byte budget is busy; reconciliation remains pending"
        );
        lifetime.outstanding.fetch_add(1, Ordering::SeqCst);
        lifetime.queued.fetch_add(1, Ordering::SeqCst);
        if lifetime.stopping.load(Ordering::SeqCst) {
            lifetime.queued.fetch_sub(1, Ordering::SeqCst);
            lifetime.outstanding.fetch_sub(1, Ordering::SeqCst);
            lifetime.queued_bytes.fetch_sub(bytes, Ordering::SeqCst);
            bail!("The autosave worker is stopping");
        }
        match sender.try_send(QueueItem::Work(request, bytes)) {
            Ok(()) => Ok(()),
            Err(_) => {
                lifetime.queued.fetch_sub(1, Ordering::SeqCst);
                lifetime.outstanding.fetch_sub(1, Ordering::SeqCst);
                lifetime.queued_bytes.fetch_sub(bytes, Ordering::SeqCst);
                bail!("The bounded autosave queue is busy; reconciliation remains pending")
            }
        }
    })
}

#[derive(Clone)]
struct CheckedProviderHealth {
    scope: String,
    issue: Option<&'static str>,
}

type ProviderHealthGate = tokio::sync::Mutex<()>;

pub struct WorkspaceService {
    store: Arc<dyn ServiceStore>,
    engine: Arc<dyn ServiceEngine>,
    tracking: Arc<dyn ServiceTracking>,
    discovery: Arc<dyn ServiceDiscovery>,
    oauth: Arc<dyn ServiceOAuth>,
    lifetime: Arc<Lifetime>,
    queue_sender: mpsc::Sender<QueueItem>,
    queue_stop: Mutex<Option<oneshot::Sender<()>>>,
    queue_worker: Mutex<Option<JoinHandle<()>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    #[cfg(test)]
    test_upload_trace: Mutex<Option<UploadTrace>>,
    operations: Mutex<BTreeMap<String, Operation>>,
    #[cfg(unix)]
    retry_authorities: retry_authority::Registry,
    #[cfg(any(unix, windows))]
    ordinary_retry: std::sync::OnceLock<Arc<ordinary_retry::Store>>,
    deletion_preview: Mutex<Option<Preview>>,
    restore_previews: Mutex<BTreeMap<String, RestorePreview>>,
    app_tracking: Mutex<Value>,
    tracking_authorization_issues: Mutex<Vec<Value>>,
    history_initialization_failed: AtomicBool,
    provider_health: Mutex<BTreeMap<String, CheckedProviderHealth>>,
    provider_health_gates: Mutex<BTreeMap<String, Weak<ProviderHealthGate>>>,
    saved_provider_check: tokio::sync::OnceCell<bool>,
    provider_setup_gate: tokio::sync::Mutex<()>,
    catalog: catalog::CatalogCache,
    batch: tokio::sync::OnceCell<Arc<batch::NativeBatchRuntime>>,
    weak: Weak<Self>,
}

#[derive(Debug)]
pub struct IsolatedProviderConnection;

impl std::fmt::Display for IsolatedProviderConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cloud connections are disabled in this inspection window. Open QuickSave normally to connect storage.")
    }
}

impl std::error::Error for IsolatedProviderConnection {}

impl WorkspaceService {
    /// Opens only QuickSave's private state/engine directories. The native
    /// credential vault is lazy; empty/new workspaces do not read it.
    pub async fn open(data_dir: &Path, home: &Path) -> Result<Arc<Self>> {
        native::open(data_dir, home, false).await
    }

    /// Development fixture boundary: no real credential vault or No Land finder
    /// locations. Not an IPC option and never selected from browser parameters.
    pub async fn open_isolated(data_dir: &Path, home: &Path) -> Result<Arc<Self>> {
        native::open(data_dir, home, true).await
    }

    /// Explicit synthetic vault injection shared with an isolated native host.
    /// Never used by production open; does not access the operating-system vault.
    pub async fn open_isolated_with_vault(
        data_dir: &Path,
        home: &Path,
        vault: Arc<dyn quicksave_state::CredentialVault>,
    ) -> Result<Arc<Self>> {
        native::open_with_vault(data_dir, home, true, Some(vault), None).await
    }

    /// Local Linux debug launch with real, consent-gated application metadata
    /// discovery but an isolated workspace, imports and memory-only vault.
    /// This native entry point is deliberately unavailable to release builds and IPC.
    #[cfg(all(target_os = "linux", debug_assertions))]
    pub async fn open_host_discovery_preview(
        data_dir: &Path,
        temporary_home: &Path,
        vault: quicksave_state::MemoryVault,
    ) -> Result<Arc<Self>> {
        let temporary = std::env::temp_dir().canonicalize()?;
        let data_dir = data_dir.canonicalize()?;
        let temporary_home = temporary_home.canonicalize()?;
        ensure!(
            data_dir != temporary
                && temporary_home != temporary
                && data_dir.starts_with(&temporary)
                && temporary_home.starts_with(&temporary),
            "Host discovery preview requires a temporary QuickSave workspace"
        );
        native::open_with_vault(
            &data_dir,
            &temporary_home,
            true,
            Some(Arc::new(vault)),
            Some(quicksave_platform::home_directory()?),
        )
        .await
    }

    /// Isolated integration constructor. These injected implementations are the
    /// only implementations used by this crate's tests.
    pub fn with_components(
        store: Arc<dyn ServiceStore>,
        engine: Arc<dyn ServiceEngine>,
        tracking: Arc<dyn ServiceTracking>,
        discovery: Arc<dyn ServiceDiscovery>,
    ) -> Result<Arc<Self>> {
        Self::assemble(
            store,
            engine,
            tracking,
            discovery,
            Arc::new(UnavailableOAuth),
            Queue::new(),
        )
    }

    pub fn with_oauth_components(
        store: Arc<dyn ServiceStore>,
        engine: Arc<dyn ServiceEngine>,
        tracking: Arc<dyn ServiceTracking>,
        discovery: Arc<dyn ServiceDiscovery>,
        oauth: Arc<dyn ServiceOAuth>,
    ) -> Result<Arc<Self>> {
        Self::assemble(store, engine, tracking, discovery, oauth, Queue::new())
    }

    fn assemble(
        store: Arc<dyn ServiceStore>,
        engine: Arc<dyn ServiceEngine>,
        tracking: Arc<dyn ServiceTracking>,
        discovery: Arc<dyn ServiceDiscovery>,
        oauth: Arc<dyn ServiceOAuth>,
        queue: Queue,
    ) -> Result<Arc<Self>> {
        tokio::runtime::Handle::try_current()
            .map_err(|_| anyhow!("A native asynchronous runtime is required"))?;
        let (stop, stop_rx) = oneshot::channel();
        let Queue {
            sender,
            receiver,
            lifetime,
        } = queue;
        let service = Arc::new_cyclic(|weak| Self {
            store,
            engine,
            tracking,
            discovery,
            oauth,
            lifetime,
            queue_sender: sender,
            queue_stop: Mutex::new(Some(stop)),
            queue_worker: Mutex::new(None),
            tasks: Mutex::new(Vec::new()),
            #[cfg(test)]
            test_upload_trace: Mutex::new(None),
            operations: Mutex::new(BTreeMap::new()),
            #[cfg(unix)]
            retry_authorities: retry_authority::Registry::default(),
            #[cfg(any(unix, windows))]
            ordinary_retry: std::sync::OnceLock::new(),
            deletion_preview: Mutex::new(None),
            restore_previews: Mutex::new(BTreeMap::new()),
            tracking_authorization_issues: Mutex::new(Vec::new()),
            history_initialization_failed: AtomicBool::new(false),
            app_tracking: Mutex::new(
                json!({"enabled":false,"state":"disabled","scanning":false,"canRefresh":false,"diagnostics":[]}),
            ),
            provider_health: Mutex::new(BTreeMap::new()),
            provider_health_gates: Mutex::new(BTreeMap::new()),
            saved_provider_check: tokio::sync::OnceCell::new(),
            provider_setup_gate: tokio::sync::Mutex::new(()),
            catalog: catalog::CatalogCache::new(),
            batch: tokio::sync::OnceCell::new(),
            weak: weak.clone(),
        });
        let weak = Arc::downgrade(&service);
        let worker = tokio::spawn(Self::autosave_worker(weak, receiver, stop_rx));
        *service
            .queue_worker
            .lock()
            .map_err(|_| anyhow!("Workspace worker lock failed"))? = Some(worker);
        Ok(service)
    }

    pub fn autosave_enqueue(&self) -> Enqueue {
        enqueue(self.queue_sender.clone(), self.lifetime.clone())
    }

    /// GUI-close safe: atomics only, no filesystem/vault/network work, no mutex.
    pub fn shutdown_blocked(&self) -> bool {
        self.lifetime.outstanding.load(Ordering::SeqCst) != 0
            || self.lifetime.finalization_blocked.load(Ordering::Acquire)
    }

    pub async fn shutdown(&self) -> Result<()> {
        if self.lifetime.shutdown_complete.load(Ordering::Acquire) {
            return Ok(());
        }
        self.lifetime.stopping.store(true, Ordering::SeqCst);
        if self.shutdown_blocked() {
            self.lifetime.stopping.store(false, Ordering::SeqCst);
            bail!("Native work or durable finalization is still active; keep QuickSave open");
        }
        // Drain/recheck the queue handoff before stopping the tracker, because
        // a rejected queued work item still needs its durable failure release.
        let (ack, received) = oneshot::channel();
        self.queue_sender
            .send(QueueItem::Barrier(ack))
            .await
            .map_err(|_| anyhow!("The autosave shutdown barrier is unavailable"))?;
        received
            .await
            .map_err(|_| anyhow!("The autosave shutdown barrier failed"))?;
        if self.shutdown_blocked() {
            self.lifetime.stopping.store(false, Ordering::SeqCst);
            bail!("Autosave work raced shutdown; keep QuickSave open and retry after finalization");
        }
        let result = self.join_workers().await;
        if result.is_err() {
            self.lifetime
                .finalization_blocked
                .store(true, Ordering::Release);
        } else {
            self.lifetime
                .shutdown_complete
                .store(true, Ordering::Release);
        }
        result
    }

    async fn join_workers(&self) -> Result<()> {
        let tracking = self.tracking.clone();
        tokio::task::spawn_blocking(move || tracking.shutdown())
            .await
            .map_err(|_| anyhow!("The tracking worker could not be joined"))?
            .map_err(|_| anyhow!("The tracking worker could not shut down safely"))?;
        if let Some(stop) = self
            .queue_stop
            .lock()
            .map_err(|_| anyhow!("Workspace worker lock failed"))?
            .take()
        {
            let _ = stop.send(());
        }
        let worker = self
            .queue_worker
            .lock()
            .map_err(|_| anyhow!("Workspace worker lock failed"))?
            .take();
        if let Some(worker) = worker {
            worker
                .await
                .map_err(|_| anyhow!("The autosave worker could not be joined"))?;
        }
        let tasks = std::mem::take(
            &mut *self
                .tasks
                .lock()
                .map_err(|_| anyhow!("Workspace task lock failed"))?,
        );
        for task in tasks {
            task.await
                .map_err(|_| anyhow!("A native operation worker could not be joined"))?;
        }
        self.engine.shutdown().await.map_err(|_| {
            anyhow!("Native storage owners or credential finalization are not drained")
        })?;
        Ok(())
    }

    fn snapshot(&self) -> Result<Value> {
        let snapshot = self
            .store
            .snapshot()
            .map_err(|_| anyhow!("QuickSave state could not be read safely"))?;
        dto::bounded(&snapshot, 32 * 1024 * 1024)?;
        ensure!(
            snapshot["providers"].is_array() && snapshot["software"].is_array(),
            "QuickSave state is unavailable"
        );
        Ok(snapshot)
    }

    async fn engine_call(
        &self,
        method: &str,
        access: Option<quicksave_state::ProviderAccess>,
        input: Value,
    ) -> Result<Value> {
        let output = self
            .engine
            .call(method, access, input)
            .await
            .map_err(|error| {
                // Pass only the enum value through. Even its error context may
                // be sensitive and must not reach an IPC error or a log.
                if let Some(failure) = error
                    .downcast_ref::<quicksave_noland::ProviderProbeFailure>()
                    .filter(|_| method == "health_check")
                {
                    return anyhow!(*failure);
                }
                anyhow!(dto::engine_error(&error))
            })?;
        dto::bounded(
            &output,
            if method == "catalog" {
                catalog::MAX_CATALOG_DOCUMENT_BYTES
            } else {
                dto::MAX_OUTPUT_BYTES
            },
        )?;
        Ok(output)
    }

    async fn tracking_call(&self, method: &str, input: Value) -> Result<Value> {
        let tracking = self.tracking.clone();
        #[cfg(unix)]
        let change = if matches!(
            method,
            "approve_software"
                | "add_files"
                | "set_provider"
                | "configure_autosave"
                | "disable_app_tracking"
        ) {
            Some(
                self.retry_authorities
                    .changing(input["softwareId"].as_str(), None)?,
            )
        } else {
            None
        };
        let method = method.to_owned();
        tokio::task::spawn_blocking(move || {
            #[cfg(unix)]
            let _change = change;
            tracking.call(&method, &input)
        })
        .await
        .map_err(|_| anyhow!("The native tracking worker failed"))?
        .map_err(|error| {
            if let Some(failure) =
                error.downcast_ref::<quicksave_tracking::UploadPreparationFailure>()
            {
                return anyhow!(*failure);
            }
            anyhow!(
                "Native source identity, signed authority or reconciliation could not be verified"
            )
        })
    }

    async fn access(
        &self,
        provider_id: &str,
        operation_id: &str,
        write: bool,
    ) -> Result<quicksave_state::ProviderAccess> {
        let managed_write = write && provider_id.starts_with("faststore-");
        if managed_write {
            ensure!(
                Uuid::parse_str(operation_id).is_ok_and(|id| !id.is_nil())
                    && faststore_available() && self.store.allows_live_provider_connections()
                    && self.store.provider_writable(provider_id)?,
                quicksave_noland::ProviderProbeFailure::FastStoreTransferUnavailable
            );
        }
        let store = self.store.clone();
        let id = provider_id.to_owned();
        let op = operation_id.to_owned();
        let access = tokio::task::spawn_blocking(move || {
            if write && !managed_write {
                store.provider_access(&id, &op)
            } else {
                store.provider_read_access(&id, &op)
            }
        })
        .await
        .map_err(|_| anyhow!("The native credential worker failed"))?
        .map_err(|error| {
            provider_control::grant_failure(&error)
                .map(anyhow::Error::new)
                .unwrap_or_else(|| anyhow!("Native provider access is unavailable"))
        })?;
        ensure!(
            access.provider_id == provider_id,
            "Native provider access scope mismatch"
        );
        ensure!(!write || !access.read_only, "This imported provider is read-only; explicitly enable uploads with native consent first");
        if managed_write {
            ensure!(access.managed.as_ref().is_some_and(|managed|
                managed.binding().conditional_execution(provider_id) && managed.binding().capabilities.cleanup),
                quicksave_noland::ProviderProbeFailure::FastStoreTransferUnavailable);
        }
        Ok(access)
    }

    // Completion verifies a previously published capture. Tracker still requires
    // a write-capable profile, but the remote grant need only authorize reads.
    #[cfg(any(unix, windows))]
    async fn completion_access(
        &self,
        provider: &str,
        operation: &str,
    ) -> Result<quicksave_state::ProviderAccess> {
        let access = self.access(provider, operation, false).await?;
        ensure!(
            !access.read_only,
            "Completion requires the original write authority"
        );
        Ok(access)
    }

    fn strong(&self) -> Result<Arc<Self>> {
        self.weak
            .upgrade()
            .ok_or_else(|| anyhow!("The workspace has shut down"))
    }

    fn batch_runtime(&self) -> Result<Arc<batch::NativeBatchRuntime>> {
        self.batch.get().cloned().ok_or_else(|| {
            anyhow!("Authenticated native all-app operations are unavailable in this workspace")
        })
    }

    pub async fn query(&self, name: &str, params: Value) -> Result<Value> {
        dto::bounded(&params, dto::MAX_INPUT_BYTES)?;
        ensure!(params.is_object(), "Query parameters must be an object");
        match name {
            "dashboard" => self.dashboard().await,
            "resume_saved_connections" => {
                ensure!(
                    params.as_object().is_some_and(|value| value.is_empty()),
                    "Saved connection verification does not accept authority or options"
                );
                Ok(json!({"checked":self.resume_saved_connections().await?}))
            }
            "provider_types" => {
                let types = self.store.provider_types();
                dto::bounded(&types, dto::MAX_OUTPUT_BYTES)?;
                Ok(types)
            }
            "software" => Ok(json!({"software": self.software().await?})),
            "app_tracking" => self.app_tracking_status(),
            "batch_status" => self.batch_runtime()?.batch_status(&params).await,
            "software_files" => {
                let id = dto::id(&params, "softwareId")?.to_owned();
                let limit = dto::limit(&params)?;
                let snapshot = self.snapshot()?;
                let record = dto::software_record(&snapshot, &id)?;
                ensure!(
                    record["tracked"] == true,
                    "Discovered software has no approved filesystem authority"
                );
                let _active = Active::acquire(&self.lifetime, false)?;
                let scope = dto::fingerprint(
                    &json!({"softwareId":id,"roots":native::authority_roots(record)?,"trackingGrant":record.get("trackingGrant")}),
                )?;
                let cursor = scoped_cursor(params.get("cursor"), &scope)?;
                let mut listing = dto::files(
                    &self
                        .tracking_call(
                            "file_listing",
                            json!({"softwareId":id,"cursor":cursor,"limit":limit}),
                        )
                        .await?,
                    limit,
                )?;
                wrap_cursor(&mut listing, &scope)?;
                Ok(listing)
            }
            "bundles" => self.bundles(params).await,
            "catalog_apps" => self.catalog_page(params, catalog::CatalogView::Apps).await,
            "history" => {
                self.catalog_page(params, catalog::CatalogView::History)
                    .await
            }
            "pending_deletions" => {
                self.catalog_page(params, catalog::CatalogView::PendingDeletions)
                    .await
            }
            "deletion_targets" => {
                self.catalog_page(params, catalog::CatalogView::DeletionTargets)
                    .await
            }
            "bundle_files" => {
                let provider = dto::id(&params, "providerId")?.to_owned();
                let bundle = dto::id(&params, "bundleId")?.to_owned();
                let app = dto::id(&params, "appId")?.to_owned();
                let limit = dto::limit(&params)?;
                let binding =
                    provider_health_scope(dto::provider_record(&self.snapshot()?, &provider)?)?;
                let scope = dto::fingerprint(
                    &json!({"providerId":provider,"binding":binding,"bundleId":bundle,"appId":app}),
                )?;
                let cursor = scoped_cursor(params.get("cursor"), &scope)?;
                let _active = Active::acquire(&self.lifetime, false)?;
                let access = self
                    .access(&provider, &Uuid::new_v4().to_string(), false)
                    .await?;
                let raw = self
                    .engine_call(
                        "files",
                        Some(access),
                        json!({"bundleId":bundle,"appId":app,"cursor":cursor,"limit":limit}),
                    )
                    .await?;
                ensure!(
                    provider_health_scope(dto::provider_record(&self.snapshot()?, &provider)?)?
                        == binding,
                    "Provider changed while browsing files; refresh"
                );
                let mut files = dto::files(&raw, limit)?;
                wrap_cursor(&mut files, &scope)?;
                Ok(files)
            }
            "activity" => Ok(json!({"activity":self.activities().await?})),
            "operation" => {
                ensure!(
                    params.as_object().is_some_and(|fields| fields.len() == 1),
                    "Operation status accepts only an exact operation ID"
                );
                self.operation(dto::id(&params, "operationId")?).await
            }
            _ => bail!("This workspace query is not supported"),
        }
    }

    async fn software(&self) -> Result<Vec<Value>> {
        let tracked = self.tracking_call("software", json!({})).await?;
        let records = tracked
            .as_array()
            .or_else(|| tracked.get("software").and_then(Value::as_array))
            .ok_or_else(|| anyhow!("Tracked software is unavailable"))?;
        ensure!(
            records.len() <= 4096,
            "Tracked software exceeds the bounded limit"
        );
        let pending = records.iter().filter(|record|record["authorizationPending"] == true)
            .take(128).map(|record|json!({
                "appId":record["appId"],"name":record["name"],
                "code":"tracking_authorization_unavailable",
                "message":"This stored application's authorization is temporarily unavailable. Its approvals and history are retained; it is not counted as a verified bundle or Saved.",
            })).collect::<Vec<_>>();
        *self
            .tracking_authorization_issues
            .lock()
            .map_err(|_| anyhow!("Tracking diagnostic lock failed"))? = pending;
        let output = records
            .iter()
            .filter(|record| record["tracked"] == true || record["verificationPending"] == true)
            .map(dto::software)
            .collect::<Result<Vec<_>>>()?;
        // Discovery is an input to native identity/root reconciliation, not a
        // producer of placeholder software or bundles. Only actual tracker
        // records belong here; discovery diagnostics have a separate endpoint.
        Ok(output)
    }

    async fn dashboard(&self) -> Result<Value> {
        let software = self.software().await?;
        let (activity, activity_unavailable) = match self.activities().await {
            Ok(activity) => (activity, false),
            Err(_) => (Vec::new(), true),
        };
        // Connect publishes its terminal Activity after writing provider health.
        // Read profiles after Activity so a completed connect cannot be paired
        // with the pre-verification snapshot taken before the inventory read.
        let snapshot = self.snapshot()?;
        let health = self
            .provider_health
            .lock()
            .map_err(|_| anyhow!("Provider health lock failed"))?
            .clone();
        let providers = snapshot["providers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|provider| {
                let checked = provider["id"]
                    .as_str()
                    .and_then(|id| health.get(id))
                    .filter(|entry| {
                        provider_health_scope(provider).is_ok_and(|scope| scope == entry.scope)
                    });
                let verified = checked.is_some_and(|entry| entry.issue.is_none());
                let mut dto = dto::provider(provider, verified)?;
                #[cfg(all(target_os = "macos", debug_assertions, feature = "faststore-staging"))]
                if provider["kind"] == "faststore"
                    && verified
                    && provider["status"] == "connected"
                    && self.store.allows_live_provider_connections()
                    && quicksave_faststore::execution_available(dto::id(provider, "id")?)
                {
                    dto["managedExecution"] = json!(true);
                }
                if provider["kind"] == "faststore"
                    && provider["status"] != "disconnected"
                    && !(faststore_available() && self.store.allows_live_provider_connections())
                {
                    dto["status"] = json!("error");
                    dto["error"] = json!("FastStore requires the staging desktop build.");
                    return Ok(dto);
                }
                #[cfg(all(target_os = "macos", feature = "faststore-staging", debug_assertions))]
                if provider["kind"] == "faststore"
                    && provider["readOnly"] == true
                    && provider["status"] != "disconnected"
                    && provider["repositoryKeyRef"]
                        == format!("repository.managed.{}", dto::id(provider, "id")?)
                {
                    dto["managedKeySetup"] = json!(!verified);
                }
                // A previously verified connection may be selected before this
                // process has probed it. Actual use still checks native access.
                if provider["status"] == "connected" && checked.is_none() {
                    dto["verifyOnUse"] = json!(true);
                }
                if provider["status"] != "disconnected" {
                    if let Some(issue) = checked.and_then(|entry| entry.issue) {
                        dto["status"] = json!("error");
                        dto["error"] = json!(issue);
                        if issue
                            == quicksave_noland::ProviderProbeFailure::MissingCatalogHead.message()
                        {
                            dto["repositoryRecoveryRequired"] = json!(true);
                        }
                    }
                }
                Ok(dto)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({
            "summary":{
                "needsBackup":software.iter().filter(|s| s["tracked"] == true && (s["dirty"] == true || s["status"] == "needs_backup")).count(),
                "autosaveEnabled":software.iter().filter(|s| s["autosave"] == true).count(),
                "connectedProviders":providers.iter().filter(|p| p["status"] == "connected" || p["verifyOnUse"] == true).count(),
            },
            "providers":providers,"software":software,"activity":activity,
            "cloudConnectionsDisabled":!self.store.allows_live_provider_connections(),
            "activityUnavailable":activity_unavailable,
            "activityIssue":if activity_unavailable {
                Some("History could not be authenticated or loaded. Existing work is retained; local tracking is independent. No completion or cancellation is inferred.")
            } else {None::<&str>},
        }))
    }

    async fn bundles(&self, params: Value) -> Result<Value> {
        if self.engine.rich_catalog_supported() {
            return self
                .catalog_page(params, catalog::CatalogView::Bundles)
                .await;
        }
        let provider = dto::id(&params, "providerId")?.to_owned();
        dto::provider_record(&self.snapshot()?, &provider)?;
        let limit = dto::limit(&params)?;
        let scope = dto::fingerprint(&json!({"providerId":provider,"kind":"catalog"}))?;
        let cursor = scoped_cursor(params.get("cursor"), &scope)?;
        let offset = cursor
            .as_deref()
            .unwrap_or("0")
            .parse::<usize>()
            .map_err(|_| anyhow!("Catalog cursor is invalid"))?;
        let _active = Active::acquire(&self.lifetime, false)?;
        let access = self
            .access(&provider, &Uuid::new_v4().to_string(), false)
            .await?;
        let catalog = self.engine_call("catalog", Some(access), json!({})).await?;
        let bundles = catalog["bundles"]
            .as_array()
            .ok_or_else(|| anyhow!("Native catalog is unavailable"))?;
        ensure!(
            bundles.len() <= 4096 && offset <= bundles.len(),
            "Catalog exceeds its bounded scope or cursor is stale"
        );
        let end = offset.saturating_add(limit).min(bundles.len());
        let entries = bundles[offset..end]
            .iter()
            .map(|bundle| dto::bundle(bundle, &provider))
            .collect::<Result<Vec<_>>>()?;
        let mut output = json!({"bundles":entries});
        if end < bundles.len() {
            output["nextCursor"] = json!(format!("{scope}:{end}"));
        }
        Ok(output)
    }

    async fn catalog_page(&self, params: Value, view: catalog::CatalogView) -> Result<Value> {
        ensure!(
            self.engine.rich_catalog_supported(),
            "Revision-bound native catalog history is unavailable"
        );
        let provider = dto::id(&params, "providerId")?.to_owned();
        let snapshot = self.snapshot()?;
        let profile = dto::provider_record(&snapshot, &provider)?;
        let app = params
            .get("appId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        ensure!(
            view != catalog::CatalogView::History || app.is_some(),
            "Application history needs an exact original application identity"
        );
        let mode = params
            .get("mode")
            .and_then(Value::as_str)
            .map(|value| match value {
                "complete_application" => Ok(catalog::CatalogMode::CompleteApplication),
                "personal_state" => Ok(catalog::CatalogMode::PersonalState),
                "custom" => Ok(catalog::CatalogMode::Custom),
                _ => bail!("Unknown native catalog backup mode"),
            })
            .transpose()?;
        let plan_id = params
            .get("planId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let binding = provider_health_scope(profile)?;
        let scope = dto::fingerprint(&json!({"provider":binding,
            "view":view,"appId":app,"mode":mode,"planId":plan_id}))?;
        let cursor = scoped_cursor(params.get("cursor"), &scope)?;
        if cursor.is_none() {
            let _active = Active::acquire(&self.lifetime, false)?;
            let requested = Instant::now();
            let gate = self.provider_health_gate(&provider)?;
            let _refresh = gate.lock().await;
            let generation = self.catalog.generation();
            // Recheck native access even when navigating an existing display
            // revision. A cursorless request without a revision is a refresh.
            let access = self
                .access(&provider, &Uuid::new_v4().to_string(), false)
                .await?;
            if !self
                .catalog
                .reusable(&provider, &binding, params["revision"].as_str(), requested)
            {
                let raw = self.engine_call("catalog", Some(access), json!({})).await?;
                self.catalog
                    .replace_scoped(&provider, raw, binding.clone(), generation)?;
            }
        }
        ensure!(
            provider_health_scope(dto::provider_record(&self.snapshot()?, &provider)?)? == binding,
            "Provider changed while browsing backups; refresh"
        );
        let mut page = self.catalog.page_scoped(
            &provider,
            catalog::CatalogQuery {
                view,
                app_id: app,
                mode,
                plan_id,
                cursor,
                limit: dto::limit(&params)?.min(100),
            },
            &binding,
        )?;
        wrap_cursor(&mut page, &scope)?;
        Ok(page)
    }

    /// Deterministic native-dialog context. Never opens newly selected paths,
    /// reads an import source, or obtains provider/vault credentials.
    pub async fn approval_scope(&self, action: &str, params: &Value) -> Result<Value> {
        self.approval_details(action, params)
            .await
            .map(|(scope, _)| scope)
    }

    fn inventory_scanning(&self) -> Result<bool> {
        Ok(self
            .app_tracking
            .lock()
            .map_err(|_| anyhow!("Application tracking status lock failed"))?["scanning"]
            == true)
    }

    async fn review_manual_upload(
        &self,
        params: &Value,
    ) -> Result<Option<interfaces::ManualUploadRevision>> {
        let software = dto::id(params, "softwareId")?.to_owned();
        let provider = dto::id(params, "providerId")?.to_owned();
        let tracking = self.tracking.clone();
        tokio::task::spawn_blocking(move || tracking.review_manual_upload(&software, &provider))
            .await
            .context("Native manual upload readiness worker failed")?
    }

    fn check_provider_connection_admission(&self, action: &str) -> Result<()> {
        if matches!(
            action,
            "connect_provider"
                | "connect_oauth"
                | "reauthorize_provider"
                | "verify_provider"
                | "use_faststore_key"
        ) && !self.store.allows_live_provider_connections()
        {
            return Err(IsolatedProviderConnection.into());
        }
        Ok(())
    }

    async fn approval_details(
        &self,
        action: &str,
        params: &Value,
    ) -> Result<(Value, Option<ManualUploadApproval>)> {
        dto::validate_action(action, params)?;
        self.check_provider_connection_admission(action)?;
        let manual_revision = if action == "upload" {
            self.review_manual_upload(params)
                .await?
                .map(|revision| revision.fingerprint)
        } else {
            None
        };
        let mut summary = json!({"action":action});
        // Authority generations are root/profile/grant revisions, not scan
        // progress or dirty-content generations. Otherwise an autosave change
        // stream could continually invalidate its own disable/cancel dialog.
        let mut authority =
            json!({"action":action,"params":dto::without_native_fingerprint(params)});
        // New connections bind only the submitted configuration and effective
        // destination. They have no existing provider or inventory to resolve.
        if action == "connect_oauth" && params["kind"] == "faststore" {
            let profile = faststore_profile(&self.snapshot()?)?;
            authority["faststoreProfile"] = profile.clone();
            summary["faststoreProfile"] = profile;
            summary["scopeFingerprint"] = json!(dto::fingerprint(&authority)?);
            return Ok((summary, None));
        }
        if matches!(action, "connect_provider" | "connect_oauth") {
            let setup =
                quicksave_state::ProviderSetup::from_connection(params, action == "connect_oauth")?;
            provider_control::bind_provider_setup(&mut summary, &mut authority, &setup);
            summary["scopeFingerprint"] = json!(dto::fingerprint(&authority)?);
            return Ok((summary, None));
        }
        let snapshot = if matches!(action, "preview_delete" | "delete_cloud") {
            json!({"providers":[self.store.provider_profile(dto::id(params, "providerId")?)?]})
        } else {
            self.snapshot()?
        };
        if let Some(revision) = &manual_revision {
            authority["manualUploadRevision"] = json!(revision);
        }
        let prior_tracking_policy = &snapshot["settings"]["appTracking"];
        let inherits_tracking_provider = action == "enable_app_tracking"
            && params["enabled"] == true
            && params.get("defaultProviderId").is_none();
        if let Some(provider_id) = params
            .get("providerId")
            .or_else(|| params.get("defaultProviderId"))
            .or_else(|| {
                inherits_tracking_provider
                    .then(|| &prior_tracking_policy["policyScope"]["providerId"])
            })
            .and_then(Value::as_str)
        {
            let provider = dto::provider_record(&snapshot, provider_id)?;
            if action == "verify_provider" {
                if let Some(setup) = quicksave_state::ProviderSetup::from_saved_profile(provider)? {
                    provider_control::bind_provider_setup(&mut summary, &mut authority, &setup);
                }
            }
            summary["provider"] = dto::copy_fields(
                provider,
                &[
                    "id",
                    "name",
                    "kind",
                    "origin",
                    "readOnly",
                    "status",
                    "bucket",
                    "prefix",
                    "publicScope",
                ],
            );
            // Full non-secret native profile binds configuration/reference
            // changes without revealing account references to the webview.
            authority["provider"] = provider.clone();
            if action == "use_faststore_key"
                || (provider["kind"] == "faststore"
                    && matches!(
                        action,
                        "authorize_provider_writes" | "approve_provider_writes"
                    ))
            {
                authority = provider_control::faststore_authority(&snapshot, action, params)?;
                if action == "use_faststore_key" {
                    summary["provider"] = dto::copy_fields(provider, &["id", "kind", "name"]);
                    summary["source"] =
                        dto::copy_fields(&authority["source"], &["id", "name", "kind", "origin"]);
                } else {
                    ensure!(
                        self.store.allows_live_provider_connections()
                            && self.provider_verified(provider_id, provider)?,
                        "Verify FastStore before enabling uploads"
                    );
                }
                summary["scopeFingerprint"] = json!(dto::fingerprint(&authority)?);
                return Ok((summary, None));
            }
        }
        if let Some(software_id) = params.get("softwareId").and_then(Value::as_str) {
            let software = dto::software_record(&snapshot, software_id)?;
            let manual = action == "upload";
            summary["software"] = dto::copy_fields(
                software,
                if manual {
                    &["id", "name", "appId"]
                } else {
                    &["id", "name", "appId", "providerId"]
                },
            );
            summary["software"]["roots"] = native::authority_roots(software)?;
            let fields = [
                "id",
                "appId",
                "sourceIdentity",
                "name",
                "tracked",
                "providerId",
                "roots",
                "trackingGrant",
                "autosave",
                "autosaveGrant",
                "authorityGeneration",
            ];
            let fields = fields
                .into_iter()
                .filter(|field| {
                    !manual || !matches!(*field, "providerId" | "autosave" | "autosaveGrant")
                })
                .collect::<Vec<_>>();
            authority["software"] = dto::copy_fields(software, &fields);
            summary["software"]["authorityGeneration"] =
                json!(dto::fingerprint(&authority["software"])?);
        }
        if action == "delete_cloud" {
            let preview = self.preview(
                dto::id(params, "providerId")?,
                dto::id(params, "previewId")?,
            )?;
            summary["deletion"] = preview.summary.clone();
            authority["deletion"] = preview.summary;
        }
        if action == "download" {
            let preview = self.restore_preview(dto::id(params, "restorePreviewId")?)?;
            let current = self
                .engine_call(
                    "restore_preview_scope",
                    None,
                    json!({"restorePreviewId":params["restorePreviewId"]}),
                )
                .await?;
            ensure!(
                current["previewId"] == params["restorePreviewId"]
                    && current["frozenPlanFingerprint"] == preview.summary["frozenPlanFingerprint"],
                "The native restore preview changed or expired; preview again"
            );
            let provider =
                dto::provider_record(&snapshot, dto::id(&preview.params, "providerId")?)?;
            summary["provider"] = dto::copy_fields(
                provider,
                &[
                    "id",
                    "name",
                    "kind",
                    "origin",
                    "readOnly",
                    "bucket",
                    "prefix",
                    "publicScope",
                ],
            );
            summary["restore"] = preview.summary.clone();
            authority["restore"] = preview.summary;
            authority["provider"] = provider.clone();
        }
        if action == "recover_restore" {
            let recovery = self.recovery_scope(dto::id(params, "operationId")?).await?;
            summary["restore"] = recovery.clone();
            authority["restore"] = recovery;
        }
        if action == "upload_all" {
            let batch = self
                .batch_runtime()?
                .approval_scope(dto::id(params, "planSetId")?)?;
            let provider = dto::provider_record(&snapshot, dto::id(&batch, "providerId")?)?;
            summary["batch"] = batch.clone();
            summary["provider"] = dto::copy_fields(
                provider,
                &["id", "name", "kind", "origin", "readOnly", "publicScope"],
            );
            authority["batch"] = batch;
            authority["provider"] = provider.clone();
        }
        if action == "enable_app_tracking" && params["enabled"] == true {
            let mut native = self.discovery.tracking_scope()?;
            let roles = enrollment::requested_tracking_roles(params)?;
            let labels: Vec<_> = [
                ("installation", "installation files"),
                ("runtime", "runtime files"),
                ("save", "saves"),
                ("config", "settings"),
            ]
            .into_iter()
            .filter_map(|(role, label)| roles.contains(role).then_some(label))
            .collect();
            native["roles"] = json!(roles);
            dto::bounded(&native, 64 * 1024)?;
            authority["enrollment"] = native.clone();
            let description = native["summary"].as_str().unwrap_or_default();
            native["summary"] = json!(format!(
                "Selected coverage: {}. {description}",
                labels.join(", ")
            ));
            summary["enrollment"] = native;
            // Native ticket verification recomputes this fingerprint. Bind the
            // prior policy even when the renderer only changes selected roles.
            authority["priorTrackingPolicy"] = prior_tracking_policy.clone();
        }
        if action == "refresh_app_tracking" {
            let policy = snapshot
                .pointer("/settings/appTracking")
                .filter(|policy| !policy.is_null())
                .ok_or_else(|| anyhow!("Enable native automatic app tracking before refreshing"))?;
            summary["enrollment"] = json!({"summary":"Reconcile verified application identities and real file indices only within the previously approved, pinned native enrollment policy. This does not enable uploads or autosave."});
            authority["enrollment"] = policy.clone();
        }
        if matches!(action, "cancel" | "retry") {
            let id = dto::id(params, "operationId")?;
            let id = {
                let operations = self
                    .operations
                    .lock()
                    .map_err(|_| anyhow!("Operation state lock failed"))?;
                if let Some(operation) = operations.get(id) {
                    summary["operation"] = dto::copy_fields(
                        &operation.activity,
                        &["id", "kind", "name", "providerId", "softwareId"],
                    );
                    if let Some(plan) = &operation.retry {
                        authority["operationScope"] = json!(plan.scope);
                    }
                }
                operations
                    .get(id)
                    .and_then(original_retry_source)
                    .unwrap_or_else(|| id.to_owned())
            };
            #[cfg(any(unix, windows))]
            if action == "retry" {
                if let Some(locator) = self.read_ordinary_retry(&id).await? {
                    summary["operation"] = json!({"id":id,"kind":locator.kind(),"name":"Save approved software",
                        "providerId":locator.binding["providerId"],"softwareId":locator.binding["softwareId"]});
                    #[cfg(unix)]
                    {
                        let operation = dto::canonical_operation_uuid(&id)?;
                        let completion_only = self
                            .engine
                            .original_unix_completion_ready(operation)
                            .await?;
                        if completion_only {
                            ensure!(unix_completion::pending_completion_hint(&locator, &snapshot)?,
                                "The original completed capture has no pending Tracker acknowledgement");
                            summary["operation"]["name"] =
                                json!("Verify completed backup (no upload)");
                        } else {
                            summary["retryStorage"] = locator.policy.clone();
                        }
                        summary["completionOnly"] = json!(completion_only);
                        authority["ordinaryRetry"] = json!({"binding":locator.binding, "policy":locator.policy,
                            "scope":locator.scope(), "completionOnly":completion_only});
                    }
                    #[cfg(windows)]
                    {
                        let operation = dto::canonical_operation_uuid(&id)?;
                        let completion_only = self
                            .engine
                            .original_windows_completion_ready(operation)
                            .await?;
                        if completion_only {
                            ensure!(locator.pending_completion_hint(&snapshot)?,
                                "The original completed capture has no pending Tracker acknowledgement");
                            summary["operation"]["name"] =
                                json!("Verify completed backup (no upload)");
                        }
                        summary["completionOnly"] = json!(completion_only);
                        authority["ordinaryRetry"] = json!({"binding":locator.binding,"scope":locator.scope(),
                            "completionOnly":completion_only});
                    }
                }
            }
            #[cfg(not(any(unix, windows)))]
            let _ = id;
        }
        summary["scopeFingerprint"] = json!(dto::fingerprint(&authority)?);
        let manual = if action == "upload" {
            Some(ManualUploadApproval {
                source_scope: Self::source_scope_from(&snapshot, params, true)?,
                revision: manual_revision,
            })
        } else {
            None
        };
        Ok((summary, manual))
    }

    pub async fn confirmation_details(&self, action: &str, params: &Value) -> Result<Value> {
        self.approval_scope(action, params).await
    }

    pub async fn execute_authorized(&self, action: &str, params: Value) -> Result<Value> {
        dto::validate_action(action, &params)?;
        self.check_provider_connection_admission(action)?;
        // Capture before rechecking consent so the async worker cannot inherit
        // authority introduced between ticket verification and worker startup.
        let prior_tracking_policy = if action == "enable_app_tracking" && params["enabled"] == true
        {
            Some(self.snapshot()?["settings"]["appTracking"].clone())
        } else {
            None
        };
        let approval_fingerprint = params["_scopeFingerprint"].as_str().map(str::to_owned);
        let mut approved_provider_setup = None;
        let mut approved_faststore = None;
        #[cfg(any(unix, windows))]
        let mut approved_completion_only = None;
        let manual_upload = if approval_fingerprint.is_some() || action == "upload" {
            let (scope, manual_upload) = self.approval_details(action, &params).await?;
            if let Some(expected) = approval_fingerprint.as_deref() {
                ensure!(
                    scope["scopeFingerprint"] == expected,
                    "The approved workspace scope changed; obtain new native approval"
                );
                approved_faststore = scope.get("faststoreProfile").cloned();
                if let Some(setup) = scope.get("providerSetup") {
                    approved_provider_setup = Some(serde_json::from_value::<
                        quicksave_state::ProviderSetup,
                    >(setup.clone())?);
                }
                #[cfg(any(unix, windows))]
                if action == "retry" {
                    approved_completion_only = Some(scope["completionOnly"] == true);
                }
            }
            manual_upload
        } else {
            None
        };
        let approved_paths = params.get("_approvedPaths").cloned();
        let mut params = dto::without_native_fingerprint(&params);
        if let Some(proofs) = approved_paths {
            params["_approvedPaths"] = proofs;
        }
        if let Some(policy) = prior_tracking_policy {
            params["_priorPolicy"] = policy;
        }
        match action {
            "connect_oauth" | "connect_provider" => {
                if action == "connect_oauth" && params["kind"] == "faststore" {
                    params["_faststoreProfile"] =
                        approved_faststore.context("FastStore requires native approval")?;
                } else if action == "connect_oauth" {
                    let kind = approved_provider_setup
                        .as_ref()
                        .map(|setup| setup.kind.as_str())
                        .unwrap_or(dto::id(&params, "kind")?)
                        .to_owned();
                    ensure!(self.oauth.supports(&kind), "Native OAuth PKCE for this provider is not available. No account was connected.");
                    params["kind"] = json!(kind);
                }
                if let Some(setup) = approved_provider_setup {
                    // Only admitted after recomputing the action and scope against
                    // the fingerprint supplied by the native-held ticket.
                    params["_approvedProviderSetup"] = json!(setup);
                }
                self.start_operation("connect", action, params, None, None, None)
            }
            "reauthorize_provider" => {
                self.start_operation("connect", "reauthorize_provider", params, None, None, None)
            }
            "export_recovery_key" => {
                let _active = Active::acquire(&self.lifetime, false)?;
                let store = self.store.clone();
                tokio::task::spawn_blocking(move || store.export_recovery_key(&params)).await
                    .map_err(|_| anyhow!("Native recovery-key export worker failed"))?
                    .map_err(|_| anyhow!("Recovery key could not be exported safely to the new external private file"))
            }
            "upload" => {
                let manual =
                    manual_upload.context("Native manual upload approval scope is missing")?;
                // This scope comes from the same snapshot as approval, and is
                // kept in the original RetryPlan rather than rebound on retry.
                params["_manualUploadScope"] = json!(manual.source_scope);
                if let Some(revision) = manual.revision {
                    params["_manualUploadRevision"] = json!(revision);
                }
                self.start_operation("upload", "upload", params, None, None, None)
            }
            "preview_upload_all" => self.batch_runtime()?.preview_upload_all(params).await,
            "upload_all" => self
                .batch_runtime()?
                .execute(dto::id(&params, "planSetId")?),
            "download" => {
                let preview_id = dto::id(&params, "restorePreviewId")?.to_owned();
                let preview = self.restore_preview(&preview_id)?;
                ensure!(
                    (preview.summary["removalCount"].as_u64().unwrap_or(0) > 0)
                        == (params["deletionAcknowledgement"] == true),
                    "Local deletion acknowledgement must match the frozen restore"
                );
                ensure!(
                    preview.summary["requiresOverwriteAcknowledgement"] != true
                        || params["overwriteAcknowledgement"] == true,
                    "The frozen restore requires explicit overwrite acknowledgement"
                );
                let mut frozen = preview.params;
                frozen["restorePreviewId"] = json!(preview_id);
                frozen["overwriteAcknowledgement"] = params["overwriteAcknowledgement"].clone();
                if params["deletionAcknowledgement"] == true {
                    frozen["deletionAcknowledgement"] = json!(true);
                }
                if let Some(proofs) = params.get("_approvedPaths") {
                    frozen["_approvedPaths"] = proofs.clone();
                }
                let result =
                    self.start_operation("download", "download", frozen, None, None, None)?;
                self.restore_previews
                    .lock()
                    .map_err(|_| anyhow!("Restore preview lock failed"))?
                    .remove(&preview_id);
                Ok(result)
            }
            "delete_cloud" => {
                let provider = dto::id(&params, "providerId")?;
                let scope = self.deletion_provider_scope(provider)?;
                let mut pending = self
                    .deletion_preview
                    .lock()
                    .map_err(|_| anyhow!("Deletion preview lock failed"))?;
                let preview = Self::checked_preview(
                    pending.as_ref(),
                    provider,
                    dto::id(&params, "previewId")?,
                    &scope,
                )?;
                ensure!(
                    dto::boolean(&params, "acknowledgeDependencies")?
                        || preview.summary["dependentBundleCount"].as_u64() == Some(0),
                    "Dependent backups require a separate explicit acknowledgement"
                );
                pending.take();
                drop(pending);
                self.start_operation("delete", "delete", params, None, None, None)
            }
            "preview_delete" => self.prepare_delete(params).await,
            "preview_restore" => self.prepare_restore(params).await,
            "recover_restore" => self.recover_restore(params).await,
            "enable_app_tracking" if params["enabled"] == false => {
                ensure!(
                    !self.app_tracking_status()?["scanning"]
                        .as_bool()
                        .unwrap_or(false),
                    "Application indexing is still finalizing; disable tracking after it finishes"
                );
                let _active = Active::acquire(&self.lifetime, false)?;
                self.tracking_call("disable_app_tracking", json!({}))
                    .await?;
                *self
                    .app_tracking
                    .lock()
                    .map_err(|_| anyhow!("Application tracking status lock failed"))? = json!({"enabled":false,"state":"disabled","scanning":false,"canRefresh":false,"diagnostics":[]});
                self.dashboard().await
            }
            "enable_app_tracking" | "refresh_app_tracking" => {
                self.start_app_tracking(params, action == "enable_app_tracking", true)
            }
            "cancel" => self.cancel(dto::id(&params, "operationId")?).await,
            "retry" => {
                self.retry(
                    dto::id(&params, "operationId")?,
                    #[cfg(any(unix, windows))]
                    approved_completion_only,
                )
                .await
            }
            "track_software" | "add_folder" | "add_files" | "set_provider" | "set_autosave" => {
                let _active = Active::acquire(&self.lifetime, false)?;
                if action == "add_folder" {
                    // The folder picker is not authority. Only the directory
                    // proof issued after native consent is passed to Tracker.
                    ensure!(
                        params["_approvedPaths"].is_array(),
                        "Native folder approval is required"
                    );
                    let path = std::path::Path::new(dto::text(&params["roots"][0], "path", 4096)?);
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .filter(|name| {
                            !name.trim().is_empty()
                                && name.len() <= 512
                                && !name.chars().any(char::is_control)
                        })
                        .unwrap_or("Approved folder")
                        .to_owned();
                    params["name"] = json!(name);
                    params["appId"] = json!(format!("quicksave.manual.{}", Uuid::new_v4()));
                }
                if action == "track_software" && params.get("appId").is_none_or(Value::is_null) {
                    let existing =
                        if let Some(id) = params.get("softwareId").and_then(Value::as_str) {
                            let snapshot = self.snapshot()?;
                            dto::software_record(&snapshot, id)?["appId"]
                                .as_str()
                                .map(str::to_owned)
                        } else {
                            None
                        };
                    params["appId"] =
                        json!(existing
                            .unwrap_or_else(|| format!("quicksave.manual.{}", Uuid::new_v4())));
                }
                if action == "set_autosave" && dto::boolean(&params, "enabled")? {
                    let provider = dto::id(&params, "providerId")?;
                    // Vault-backed write access must independently agree; an
                    // editable readOnly=false is not write authorization.
                    let _access = self
                        .access(provider, &Uuid::new_v4().to_string(), true)
                        .await?;
                    self.ensure_provider_health(provider).await?;
                }
                let method = match action {
                    "track_software" | "add_folder" => "approve_software",
                    "set_autosave" => "configure_autosave",
                    other => other,
                };
                let updated = self.tracking_call(method, params).await?;
                if matches!(action, "track_software" | "add_folder" | "add_files") {
                    // A signed root approval is not a displayed bundle until
                    // its actual metadata index has been durably materialized.
                    let id = dto::id(&updated, "id")?;
                    self.tracking_call("scan_metadata", json!({"softwareId":id}))
                        .await?;
                }
                self.dashboard().await
            }
            "disconnect_provider" => {
                let _active = Active::acquire(&self.lifetime, false)?;
                let provider = dto::id(&params, "providerId")?.to_owned();
                let store = self.store.clone();
                let tracking = self.tracking.clone();
                let id = provider.clone();
                let operation = Uuid::new_v4().to_string();
                let trace = provider_control::ProviderTrace::new(&operation, "disconnect_provider");
                #[cfg(unix)]
                let change = self.retry_authorities.changing(None, Some(&provider))?;
                trace.event("commit_disconnect", "started", "none");
                let result = tokio::task::spawn_blocking(move || {
                    #[cfg(unix)]
                    let _change = change;
                    tracking.disconnect_provider(&id, Box::new(|| store.disconnect_provider(&id)))
                })
                .await;
                let receipt = match result {
                    Ok(Ok(receipt)) => receipt,
                    Ok(Err(_)) => {
                        trace.event("commit_disconnect", "failed", "state_commit_failed");
                        bail!("Provider disconnection could not be committed");
                    }
                    Err(_) => {
                        trace.event("commit_disconnect", "failed", "worker_failed");
                        bail!("The provider state worker failed");
                    }
                };
                self.provider_health
                    .lock()
                    .map_err(|_| anyhow!("Provider health lock failed"))?
                    .remove(&provider);
                let row = dto::provider(&receipt["provider"], false)?;
                ensure!(
                    row["id"] == provider && row["status"] == "disconnected",
                    "Native provider disconnection receipt did not match the approved profile"
                );
                let affected = receipt["affectedSoftwareIds"]
                    .as_array()
                    .filter(|ids| ids.len() <= 4096 && ids.iter().all(Value::is_string))
                    .context("Native provider disconnection receipt has invalid software IDs")?;
                trace.event("commit_disconnect", "ok", "none");
                Ok(json!({"provider":row,"affectedSoftwareIds":affected}))
            }
            "verify_provider" => {
                let _active = Active::acquire(&self.lifetime, false)?;
                let provider = dto::id(&params, "providerId")?.to_owned();
                let gate = self.provider_health_gate(&provider)?;
                let _flight = gate.lock().await;
                let profile = self.store.provider_profile(&provider)?;
                ensure!(profile["status"] != "disconnected",
                    "This provider was disconnected and its credentials were removed; connect it again or reimport its profile.");
                // Recheck after waiting for the per-provider gate. A signed
                // read-only check must not inherit setup or another profile.
                if let Some(expected) = approval_fingerprint.as_deref() {
                    provider_control::verify_provider_check_approval(
                        &profile,
                        &provider,
                        expected,
                        approved_provider_setup.as_ref(),
                    )?;
                }
                if let Some(setup) = approved_provider_setup {
                    let operation = Uuid::new_v4().to_string();
                    let trace = provider_control::ProviderTrace::new(&operation, "check_provider");
                    if let Err(error) = self
                        .prepare_provider_setup(
                            &provider,
                            profile.clone(),
                            &setup,
                            &operation,
                            &trace,
                        )
                        .await
                    {
                        self.remember_provider_health(
                            &provider,
                            provider_health_scope(&profile)?,
                            Some(dto::engine_error(&error)),
                        )?;
                        return Err(error);
                    }
                    return self.dashboard().await;
                }
                self.verify_saved_provider(&provider, &profile).await?;
                self.dashboard().await
            }
            "use_faststore_key" => {
                let _active = Active::acquire(&self.lifetime, false)?;
                self.bind_faststore_key(params, approval_fingerprint.as_deref())
                    .await?;
                self.dashboard().await
            }
            "authorize_provider_writes" | "approve_provider_writes" => {
                let _active = Active::acquire(&self.lifetime, false)?;
                let store = self.store.clone();
                let provider = dto::id(&params, "providerId")?.to_owned();
                let gate = self.provider_health_gate(&provider)?;
                let flight = gate.lock().await;
                let snapshot = self.snapshot()?;
                let profile = dto::provider_record(&snapshot, &provider)?.clone();
                if profile["kind"] == "faststore" {
                    let authority =
                        provider_control::faststore_authority(&snapshot, action, &params)?;
                    ensure!(
                        store.allows_live_provider_connections()
                            && approval_fingerprint == Some(dto::fingerprint(&authority)?)
                            && self.provider_verified(&provider, &profile)?,
                        "Fresh native FastStore write approval required"
                    );
                }
                #[cfg(unix)]
                let change = self.retry_authorities.changing(None, Some(&provider))?;
                tokio::task::spawn_blocking(move || {
                    #[cfg(unix)]
                    let _change = change;
                    if profile["kind"] == "faststore" {
                        store.grant_provider_write_for_profile(&provider, &profile)
                    } else {
                        store.grant_provider_write(&provider)
                    }
                })
                .await
                .map_err(|_| anyhow!("The native write-authority worker failed"))?
                .map_err(|_| anyhow!("Native provider write authority could not be sealed"))?;
                drop(flight);
                let id = dto::id(&params, "providerId")?;
                if id.starts_with("faststore-") {
                    self.ensure_provider_health(id).await?;
                }
                self.dashboard().await
            }
            _ => bail!("This workspace action is not supported"),
        }
    }

    fn source_scope(&self, params: &Value) -> Result<String> {
        if let Some(plan) = params.get("previewId") {
            let provider = self
                .store
                .provider_profile(dto::id(params, "providerId")?)?;
            return dto::fingerprint(&json!({
                "plan": plan, "provider": provider_health_scope(&provider)?,
                "readOnly": provider["readOnly"], "origin": provider["origin"],
                "acknowledgeDependencies": params["acknowledgeDependencies"],
            }));
        }
        Self::transfer_scope_from(&self.snapshot()?, params)
    }

    fn transfer_scope_from(snapshot: &Value, params: &Value) -> Result<String> {
        Self::source_scope_from(snapshot, params, params.get("_manualUploadScope").is_some())
    }

    fn source_scope_from(snapshot: &Value, params: &Value, manual_upload: bool) -> Result<String> {
        let mut scope = json!({});
        if params.get("restorePreviewId").is_some() {
            scope["restore"] = dto::copy_fields(
                params,
                &[
                    "restorePreviewId",
                    "bundleId",
                    "appId",
                    "destination",
                    "fileIds",
                    "mode",
                    "overwriteAcknowledgement",
                    "applyDeletionState",
                    "restoreSubfolder",
                    "restoreFilePath",
                    "deletionAcknowledgement",
                ],
            );
        }
        if let Some(id) = params.get("providerId").and_then(Value::as_str) {
            scope["provider"] = dto::copy_fields(
                dto::provider_record(snapshot, id)?,
                &[
                    "id",
                    "kind",
                    "origin",
                    "readOnly",
                    "bucket",
                    "prefix",
                    "credentialRef",
                    "repositoryKeyRef",
                    "sourceProfileId",
                    "authorityGeneration",
                    #[cfg(windows)]
                    "authorityRevision",
                    "profileFingerprint",
                    "publicScope",
                ],
            );
        }
        if let Some(id) = params.get("softwareId").and_then(Value::as_str) {
            scope["software"] = dto::copy_fields(
                dto::software_record(snapshot, id)?,
                &[
                    "id",
                    "appId",
                    "sourceIdentity",
                    if manual_upload {
                        "tracked"
                    } else {
                        "providerId"
                    },
                    "roots",
                    "trackingGrant",
                    "authorityGeneration",
                ],
            );
        }
        dto::fingerprint(&scope)
    }

    fn start_operation(
        &self,
        kind: &str,
        action: &str,
        params: Value,
        work: Option<Value>,
        retry_native: Option<String>,
        expected_capture: Option<Value>,
    ) -> Result<Value> {
        ensure!(
            kind == "connect" || !self.history_initialization_failed.load(Ordering::Acquire),
            "Existing native history is unavailable; new data operations remain blocked"
        );
        let active = Active::acquire(&self.lifetime, true)?;
        // No Land's StartDeletion owns the operation under the frozen plan ID.
        // Bind the service, credential session and status query to that same ID.
        let id = if action == "delete" && retry_native.is_none() {
            dto::canonical_operation_uuid(dto::id(&params, "previewId")?)?.to_string()
        } else {
            Uuid::new_v4().to_string()
        };
        let name = match kind {
            "connect" => params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Connect provider"),
            "upload" | "autosave" => "Save approved software",
            "download" => "Restore approved files",
            _ => "Delete confirmed cloud backups",
        };
        let scope = self.source_scope(&params)?;
        ensure!(
            params["_manualUploadScope"]
                .as_str()
                .is_none_or(|approved| approved == scope),
            "The approved provider/root scope changed; obtain new native approval"
        );
        let plan = RetryPlan {
            action: action.to_owned(),
            params: params.clone(),
            captured: expected_capture,
            scope,
        };
        let mut activity = json!({
            "id":id,"kind":kind,"name":name,"state":"queued","phase":"preparing",
            "canCancel":true,"canRetry":false,"startedAt":chrono::Utc::now().to_rfc3339(),
            "error":Value::Null,
        });
        for field in ["providerId", "softwareId"] {
            if let Some(value) = params.get(field) {
                activity[field] = value.clone();
            }
        }
        self.insert_operation(
            &id,
            Operation {
                activity,
                native_id: None,
                cancelled: false,
                retry: if kind == "connect" {
                    None
                } else {
                    retain_retry(&plan)
                },
            },
        )?;
        let service = self.strong()?;
        let operation_id = id.clone();
        let handle = tokio::spawn(async move {
            let guard = OperationGuard {
                active,
                finalized: false,
            };
            if plan.action == "reauthorize_provider" {
                service
                    .run_reauthorization(&operation_id, plan, guard)
                    .await;
            } else if matches!(plan.action.as_str(), "connect_provider" | "connect_oauth") {
                let oauth = plan.action == "connect_oauth";
                service
                    .run_connect(&operation_id, plan.params, oauth, guard)
                    .await;
            } else {
                service
                    .run_transfer(&operation_id, plan, work, retry_native, guard)
                    .await;
            }
        });
        self.remember_task(handle)?;
        Ok(json!({"operationId":id}))
    }

    fn insert_operation(&self, id: &str, operation: Operation) -> Result<()> {
        let mut operations = self
            .operations
            .lock()
            .map_err(|_| anyhow!("Operation state lock failed"))?;
        #[cfg(any(unix, windows))]
        if let Some(plan) = operation.retry.as_ref().filter(|plan| {
            plan.params["_windowsCompletionOnly"] == true
                || plan.params["_unixCompletionOnly"] == true
        }) {
            let source = dto::id(&plan.params, "_nativeOrdinarySource")?;
            ensure!(
                !operations
                    .values()
                    .any(|known| !dto::terminal(&known.activity)
                        && original_retry_source(known).as_deref() == Some(source)),
                "The original capture acknowledgement is already active"
            );
        }
        if operations.len() >= dto::MAX_ACTIVITY {
            let removable = operations
                .iter()
                .find(|(_, op)| dto::terminal(&op.activity))
                .map(|(id, _)| id.clone());
            if let Some(id) = removable {
                operations.remove(&id);
            }
        }
        ensure!(
            operations.len() < dto::MAX_ACTIVITY,
            "The bounded operation history is full"
        );
        operations.insert(id.to_owned(), operation);
        Ok(())
    }

    fn remember_task(&self, task: JoinHandle<()>) -> Result<()> {
        let mut tasks = self
            .tasks
            .lock()
            .map_err(|_| anyhow!("Workspace task lock failed"))?;
        tasks.retain(|task| !task.is_finished());
        tasks.push(task);
        Ok(())
    }

    fn patch_operation(&self, id: &str, patch: Value) {
        if let Ok(mut operations) = self.operations.lock() {
            if let Some(operation) = operations.get_mut(id) {
                if let (Some(target), Some(patch)) =
                    (operation.activity.as_object_mut(), patch.as_object())
                {
                    target.extend(
                        patch
                            .iter()
                            .map(|(key, value)| (key.clone(), value.clone())),
                    );
                }
            }
        } else {
            self.lifetime
                .finalization_blocked
                .store(true, Ordering::Release);
        }
    }

    fn cancelled(&self, id: &str) -> bool {
        self.operations
            .lock()
            .map(|operations| {
                operations
                    .get(id)
                    .is_none_or(|operation| operation.cancelled)
            })
            .unwrap_or(true)
    }

    fn finish(&self, id: &str, state: &str, failed: bool) {
        self.finish_with_message(id, state, failed, None);
    }

    fn finish_with_message(
        &self,
        id: &str,
        state: &str,
        failed: bool,
        message: Option<&'static str>,
    ) {
        self.catalog.invalidate();
        let retryable = self
            .operations
            .lock()
            .map(|operations| {
                operations.get(id).is_some_and(|operation| {
                    operation
                        .retry
                        .as_ref()
                        .is_some_and(|plan| plan.action != "download")
                })
            })
            .unwrap_or(false)
            && matches!(state, "failed" | "cancelled" | "interrupted")
            && !self.lifetime.finalization_blocked.load(Ordering::Acquire);
        self.patch_operation(id, json!({
            "state":state,"phase":if failed {"failed"} else {"finalized"},
            "canCancel":false,"canRetry":retryable,
            "finishedAt":chrono::Utc::now().to_rfc3339(),
            "error":if failed {json!(message.unwrap_or("The native operation did not complete safely. No saved baseline was acknowledged."))} else {Value::Null},
        }));
    }

    async fn run_connect(
        self: Arc<Self>,
        id: &str,
        input: Value,
        oauth: bool,
        mut guard: OperationGuard,
    ) {
        let mut input = provider_control::PrivateInput(input);
        let approved_setup = input
            .0
            .as_object_mut()
            .and_then(|object| object.remove("_approvedProviderSetup"))
            .map(serde_json::from_value::<quicksave_state::ProviderSetup>)
            .transpose();
        let trace = provider_control::ProviderTrace::new(
            id,
            if oauth {
                "connect_oauth"
            } else {
                "connect_provider"
            },
        );
        if self.cancelled(id) {
            self.finish(id, "cancelled", false);
            guard.finalized = true;
            return;
        }
        let validate_destination = |input: &Value, approved: &quicksave_state::ProviderSetup| {
            quicksave_state::ProviderSetup::from_connection(input, oauth)
                .is_ok_and(|actual| &actual == approved)
        };
        let authority_changed = quicksave_noland::ProviderRootCreationFailure::AuthorityChanged;
        let approved_setup = match approved_setup {
            Ok(setup)
                if setup
                    .as_ref()
                    .is_none_or(|setup| validate_destination(&input, setup)) =>
            {
                setup
            }
            _ => {
                let error = anyhow!(authority_changed);
                trace.failure(&error);
                self.finish_with_message(id, "failed", true, Some(dto::engine_error(&error)));
                guard.finalized = true;
                return;
            }
        };
        let faststore = oauth && input["kind"] == "faststore";
        if !faststore {
            trace.event("preflight", "started", "none");
            self.patch_operation(id,json!({"state":"running","phase":"checking_native_prerequisites","canCancel":false}));
            match self.engine_call("preflight", None, json!({})).await {
                Err(error) => {
                    trace.event(
                        "preflight",
                        "failed",
                        provider_control::preflight_failure_reason(&error),
                    );
                    self.finish_with_message(id, "failed", true, Some(dto::engine_error(&error)));
                    guard.finalized = true;
                    return;
                }
                Ok(report) if report["available"] != true => {
                    trace.event("preflight", "failed", "native_storage_prerequisite_failed");
                    self.finish_with_message(id, "failed", true, Some(dto::NATIVE_FAILURE));
                    guard.finalized = true;
                    return;
                }
                Ok(report) if oauth && report["oauthRefreshPersistence"] != true => {
                    trace.event(
                        "preflight",
                        "failed",
                        "oauth_refresh_persistence_unavailable",
                    );
                    self.finish_with_message(
                        id,
                        "failed",
                        true,
                        Some(dto::OAUTH_STORAGE_UNAVAILABLE),
                    );
                    guard.finalized = true;
                    return;
                }
                Ok(_) => trace.event("preflight", "ok", "none"),
            }
        }
        if faststore {
            self.patch_operation(
                id,
                json!({"state":"running","phase":"authorizing_oauth","canCancel":false}),
            );
        } else if oauth {
            trace.event("oauth_authorization", "started", "none");
            self.patch_operation(
                id,
                json!({"state":"running","phase":"authorizing_oauth","canCancel":false}),
            );
            match self.oauth.authorize(std::mem::take(&mut input.0)).await {
                Ok(authorized) => input = provider_control::PrivateInput(authorized),
                Err(error) => {
                    let message = dto::oauth_connect_error(&error);
                    trace.event("oauth_authorization", "failed", "authorization_incomplete");
                    self.finish_with_message(id, "failed", true, Some(message));
                    guard.finalized = true;
                    return;
                }
            }
            if input["credentials"]["value"]["refresh_token"]
                .as_str()
                .is_none_or(|token| token.trim().is_empty())
            {
                trace.event("oauth_authorization", "failed", "refresh_token_missing");
                self.finish_with_message(
                    id,
                    "failed",
                    true,
                    Some(dto::OAUTH_REFRESH_TOKEN_REQUIRED),
                );
                guard.finalized = true;
                return;
            }
            if approved_setup
                .as_ref()
                .is_some_and(|setup| !validate_destination(&input, setup))
            {
                let error = anyhow!(authority_changed);
                trace.failure(&error);
                self.finish_with_message(id, "failed", true, Some(dto::engine_error(&error)));
                guard.finalized = true;
                return;
            }
            trace.event("oauth_authorization", "ok", "none");
        }
        if !faststore {
            self.patch_operation(
                id,
                json!({"state":"running","phase":"storing_native_credentials","canCancel":false}),
            );
        }
        let store = self.store.clone();
        #[cfg(unix)]
        let authorities = self.retry_authorities.clone();
        let result = tokio::task::spawn_blocking(move || {
            if faststore {
                let approved = input
                    .get("_faststoreProfile")
                    .context("Missing FastStore approval")?;
                #[cfg(unix)]
                let _change = approved["id"]
                    .as_str()
                    .map(|provider| authorities.changing(None, Some(provider)))
                    .transpose()?;
                store.connect_faststore(approved)
            } else {
                store.connect_provider(&input)
            }
        })
        .await;
        let provider_id = match result {
            Ok(Ok(value)) => value
                .get("id")
                .or_else(|| value.get("provider").and_then(|p| p.get("id")))
                .and_then(Value::as_str)
                .map(str::to_owned),
            _ => None,
        };
        let Some(provider_id) = provider_id else {
            trace.event(
                "store_profile",
                "failed",
                "provider_profile_not_acknowledged",
            );
            if faststore {
                self.finish_with_message(id, "failed", true, Some(dto::FASTSTORE_SIGN_IN_FAILED));
            } else {
                self.finish(id, "failed", true);
            }
            guard.finalized = true;
            return;
        };
        trace.event("store_profile", "ok", "none");
        self.patch_operation(
            id,
            json!({"providerId":provider_id,"phase":"verifying_provider_access"}),
        );
        let gate = self.provider_health_gate(&provider_id);
        let (_flight, saved) = match gate.as_ref() {
            Ok(gate) => {
                let flight = gate.lock().await;
                let saved = self.store.provider_profile(&provider_id);
                (Some(flight), saved)
            }
            Err(_) => (
                None,
                Err(anyhow!(
                    quicksave_noland::ProviderProbeFailure::PersistHealth
                )),
            ),
        };
        let result = async {
            let profile = saved
                .as_ref()
                .map_err(|_| quicksave_noland::ProviderProbeFailure::PersistHealth)?;
            if let Some(setup) = approved_setup.as_ref() {
                return self
                    .prepare_provider_setup(&provider_id, profile.clone(), setup, id, &trace)
                    .await;
            }
            self.verify_provider_scope(&provider_id, profile, id, &trace)
                .await
        }
        .await;
        if let Err(error) = result {
            trace.failure(&error);
            let message = dto::engine_error(&error);
            if let Ok(profile) = saved {
                if let Ok(scope) = provider_health_scope(&profile) {
                    let _ = self.remember_provider_health(&provider_id, scope, Some(message));
                }
                let _ = self.persist_provider_health(&provider_id, &profile, json!({
                    "authenticated":false,"canList":false,"canRead":false,"repositoryAccessible":false,
                    "error":"Native provider access could not be verified",
                })).await;
            }
            self.finish_with_message(id, "failed", true, Some(message));
        } else {
            self.finish(id, "completed", false);
        }
        guard.finalized = true;
    }

    async fn probe_connection_health(
        &self,
        provider_id: &str,
        operation_id: &str,
        profile: &Value,
        trace: &provider_control::ProviderTrace,
    ) -> Result<Value> {
        let access = self
            .access(provider_id, operation_id, false)
            .await
            .map_err(|error| {
                error
                    .downcast::<quicksave_noland::ProviderProbeFailure>()
                    .unwrap_or(quicksave_noland::ProviderProbeFailure::VaultAccess)
            })?;
        ensure!(
            self.store.provider_profile(provider_id)? == *profile,
            quicksave_noland::ProviderRootCreationFailure::AuthorityChanged
        );
        trace.event("vault_access", "ok", "none");
        let report = self
            .engine_call("health_check", Some(access), json!({}))
            .await?;
        ensure!(
            verified_health(&report),
            provider_control::unverified_report(&report)
        );
        trace.event(
            "provider_probe",
            "ok",
            if report["repositoryEmpty"] == true {
                "empty_namespace_verified"
            } else {
                "authenticated_catalog_verified"
            },
        );
        Ok(report)
    }

    async fn persist_provider_health(
        &self,
        provider_id: &str,
        expected: &Value,
        report: Value,
    ) -> Result<()> {
        let store = self.store.clone();
        let id = provider_id.to_owned();
        let expected = expected.clone();
        tokio::task::spawn_blocking(move || {
            store.record_provider_health_for_profile(&id, &expected, &report)
        })
        .await
        .map_err(|_| quicksave_noland::ProviderProbeFailure::PersistHealth)?
        .map_err(|_| quicksave_noland::ProviderProbeFailure::PersistHealth)?;
        Ok(())
    }

    fn provider_health_gate(&self, provider_id: &str) -> Result<Arc<ProviderHealthGate>> {
        let mut gates = self
            .provider_health_gates
            .lock()
            .map_err(|_| anyhow!("Provider verification lock failed"))?;
        if let Some(gate) = gates.get(provider_id).and_then(Weak::upgrade) {
            return Ok(gate);
        }
        gates.retain(|_, gate| gate.strong_count() != 0);
        ensure!(
            gates.len() < 256,
            "Too many provider verifications are active"
        );
        let gate = Arc::new(ProviderHealthGate::new(()));
        gates.insert(provider_id.to_owned(), Arc::downgrade(&gate));
        Ok(gate)
    }

    fn remember_provider_health(
        &self,
        provider_id: &str,
        scope: String,
        issue: Option<&'static str>,
    ) -> Result<()> {
        self.provider_health
            .lock()
            .map_err(|_| anyhow!("Provider health lock failed"))?
            .insert(
                provider_id.to_owned(),
                CheckedProviderHealth { scope, issue },
            );
        Ok(())
    }

    fn provider_verified(&self, provider_id: &str, profile: &Value) -> Result<bool> {
        if profile["status"] != "connected" {
            return Ok(false);
        }
        let scope = provider_health_scope(profile)?;
        Ok(self
            .provider_health
            .lock()
            .map_err(|_| anyhow!("Provider health lock failed"))?
            .get(provider_id)
            .is_some_and(|entry| entry.scope == scope && entry.issue.is_none()))
    }

    async fn resume_saved_connections(&self) -> Result<bool> {
        self.saved_provider_check
            .get_or_try_init(|| async {
                let _active = Active::acquire(&self.lifetime, false)?;
                let snapshot = self.snapshot()?;
                let mut checked = false;
                for profile in snapshot["providers"].as_array().into_iter().flatten() {
                    let faststore = profile["kind"] == "faststore"
                        && faststore_available()
                        && self.store.allows_live_provider_connections();
                    if !matches!(profile["status"].as_str(), Some("connected" | "error"))
                        || !faststore
                            && !matches!(
                                profile["kind"].as_str(),
                                Some(
                                    "google_drive"
                                        | "microsoft_onedrive"
                                        | "microsoft_one_drive"
                                        | "dropbox"
                                        | "box"
                                )
                            )
                    {
                        continue;
                    }
                    // Restore previously saved accounts using the checked OAuth
                    // handoff in each native health probe. No browser or writes to
                    // the cloud. Never run this from a status poll.
                    if let Some(id) = profile["id"].as_str() {
                        checked = true;
                        let _ = self.ensure_provider_health(id).await;
                    }
                }
                Ok::<_, anyhow::Error>(checked)
            })
            .await
            .copied()
    }

    async fn ensure_provider_health(&self, provider_id: &str) -> Result<()> {
        let profile = self.store.provider_profile(provider_id)?;
        if self.provider_verified(provider_id, &profile)? {
            return Ok(());
        }
        let gate = self.provider_health_gate(provider_id)?;
        let _flight = gate.lock().await;
        let profile = self.store.provider_profile(provider_id)?;
        if self.provider_verified(provider_id, &profile)? {
            return Ok(());
        }
        self.verify_saved_provider(provider_id, &profile).await
    }

    async fn verify_saved_provider(&self, provider_id: &str, profile: &Value) -> Result<()> {
        let operation = Uuid::new_v4().to_string();
        let trace = provider_control::ProviderTrace::new(&operation, "check_provider");
        let result = self
            .verify_provider_scope(provider_id, profile, &operation, &trace)
            .await;
        if let Err(error) = &result {
            trace.failure(error);
        }
        result
    }

    async fn verify_provider_scope(
        &self,
        provider_id: &str,
        profile: &Value,
        operation: &str,
        trace: &provider_control::ProviderTrace,
    ) -> Result<()> {
        ensure!(
            profile["status"] != "disconnected",
            "Provider is disconnected"
        );
        let scope = provider_health_scope(profile)?;
        let result = async {
            let report = self
                .probe_connection_health(provider_id, operation, profile, trace)
                .await?;
            self.persist_provider_health(provider_id, profile, report)
                .await?;
            let provider = self.store.provider_profile(provider_id)?;
            ensure!(
                scope == provider_health_scope(&provider)? && provider["status"] == "connected",
                "Provider configuration changed during health verification"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            // A failed read is not disconnection. Keep the prior saved
            // profile and tokens, but show the actual scoped verification issue.
            self.remember_provider_health(provider_id, scope, Some(dto::engine_error(&error)))?;
            return Err(error);
        }
        self.remember_provider_health(provider_id, scope, None)?;
        trace.event("persist_health", "ok", "verified");
        Ok(())
    }

    async fn pin(&self, record: Value) -> Result<Arc<dyn SourceGuard>> {
        let tracking = self.tracking.clone();
        tokio::task::spawn_blocking(move || tracking.pin_scope(&record))
            .await
            .map_err(|_| anyhow!("Native source pinning worker failed"))?
            .map_err(|_| anyhow!("Signed source scope or pinned native root identity changed"))
    }

    async fn verify_pin(&self, pin: &Arc<dyn SourceGuard>) -> Result<()> {
        let pin = pin.clone();
        tokio::task::spawn_blocking(move || pin.verify())
            .await
            .map_err(|_| anyhow!("Native source verification worker failed"))?
            .map_err(|_| anyhow!("The approved native source identity changed"))
    }

    fn publication_guard(
        &self,
        id: &str,
        plan: &RetryPlan,
        work: &Value,
        pin: Arc<dyn SourceGuard>,
    ) -> (PublishGuard, PublicationLease) {
        let weak = self.weak.clone();
        let id = id.to_owned();
        let work = if work["automatic"] == true {
            json!({"automatic":true,"authorization":work["authorization"]})
        } else {
            json!({"automatic":false})
        };
        let payload = Arc::new(Mutex::new(Some(Arc::new(PublicationPayload {
            params: plan.params.clone(),
            scope: plan.scope.clone(),
            work,
            pin,
        }))));
        let leased_payload = payload.clone();
        let guard: PublishGuard = Arc::new(move || {
            let payload = leased_payload
                .lock()
                .map_err(|_| anyhow!("Native publication authority lock failed"))?
                .clone()
                .context("This publication attempt ended; a fresh retry guard is required")?;
            let params = &payload.params;
            let work = &payload.work;
            let service = weak
                .upgrade()
                .ok_or_else(|| anyhow!("The native workspace is no longer available"))?;
            if let Some(plan) = params.get("_nativeBatchPlanId").and_then(Value::as_str) {
                service
                    .batch_runtime()?
                    .check_child_publication(&id, plan)?;
            }
            ensure!(
                !service.cancelled(&id),
                "The native operation was cancelled"
            );
            let snapshot = service.snapshot()?;
            ensure!(
                payload.scope == Self::transfer_scope_from(&snapshot, params)?,
                "The approved provider/root scope was revoked or changed"
            );
            let provider = dto::id(params, "providerId")?;
            ensure!(
                dto::provider_record(&snapshot, provider)?["status"] == "connected",
                "The provider is no longer connected"
            );
            ensure!(
                service.store.provider_writable(provider).unwrap_or(false),
                "Native provider write authority was revoked"
            );
            let record = dto::software_record(&snapshot, dto::id(params, "softwareId")?)?;
            ensure!(
                record["authorizationPending"] != true,
                "The approved tracking authority is paused"
            );
            payload
                .pin
                .verify()
                .map_err(|_| anyhow!("The approved native root identity changed"))?;
            if work["automatic"] == true {
                ensure!(
                    record["autosave"] == true && record["providerId"] == provider,
                    "Persistent autosave was disabled or its provider changed"
                );
                ensure!(
                    record["autosaveGrant"] == work["authorization"]["autosaveGrant"],
                    "The frozen autosave grant was replaced or revoked"
                );
            } else if params.get("_nativeBatchPlanId").is_some() {
                ensure!(
                    record["providerId"] == provider,
                    "The batch default provider changed"
                );
            }
            if let Some(expected) = params["_manualUploadRevision"].as_str() {
                service.tracking.check_manual_upload_revision(
                    dto::id(params, "softwareId")?,
                    provider,
                    expected,
                )?;
            }
            service
                .tracking
                .verify_upload_authority(
                    dto::id(params, "softwareId")?,
                    provider,
                    work["automatic"].as_bool().unwrap_or(false),
                    work,
                )
                .map_err(|_| {
                    anyhow!("The signed tracking/autosave authority or captured work was revoked")
                })?;
            // Reject checks that finished after the attempt was torn down,
            // without holding the attempt mutex during workspace/vault reads.
            ensure!(
                leased_payload
                    .lock()
                    .map_err(|_| anyhow!("Native publication authority lock failed"))?
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &payload)),
                "This publication attempt ended; a fresh retry guard is required"
            );
            Ok(())
        });
        (guard, PublicationLease { payload })
    }

    fn restore_publication_guard(&self, id: &str, plan: &RetryPlan) -> PublishGuard {
        let weak = self.weak.clone();
        let id = id.to_owned();
        let params = plan.params.clone();
        let scope = plan.scope.clone();
        let write = plan.action == "delete";
        Arc::new(move || {
            let service = weak
                .upgrade()
                .ok_or_else(|| anyhow!("The native workspace is no longer available"))?;
            ensure!(
                !service.cancelled(&id),
                "The frozen native restore was cancelled"
            );
            if write {
                ensure!(
                    scope == service.source_scope(&params)?
                        && service
                            .store
                            .provider_writable(dto::id(&params, "providerId")?)?,
                    "Native provider deletion authority was revoked"
                );
                return Ok(());
            }
            let snapshot = service.snapshot()?;
            ensure!(
                scope == Self::transfer_scope_from(&snapshot, &params)?,
                "The approved native restore/provider scope changed"
            );
            let provider = dto::provider_record(&snapshot, dto::id(&params, "providerId")?)?;
            ensure!(
                provider["status"] != "disconnected",
                "The restore provider was disconnected"
            );
            Ok(())
        })
    }

    async fn check_publication_guard(guard: &PublishGuard) -> Result<()> {
        let guard = guard.clone();
        tokio::task::spawn_blocking(move || guard())
            .await
            .map_err(|_| anyhow!("Native publication authority verification failed"))?
    }

    async fn finalize_work(&self, work: &Value, success: bool) -> Result<()> {
        let id = dto::id(work, "workId")?;
        let generation = work["generation"]
            .as_u64()
            .ok_or_else(|| anyhow!("The captured dirty generation is missing"))?;
        self.tracking_call(
            "complete_upload",
            json!({"workId":id,"generation":generation,"success":success}),
        )
        .await?;
        Ok(())
    }

    #[cfg(windows)]
    async fn acknowledge_windows_retry(&self, plan: &RetryPlan, work: &Value) -> Result<()> {
        ensure!(
            plan.scope == self.source_scope(&plan.params)?,
            "Original Windows source/provider authority changed before Tracker acknowledgement"
        );
        let work_id = dto::id(work, "workId")?;
        let generation = work["generation"]
            .as_u64()
            .context("Original Windows generation is missing")?;
        let ack = self
            .tracking_call(
                "complete_upload",
                json!({
                    "workId":work_id,"generation":generation,"success":true,
                }),
            )
            .await?;
        ensure!(
            ack["workId"] == work_id
                && ack["generation"].as_u64() == Some(generation)
                && ack["sourceConfirmed"] == true
                && ack["historicalBaselineConfirmed"] == true
                && ack["currentGenerationConfirmed"] == false
                && ack["reconciliationRequired"] == true,
            "Tracker did not acknowledge the exact historical Windows capture"
        );
        Ok(())
    }

    async fn verify_native_capture_completion(
        &self,
        native_id: &str,
        work: Option<&Value>,
    ) -> Result<()> {
        let captured = work.context("The original native capture owner is unavailable")?;
        let binding = self
            .tracking_call(
                "capture_completion_binding",
                json!({"workId":dto::id(captured,"workId")?}),
            )
            .await?;
        dto::bounded(&binding, 128 * 1024)?;
        let verified = self
            .engine
            .verify_capture_completion(native_id, binding)
            .await
            .map_err(|error| anyhow!(dto::engine_error(&error)))?;
        dto::bounded(&verified, 16 * 1024)?;
        ensure!(
            verified["verified"] == true
                && verified["operationId"] == native_id
                && verified["workId"] == captured["workId"]
                && verified["generation"] == captured["generation"],
            "The native committed result does not match the original capture"
        );
        Ok(())
    }

    async fn run_transfer(
        self: Arc<Self>,
        id: &str,
        mut plan: RetryPlan,
        mut work: Option<Value>,
        retry_native: Option<String>,
        mut guard: OperationGuard,
    ) {
        #[cfg(unix)]
        if plan.params["_unixCompletionOnly"] == true {
            self.run_unix_completion(id, plan, guard).await;
            return;
        }
        #[cfg(windows)]
        if plan.params["_windowsCompletionOnly"] == true {
            self.run_windows_completion(id, plan, guard).await;
            return;
        }
        let mut source_pin = None;
        let action = if plan.params.get("_nativeBatchPlanId").is_none()
            && work.as_ref().is_none_or(|work| work["automatic"] != true)
        {
            plan.action.as_str()
        } else {
            ""
        };
        let start_trace = || UploadTrace::start_for_operation(action, "validate_source_scope", id);
        #[cfg(test)]
        let mut trace = {
            let recorded = self.test_upload_trace.lock().unwrap().take();
            recorded.unwrap_or_else(start_trace)
        };
        #[cfg(not(test))]
        let mut trace = start_trace();
        #[cfg(unix)]
        let exact_retry = retry_native.is_some();
        #[cfg(windows)]
        let exact_retry =
            retry_native.is_some() && plan.params["_nativeOrdinarySource"].is_string();
        let result = self
            .submit_and_monitor(
                id,
                &mut plan,
                &mut work,
                retry_native,
                &mut source_pin,
                &mut trace,
            )
            .await;
        // A drained v4 failure still owns its original Tracker frame. Retiring
        // metadata here would make exact prefix replay impossible and encourage
        // accidental recapture under a new work ID.
        #[cfg(unix)]
        let retained_retry_work = plan.action == "upload"
            && plan.params["_nativeRetryPolicy"].is_object()
            && (exact_retry
                || self
                    .operations
                    .lock()
                    .ok()
                    .and_then(|operations| operations.get(id).and_then(|op| op.native_id.clone()))
                    .is_some());
        #[cfg(windows)]
        let retained_retry_work = plan.action == "upload"
            && self.ordinary_retry.get().is_some()
            && (exact_retry
                || (plan.captured.as_ref().is_some_and(|capture| {
                    capture["captureSource"]["stage"] == "awaiting_native_capture_receipt"
                }) && self.operations.lock().ok().is_some_and(|operations| {
                    operations
                        .get(id)
                        .is_some_and(|operation| operation.native_id.is_some())
                })));
        #[cfg(not(any(unix, windows)))]
        let retained_retry_work = false;
        #[cfg(windows)]
        if !retained_retry_work && plan.action == "upload" && self.engine.native_capture_supported()
        {
            if let Ok(mut operations) = self.operations.lock() {
                if let Some(operation) = operations.get_mut(id) {
                    operation.retry = None;
                }
            }
        }
        match result {
            Ok((state, native_failure)) => {
                if let Some(work) = &work {
                    trace.stage("finalize_tracking");
                    let finalized = async {
                        if plan.params.get("_nativeBatchPlanId").is_some() {
                            let finalized = self
                                .batch_runtime()?
                                .finalize_child(id, work, state == "completed")
                                .await;
                            if state == "completed" || finalized.is_err() {
                                return finalized;
                            }
                        }
                        if retained_retry_work && state != "completed" {
                            #[cfg(unix)]
                            if state == "failed" && plan.params.get("_nativeBatchPlanId").is_none()
                            {
                                let work_id = dto::id(work, "workId")?.to_owned();
                                let generation = work["generation"]
                                    .as_u64()
                                    .context("Missing captured generation")?;
                                let tracking = self.tracking.clone();
                                tokio::task::spawn_blocking(move || {
                                    tracking.release_failed_upload(&work_id, generation)
                                })
                                .await
                                .context("Failed upload release did not join")??;
                            }
                            return Ok(());
                        }
                        #[cfg(windows)]
                        if exact_retry && state == "completed" {
                            return self.acknowledge_windows_retry(&plan, work).await;
                        }
                        self.finalize_work(work, state == "completed").await
                    }
                    .await;
                    if finalized.is_err() {
                        self.lifetime
                            .finalization_blocked
                            .store(true, Ordering::Release);
                        self.patch_operation(id,json!({
                            "state":"failed","phase":"durable_finalization_required","canCancel":false,"canRetry":false,
                            "error":"The native operation is terminal but its tracking baseline could not be durably finalized. Keep QuickSave open.",
                        }));
                        trace.stage_failed();
                        trace.worker_result("failed");
                        return;
                    }
                }
                self.finish_with_message(
                    id,
                    &state,
                    matches!(state.as_str(), "failed" | "interrupted"),
                    native_failure.map(NativeUploadFailure::message),
                );
                trace.worker_result(&state);
            }
            Err(error) => {
                use quicksave_tracking::UploadPreparationFailure as Failure;
                let preparation = error.downcast_ref::<Failure>().copied();
                let reason = preparation.map(Failure::reason).or_else(|| {
                    error
                        .downcast_ref::<NativeUploadFailure>()
                        .copied()
                        .map(NativeUploadFailure::reason)
                });
                trace.stage_failed_with_reason(reason);
                if let Some(work) = &work {
                    trace.stage("finalize_tracking");
                    if !retained_retry_work && self.finalize_work(work, false).await.is_err() {
                        trace.stage_failed();
                        self.lifetime
                            .finalization_blocked
                            .store(true, Ordering::Release);
                        self.patch_operation(id, json!({"phase":"durable_finalization_required"}));
                    }
                }
                let failed = !self.cancelled(id);
                let state = if failed { "failed" } else { "cancelled" };
                // Retry the original interrupted job, not a rejected duplicate
                // or a ticket for a revision that needs fresh approval.
                if matches!(
                    preparation,
                    Some(Failure::WorkPending | Failure::RetainedWork | Failure::SourceDbRevision)
                ) {
                    if let Ok(mut operations) = self.operations.lock() {
                        if let Some(operation) = operations.get_mut(id) {
                            operation.retry = None;
                        }
                    }
                }
                self.finish_with_message(
                    id,
                    state,
                    failed,
                    failed.then(|| dto::engine_error(&error)),
                );
                trace.worker_result(state);
            }
        }
        guard.finalized = !self.lifetime.finalization_blocked.load(Ordering::Acquire);
    }

    async fn submit_and_monitor(
        &self,
        id: &str,
        plan: &mut RetryPlan,
        work: &mut Option<Value>,
        retry_native: Option<String>,
        pin: &mut Option<Arc<dyn SourceGuard>>,
        trace: &mut UploadTrace,
    ) -> Result<(String, Option<NativeUploadFailure>)> {
        if self.cancelled(id) {
            return Ok(("cancelled".into(), None));
        }
        ensure!(
            plan.scope == self.source_scope(&plan.params)?,
            "Approved source/provider scope changed before submission"
        );
        let provider = dto::id(&plan.params, "providerId")?.to_owned();
        #[cfg(any(unix, windows))]
        let restart_locator = if let Some(source) = plan.params["_nativeOrdinarySource"].as_str() {
            let original = retry_native
                .as_deref()
                .context("Original ordinary source ID is missing")?;
            ensure!(
                source == original,
                "Original ordinary source operation changed"
            );
            Some(
                self.read_ordinary_retry(original)
                    .await?
                    .context("Authenticated ordinary retry locator is missing")?,
            )
        } else {
            None
        };
        #[cfg(any(unix, windows))]
        if let Some(locator) = &restart_locator {
            locator.check_snapshot(&self.snapshot()?)?;
            ensure!(
                locator.scope() == plan.scope && locator.params() == plan.params && work.is_some(),
                "Original ordinary capture retry scope changed"
            );
        }
        #[cfg(any(unix, windows))]
        let is_restart = restart_locator.is_some();
        #[cfg(not(any(unix, windows)))]
        let is_restart = false;
        #[cfg(windows)]
        let windows_commit = is_restart.then(|| Arc::new(AtomicBool::new(false)));
        let access_id = if is_restart {
            retry_native.as_deref().unwrap_or(id)
        } else {
            id
        };
        let mut selection = plan.params.clone();
        let mut admitted_access = None;
        #[cfg(unix)]
        let mut reconcile_missing_catalog = false;
        if plan.action == "upload" {
            let software_id = dto::id(&plan.params, "softwareId")?.to_owned();
            let snapshot = self.snapshot()?;
            self.engine
                .cache_placements(snapshot["settings"].get("restorePlacements"));
            let initial = dto::software_record(&snapshot, &software_id)?.clone();
            trace.stage("pin_source");
            *pin = Some(self.pin(initial).await?);
            trace.stage("verify_provider");
            let write_access = if provider.starts_with("faststore-") {
                ensure!(
                    cfg!(all(
                        target_os = "macos",
                        debug_assertions,
                        feature = "faststore-staging"
                    )) && faststore_available()
                        && self.store.allows_live_provider_connections()
                        && self.engine.native_capture_supported()
                        && !is_restart
                        && retry_native.is_none()
                        && work.is_none()
                        && plan.captured.is_none()
                        && plan.params["_manualUploadScope"].as_str() == Some(plan.scope.as_str())
                        && plan.params.get("_nativeBatchPlanId").is_none()
                        && dto::provider_record(&snapshot, &provider)?["kind"] == "faststore"
                        && self.store.provider_writable(&provider)?,
                    quicksave_noland::ProviderProbeFailure::FastStoreTransferUnavailable
                );
                self.ensure_provider_health(&provider).await?;
                let read = self.access(&provider, access_id, false).await?;
                ensure!(
                    !read.read_only
                        && read
                            .managed
                            .as_ref()
                            .is_some_and(|a| a.binding().conditional_execution(&provider)),
                    quicksave_noland::ProviderProbeFailure::FastStoreTransferUnavailable
                );
                read
            } else {
                self.access(&provider, access_id, true).await?
            };
            #[cfg(unix)]
            if let Some(locator) = &restart_locator {
                trace.stage("retry_verify_provider_binding");
                locator.permit_provider(self.engine.retry_provider_binding(&write_access)?)?;
                trace.stage("verify_provider");
            }
            admitted_access = Some(write_access);
            // Fresh uploads use native repository admission, as in No Land,
            // rather than a separate health/catalog browse before admission.
            if is_restart {
                if let Err(error) = self.ensure_provider_health(&provider).await {
                    #[cfg(unix)]
                    {
                        use quicksave_noland::ProviderProbeFailure::MissingCatalogHead;

                        // Only the signed original retry can request reconciliation.
                        // The failed probe remains the profile's health result.
                        reconcile_missing_catalog = restart_locator.is_some()
                            && plan.params["_nativeRetryPolicy"].is_object()
                            && work.as_ref().is_some_and(|original| {
                                original["captureSource"]["stage"]
                                    == "awaiting_native_capture_receipt"
                            })
                            && error.downcast_ref() == Some(&MissingCatalogHead);
                        if !reconcile_missing_catalog {
                            return Err(error);
                        }
                    }
                    #[cfg(not(unix))]
                    return Err(error);
                }
                // Recovery health verification can refresh OAuth credentials.
                admitted_access = None;
            }
            trace.stage("prepare_capture");
            if work.is_none() {
                let expected = plan.params["_manualUploadRevision"].as_str();
                // No scan-wide gate. Only recheck an exact indexed capture
                // admission if this operation was approved with one.
                let early = if expected.is_some() {
                    self.review_manual_upload(&plan.params)
                        .await
                        .context(quicksave_tracking::UploadPreparationFailure::SourceDbRevision)?
                } else {
                    None
                };
                ensure!(
                    early.as_ref().map(|revision| revision.fingerprint.as_str()) == expected,
                    quicksave_tracking::UploadPreparationFailure::SourceDbRevision
                );
                let mut preparation =
                    dto::copy_fields(&plan.params, &["softwareId", "providerId", "fileIds"]);
                #[cfg(any(unix, windows))]
                if retry_native.is_none()
                    && plan.captured.is_none()
                    && plan.params.get("_manualUploadScope").is_some()
                    && plan.params.get("_nativeBatchPlanId").is_none()
                    && self.engine.native_capture_supported()
                {
                    preparation["_freshUpload"] = json!(true);
                }
                let begin = self
                    .tracking_call(
                        if self.engine.native_capture_supported() {
                            "prepare_upload_scope"
                        } else {
                            "begin_upload"
                        },
                        preparation,
                    )
                    .await?;
                *work = Some(begin);
                if let Some(early) = early {
                    let captured = work.as_ref().unwrap();
                    ensure!(
                        captured["automatic"] == false
                            && captured["captureSource"]["stage"]
                                == "awaiting_native_capture_receipt"
                            && captured["captureSource"]["snapshotIdentity"]
                                == early.snapshot_identity,
                        quicksave_tracking::UploadPreparationFailure::SourceDbRevision
                    );
                }
            }
            let captured = work.as_ref().unwrap();
            dto::bounded(captured, dto::MAX_WORK_BYTES)?;
            if provider.starts_with("faststore-") {
                ensure!(
                    captured["automatic"] == false
                        && captured["captureSource"]["stage"] == "awaiting_native_capture_receipt",
                    quicksave_noland::ProviderProbeFailure::FastStoreTransferUnavailable
                );
            }
            ensure!(
                captured["softwareId"] == software_id && captured["providerId"] == provider,
                "Captured upload scope mismatch"
            );
            dto::id(captured, "workId")?;
            ensure!(
                captured["generation"].as_u64().is_some() && captured["captureSource"].is_object(),
                "Captured upload proof is incomplete"
            );
            let empty_native_batch = if captured["fileIds"].as_array().is_some_and(Vec::is_empty)
                && plan.params.get("_nativeBatchPlanId").is_some()
            {
                self.batch_runtime()?.check_empty_child_work(id, captured)?;
                true
            } else {
                false
            };
            ensure!(
                captured["fileIds"].as_array().is_some_and(|ids|
                    ids.len() <= 250_000 && (!ids.is_empty() || empty_native_batch
                        || self.engine.native_capture_supported()
                            && captured["captureSource"]["selectionKind"] == "full_scope"
                            && captured["captureSource"]["metadataSelection"]["nodeCount"] == 0
                            && captured["captureSource"]["expectedFullScope"].is_object())),
                "Exact captured nodes or the original native whole-snapshot authority are required; an empty list is not permission"
            );
            if let Some(original) = &plan.captured {
                ensure!(
                    original["selectionDigest"] == dto::fingerprint(&captured["fileIds"])?
                        && original["captureSource"]["snapshotIdentity"]
                            == captured["captureSource"]["snapshotIdentity"],
                    "Retry source contents changed; obtain approval for a new upload instead"
                );
            }
            let snapshot = self.snapshot()?;
            let record = dto::software_record(&snapshot, &software_id)?;
            ensure!(
                record["tracked"] == true
                    && native::authority_roots(captured)? == native::authority_roots(record)?,
                "Captured native root/allowlist scope changed"
            );
            trace.stage("register_capture_scope");
            // Windows retry uses its existing signed plan and held approved
            // roots, not a fresh engine inventory of today's selected leaves.
            if !cfg!(windows) || !is_restart {
                let registration = native::upload_registration(
                    record,
                    &provider,
                    plan.params["_manualUploadRevision"].as_str(),
                )?;
                #[cfg(unix)]
                if plan.params.get("_nativeBatchPlanId").is_some() {
                    self.engine
                        .register_group_child(dto::canonical_operation_uuid(id)?, registration)
                        .await
                        .map_err(|error| anyhow!(dto::engine_error(&error)))?;
                } else {
                    self.engine_call("register", None, registration).await?;
                }
                #[cfg(not(unix))]
                self.engine_call("register", None, registration).await?;
            }
            plan.captured = Some(capture_summary(captured, &plan.params)?);
            #[cfg(unix)]
            if self.ordinary_retry.get().is_some()
                && plan.params["_nativeRetryPolicy"].is_object()
                && plan.params.get("_nativeBatchPlanId").is_none()
            {
                if let Some(summary) = plan.captured.as_mut().and_then(Value::as_object_mut) {
                    summary.remove("fileIds");
                }
            }
            let retained = retain_retry(plan);
            if retained.is_none() {
                plan.captured = None;
            }
            if let Ok(mut operations) = self.operations.lock() {
                if let Some(operation) = operations.get_mut(id) {
                    operation.retry = retained;
                }
            }
            selection = captured.clone();
        }
        if self.cancelled(id) {
            return Ok(("cancelled".into(), None));
        }
        trace.stage("verify_publication_authority");
        let access = match admitted_access {
            Some(access) => access,
            None => {
                self.access(&provider, access_id, plan.action != "download")
                    .await?
            }
        };
        #[cfg(unix)]
        if let Some(locator) = &restart_locator {
            // Health verification can refresh OAuth. Check the exact access
            // used for recovery before rebuilding the frozen capture lease.
            trace.stage("retry_verify_provider_binding");
            locator.permit_provider(self.engine.retry_provider_binding(&access)?)?;
        }
        if let Some(proofs) = plan.params.get("_approvedPaths") {
            selection["_approvedPaths"] = proofs.clone();
        }
        if let Some(work) = work
            .as_ref()
            .filter(|work| work["automatic"] == true && !is_restart)
        {
            // On restart no volatile scheduler flight exists yet. Admission,
            // audit and first receipt use the exact signed autosave work/grants.
            self.tracking_call("verify_autosave_work", work.clone())
                .await?;
        }
        let mut publication_lease = None;
        let publication_guard = if plan.action == "upload" {
            let (guard, lease) = self.publication_guard(
                id,
                plan,
                work.as_ref().unwrap(),
                pin.as_ref().unwrap().clone(),
            );
            publication_lease = Some(lease);
            Some(guard)
        } else if plan.action == "delete" && retry_native.is_none() {
            // delete_guarded checks this at submission and owns it until release.
            Some(self.restore_publication_guard(id, plan))
        } else if matches!(plan.action.as_str(), "download" | "delete") {
            let guard = self.restore_publication_guard(id, plan);
            Self::check_publication_guard(&guard).await?;
            Some(guard)
        } else {
            None
        };
        selection["operationId"] = json!(id);
        #[cfg(unix)]
        let retry_operation = Uuid::parse_str(retry_native.as_deref().unwrap_or(id))?;
        #[cfg(unix)]
        let retry_attempt = if plan.action == "upload"
            && self.engine.retry_storage_supported()
            && retry_native.is_some()
            && plan.params["_nativeRetryPolicy"].is_object()
            && work.as_ref().is_some_and(|work| {
                work["captureSource"]["stage"] == "awaiting_native_capture_receipt"
            }) {
            trace.stage("retry_load_source_record");
            let epoch = self.retry_authorities.epoch()?;
            let original_work = work.as_ref().unwrap();
            let record =
                dto::software_record(&self.snapshot()?, dto::id(original_work, "softwareId")?)?
                    .clone();
            trace.stage("retry_verify_native_roots");
            let roots = self
                .engine
                .retry_roots_fingerprint(capture::source_app_key(original_work)?)?;
            trace.stage("prepare_retry_authority");
            let attempt = retry_authority::prepare(
                self.tracking.clone(),
                record,
                original_work.clone(),
                retry_operation,
                roots,
                self.engine.retry_provider_binding(&access)?,
                plan.params["_nativeRetryPolicy"].clone(),
                pin.as_ref().unwrap().clone(),
            )
            .await?;
            trace.stage("retry_register_lease");
            // Register before binding, so mutations revoke an in-flight admission.
            let admission = self
                .retry_authorities
                .register(epoch, &attempt.approval)
                .and_then(|()| {
                    self.engine
                        .bind_retry_operation(retry_operation, attempt.approval.clone())
                });
            if let Err(error) = admission {
                attempt.revoke();
                return Err(error);
            }
            if self.cancelled(id) {
                attempt.revoke();
            }
            Some(attempt)
        } else {
            None
        };
        let native_publication_guard = publication_guard.as_ref().map(|guard| {
            #[cfg(unix)]
            if let Some(attempt) = &retry_attempt {
                return attempt.guard(guard.clone());
            }
            guard.clone()
        });
        trace.stage("submit_native_transfer");
        let submission = async {
            #[cfg(windows)]
            if let Some(locator) = &restart_locator {
                let record =
                    dto::software_record(&self.snapshot()?, dto::id(&plan.params, "softwareId")?)?
                        .clone();
                let tracking = self.tracking.clone();
                let locator = locator.clone();
                let committed = windows_commit.as_ref().unwrap().clone();
                let (original, controller) = tokio::task::spawn_blocking(move || -> Result<_> {
                    let original = locator.original(tracking.as_ref(), &record)?;
                    let controller = windows_retry::RecoveredController::new(
                        tracking,
                        original.clone(),
                        committed,
                    )?;
                    Ok((original, Arc::new(controller)))
                })
                .await
                .context("Original Windows capture reader did not join")?
                .map_err(|_| {
                    anyhow!("The original native Tracker work could not be authenticated")
                })?;
                let guard = trace.watch_native_guard(publication_guard.as_ref().unwrap().clone());
                return self
                    .engine
                    .retry_windows_capture(
                        access,
                        Uuid::parse_str(access_id)?,
                        original,
                        guard,
                        controller,
                    )
                    .await
                    .map_err(|error| anyhow!(dto::engine_error(&error)));
            }
            #[cfg(unix)]
            if let Some(locator) = &restart_locator {
                let attempt = retry_attempt
                    .as_ref()
                    .context("Exact restart has no native attempt lease")?;
                trace.stage("retry_verify_frozen_work");
                let check = locator.clone();
                let original = attempt.original.clone();
                tokio::task::spawn_blocking(move || {
                    check.check_work(&original).map(|_| ()).map_err(|error| {
                        NativeUploadFailure::RetryCaptureUnverified.at_admission(&error)
                    })
                })
                .await
                .map_err(|_| NativeUploadFailure::RetryCaptureUnverified)??;
                trace.stage("retry_reattach_native_capture");
                let guard =
                    trace.watch_native_guard(native_publication_guard.as_ref().unwrap().clone());
                return self
                    .engine
                    .retry_recovered_ordinary_capture(
                        access,
                        locator.binding.clone(),
                        attempt.original.clone(),
                        self.tracking.clone(),
                        guard,
                        reconcile_missing_catalog,
                    )
                    .await;
            }
            let submitted = if let Some(original) = retry_native.as_deref() {
                self.engine_call("reattach", Some(access), json!({"operationId":original}))
                    .await?;
                if let Some(guard) = &native_publication_guard {
                    self.engine
                        .retry_guarded(original, trace.watch_native_guard(guard.clone()))
                        .await
                        .map_err(|error| anyhow!(dto::engine_error(&error)))?
                } else {
                    self.engine_call("retry", None, json!({"operationId":original}))
                        .await?
                }
            } else if plan.action == "download" {
                // The engine accepts only the frozen plan capability, never a
                // second destination, provider, or file selection on execution.
                let selection = dto::copy_fields(
                    &selection,
                    &[
                        "restorePreviewId",
                        "overwriteAcknowledgement",
                        "deletionAcknowledgement",
                        "operationId",
                        "_approvedPaths",
                    ],
                );
                self.engine
                    .download_guarded(
                        access,
                        selection,
                        publication_guard.as_ref().unwrap().clone(),
                    )
                    .await
                    .map_err(|error| anyhow!(dto::engine_error(&error)))?
            } else if plan.action == "delete" {
                self.engine
                    .delete_guarded(
                        access,
                        selection,
                        publication_guard.as_ref().unwrap().clone(),
                    )
                    .await
                    .map_err(|error| anyhow!(dto::engine_error(&error)))?
            } else if let Some(guard) = &native_publication_guard {
                let guard = trace.watch_native_guard(guard.clone());
                #[cfg(unix)]
                if plan.action == "upload"
                    && plan.params.get("_manualUploadScope").is_some()
                    && plan.params.get("_nativeBatchPlanId").is_none()
                {
                    selection["_useCurrentDatabaseSelection"] = json!(true);
                }
                #[cfg(any(unix, windows))]
                let result =
                    if selection["captureSource"]["stage"] == "awaiting_native_capture_receipt" {
                        let controller =
                            capture::CaptureController::new(self.tracking.clone(), &selection)?;
                        #[cfg(unix)]
                        let controller = match &retry_attempt {
                            Some(attempt) => controller.with_original(attempt.original.clone()),
                            None => controller,
                        };
                        let controller = Arc::new(controller);
                        self.engine
                            .upload_captured_guarded(access, selection, guard, controller)
                            .await
                    } else {
                        self.engine.upload_guarded(access, selection, guard).await
                    };
                #[cfg(not(any(unix, windows)))]
                let result = self.engine.upload_guarded(access, selection, guard).await;
                result.map_err(|error| {
                    if dto::engine_error(&error) == dto::NATIVE_FAILURE {
                        NativeUploadFailure::SubmissionUnverified
                            .at_admission(&error)
                            .into()
                    } else {
                        error
                    }
                })?
            } else {
                self.engine_call(&plan.action, Some(access), selection)
                    .await?
            };
            Ok::<Value, anyhow::Error>(submitted)
        }
        .await;
        let submitted = match submission {
            Ok(submitted) => submitted,
            Err(error) => {
                #[cfg(unix)]
                if let Some(attempt) = &retry_attempt {
                    attempt.revoke();
                    if self
                        .engine
                        .release_retry_operation(retry_operation)
                        .is_err()
                    {
                        self.lifetime
                            .finalization_blocked
                            .store(true, Ordering::Release);
                    }
                }
                return Err(error);
            }
        };
        let _publication_lease = publication_lease;
        dto::bounded(&submitted, 16 * 1024)?;
        let native_id = dto::id(&submitted, "operationId")?.to_owned();
        #[cfg(windows)]
        if is_restart {
            ensure!(
                native_id == access_id,
                "Windows retry changed the original native operation ID"
            );
        }
        {
            let mut operations = self
                .operations
                .lock()
                .map_err(|_| anyhow!("Operation state lock failed"))?;
            let operation = operations
                .get_mut(id)
                .ok_or_else(|| anyhow!("Operation admission disappeared"))?;
            operation.native_id = Some(native_id.clone());
        }
        self.patch_operation(
            id,
            json!({"state":"running","phase":"native_operation","canCancel":true}),
        );
        trace.stage("native_transfer");
        // Cancellation during submission precedes installation of native_id.
        // Later requests go directly to the source owner via cancel().
        if self.cancelled(id) {
            #[cfg(unix)]
            if let Some(attempt) = &retry_attempt {
                attempt.revoke();
            }
            trace.native_cancel_requested(NativeCancelCause::Requested);
            let _ = self
                .engine_call("cancel", None, json!({"operationId":native_id}))
                .await;
        }
        loop {
            match self
                .engine_call("joined_status", None, json!({"operationId":native_id}))
                .await
            {
                Ok(value) => {
                    let projected = dto::engine_activity(&value);
                    #[cfg(windows)]
                    let projected = projected.and_then(|status| {
                        ensure!(
                            !is_restart
                                || (status["id"] == native_id && status["kind"] == "upload"),
                            "Windows capture status differs from the original native operation"
                        );
                        Ok(status)
                    });
                    let Ok(mut status) = projected else {
                        trace.status_unavailable(StatusOutage::InvalidProjection);
                        self.patch_operation(id,json!({"phase":"native_status_unavailable","error":"The native journal returned an invalid projection; keep QuickSave open."}));
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    };
                    trace.status_available();
                    status["id"] = json!(id);
                    if let Ok(operations) = self.operations.lock() {
                        if operations
                            .get(id)
                            .is_some_and(|operation| operation.activity["kind"] == "autosave")
                        {
                            status["kind"] = json!("autosave");
                        }
                    }
                    // An upload's source journal may be terminal before the
                    // exact capture receipt and Tracker finalization are verified.
                    let state = status["state"].as_str().unwrap();
                    let terminal = dto::terminal(&status);
                    let native_failure =
                        (plan.action == "upload" && state == "failed").then(|| {
                            status["error"]
                                .as_str()
                                .and_then(NativeUploadFailure::from_message)
                                .unwrap_or(NativeUploadFailure::Unknown)
                        });
                    if terminal {
                        trace.native_terminal(state, native_failure);
                    }
                    let mut projection = status.clone();
                    if terminal && plan.action == "upload" {
                        projection["state"] = json!("running");
                        projection["phase"] = json!("verifying_native_completion");
                        projection["canCancel"] = json!(false);
                        projection["canRetry"] = json!(false);
                        projection["finishedAt"] = Value::Null;
                    }
                    self.patch_operation(id, projection);
                    if terminal {
                        // NativeEngine masks terminal rows until the source owner
                        // has joined. Revoke the lease before releasing its files.
                        #[cfg(unix)]
                        if let Some(attempt) = &retry_attempt {
                            let valid = attempt.stop();
                            if let Err(error) = self.engine.release_retry_operation(retry_operation)
                            {
                                self.lifetime
                                    .finalization_blocked
                                    .store(true, Ordering::Release);
                                return Err(error);
                            }
                            ensure!(
                                state != "completed" || valid,
                                "Original retry authority was revoked during capture"
                            );
                        }
                        let completed = state == "completed";
                        #[cfg(windows)]
                        if completed
                            && plan.action == "upload"
                            && self.engine.native_capture_supported()
                        {
                            // A completed source row cannot be retried even if
                            // the following receipt/Tracker barrier fails.
                            if let Ok(mut operations) = self.operations.lock() {
                                if let Some(operation) = operations.get_mut(id) {
                                    operation.retry = None;
                                }
                            }
                        }
                        if completed {
                            trace.stage("verify_post_native_authority");
                        }
                        if completed {
                            if let Some(guard) = &publication_guard {
                                Self::check_publication_guard(guard).await?;
                            }
                            // A changed record must never acknowledge a newer
                            // or differently authorized tracking generation.
                            ensure!(
                                plan.scope == self.source_scope(&plan.params)?,
                                "Source/provider authority changed during upload"
                            );
                            if plan.action == "download" {
                                if let Some(hints) = plan.params["_rememberPlacements"].as_object()
                                {
                                    for (key, value) in hints {
                                        if let Some(relative) = value.as_str() {
                                            // The transaction has committed. A preference write
                                            // failure cannot turn it into a failed transfer.
                                            if self.store.remember_placement(key, relative).is_err()
                                            {
                                                self.patch_operation(
                                                    id,
                                                    json!({"placementRemembered":false}),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            if plan.action == "upload"
                                && self.engine.native_capture_supported()
                                && plan.params.get("_nativeBatchPlanId").is_none()
                            {
                                trace.stage("verify_capture_receipt");
                                #[cfg(unix)]
                                if let Some(locator) = &restart_locator {
                                    self.engine
                                        .verify_ordinary_retry_commit(&locator.binding)
                                        .await
                                        .context(dto::UNVERIFIED_CAPTURE_COMPLETION)?;
                                }
                                self.verify_native_capture_completion(&native_id, work.as_ref())
                                    .await
                                    .context(dto::UNVERIFIED_CAPTURE_COMPLETION)?;
                                if let Some(guard) = &publication_guard {
                                    trace.stage("recheck_post_native_authority");
                                    Self::check_publication_guard(guard).await?;
                                }
                                #[cfg(windows)]
                                if let Some(committed) = &windows_commit {
                                    committed.store(true, Ordering::Release);
                                }
                            }
                        }
                        return Ok((state.to_owned(), native_failure));
                    }
                }
                Err(_) => {
                    // Unknown status is NOT terminal failure/success. Keep
                    // admission/close protection until the journal recovers.
                    trace.status_unavailable(StatusOutage::Unavailable);
                    self.patch_operation(id,json!({"phase":"native_status_unavailable","error":"The native journal is temporarily unavailable; keep QuickSave open."}));
                }
            }
            // Back off only if the joined operation has no usable terminal row.
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn prepare_delete(&self, params: Value) -> Result<Value> {
        // Both native engines hold one plan. Invalidate before awaiting its
        // replacement, including when the new review fails or is cancelled.
        let _active = Active::acquire(&self.lifetime, true)?;
        self.deletion_preview
            .lock()
            .map_err(|_| anyhow!("Deletion preview lock failed"))?
            .take();
        let provider = dto::id(&params, "providerId")?.to_owned();
        let provider_scope = self.deletion_provider_scope(&provider)?;
        let created = Instant::now();
        let access = self
            .access(&provider, &Uuid::new_v4().to_string(), true)
            .await?;
        let raw = self
            .engine_call("preview_delete", Some(access), params.clone())
            .await?;
        let summaries = dto::deletion_dependencies(&raw, &params)?;
        let dependency_count = summaries.len();
        let mut summary = dto::copy_fields(
            &raw,
            &[
                "previewId",
                "fileCount",
                "items",
                "logicalBytes",
                "physicalBytes",
                "packCount",
                "objectCount",
                "retainsSharedPacks",
            ],
        );
        summary["providerId"] = json!(provider);
        summary["bundleId"] = params["bundleId"].clone();
        summary["entireApplication"] = json!(params["entireApplication"] == true);
        summary["appId"] = params["appId"].clone();
        summary["dependentBundles"] = json!(summaries);
        summary["dependentBundleCount"] = json!(dependency_count);
        summary["affectedBundles"] = raw["affectedBundles"].clone();
        summary["planDigest"] = raw["planDigest"].clone();
        summary["frozenPlanFingerprint"] = json!(dto::fingerprint(&raw)?);
        let selected = if params["entireApplication"] == true {
            "all cloud backups".to_owned()
        } else {
            format!("cloud backup {}", dto::id(&params, "bundleId")?)
        };
        summary["summary"] = json!(format!(
            "Delete {} for application {}; {} item(s), {} logical bytes, {} physical bytes, {} dependent backup(s). Local originals are kept.",
            selected,dto::id(&params,"appId")?,
            raw["items"], raw["logicalBytes"], raw["physicalBytes"], dependency_count,
        ));
        dto::bounded(&summary, dto::MAX_OUTPUT_BYTES)?;
        ensure!(
            provider_scope == self.deletion_provider_scope(&provider)?
                && created.elapsed() < PREVIEW_LIFETIME,
            "Deletion preview scope changed or expired"
        );
        *self
            .deletion_preview
            .lock()
            .map_err(|_| anyhow!("Deletion preview lock failed"))? = Some(Preview {
            provider_id: provider,
            provider_scope,
            summary: summary.clone(),
            created,
        });
        Ok(summary)
    }

    fn deletion_provider_scope(&self, provider: &str) -> Result<String> {
        let profile = self.store.provider_profile(provider)?;
        dto::fingerprint(&json!([
            provider_health_scope(&profile)?,
            profile["readOnly"],
            profile["origin"]
        ]))
    }

    fn preview(&self, provider: &str, id: &str) -> Result<Preview> {
        let scope = self.deletion_provider_scope(provider)?;
        let pending = self
            .deletion_preview
            .lock()
            .map_err(|_| anyhow!("Deletion preview lock failed"))?;
        Self::checked_preview(pending.as_ref(), provider, id, &scope).cloned()
    }

    fn checked_preview<'a>(
        pending: Option<&'a Preview>,
        provider: &str,
        id: &str,
        scope: &str,
    ) -> Result<&'a Preview> {
        let preview = pending
            .context("Create a fresh deletion preview before requesting native confirmation")?;
        ensure!(
            preview.summary["previewId"] == id
                && preview.provider_id == provider
                && preview.provider_scope == scope
                && preview.created.elapsed() < PREVIEW_LIFETIME,
            "Deletion preview scope changed or expired; create a new preview"
        );
        Ok(preview)
    }

    // The source owns live progress. Only the desktop handoff can expose
    // terminal state after the original Tracker generation is acknowledged.
    fn display_progress(activity: &mut Value, source: &Value) {
        if activity["phase"] != "native_operation" || dto::terminal(source) {
            return;
        }
        for key in [
            "phase",
            "completedBytes",
            "totalBytes",
            "completedFiles",
            "totalFiles",
            "diagnostics",
            "canCancel",
        ] {
            if let Some(value) = source.get(key) {
                activity[key] = value.clone();
            }
        }
    }

    async fn operation(&self, id: &str) -> Result<Value> {
        dto::canonical_operation_uuid(id)?;
        if let Some(batch) = self.batch.get().filter(|batch| batch.has_batch(id)) {
            return batch.operation(id).await;
        }
        let local = self
            .operations
            .lock()
            .map_err(|_| anyhow!("Operation state lock failed"))?
            .get(id)
            .map(|operation| (operation.activity.clone(), operation.native_id.clone()));
        if let Some((mut value, native)) = local {
            if let Some(native) = native.filter(|_| value["phase"] == "native_operation") {
                match self
                    .engine_call("status", None, json!({"operationId":native}))
                    .await
                    .and_then(|status| dto::engine_activity(&status))
                {
                    Ok(status) => Self::display_progress(&mut value, &status),
                    Err(_) => value["phase"] = json!("native_status_unavailable"),
                }
            }
            return dto::activity(&value);
        }
        let value = self
            .engine_call("status", None, json!({"operationId":id}))
            .await?;
        ensure!(
            value["id"] == id,
            "Native status did not match the requested operation"
        );
        let value = dto::engine_activity(&value)?;
        #[cfg(any(unix, windows))]
        let value = self.project_ordinary_retry(value).await;
        dto::activity(&value)
    }

    #[cfg(any(unix, windows))]
    async fn project_ordinary_retry(&self, mut value: Value) -> Value {
        if self.ordinary_retry.get().is_none() {
            return value;
        }
        if value["kind"] == "upload" && value["state"] == "completed" {
            // Completed native uploads cannot restart a transfer. The exact
            // local locator and pending Tracker reference can offer verification.
            value["canRetry"] = json!(false);
            if let Some(id) = value["id"].as_str() {
                if let Ok(Some(locator)) = self.read_ordinary_retry(id).await {
                    let pending = self.snapshot().and_then(|snapshot| {
                        #[cfg(unix)]
                        let hint = unix_completion::pending_completion_hint(&locator, &snapshot);
                        #[cfg(windows)]
                        let hint = locator.pending_completion_hint(&snapshot);
                        hint
                    });
                    if matches!(pending, Ok(true)) {
                        value["kind"] = json!(locator.kind());
                        value["providerId"] = locator.binding["providerId"].clone();
                        value["softwareId"] = locator.binding["softwareId"].clone();
                        value["phase"] = json!("reconciling");
                        value["canRetry"] = json!(true);
                        value["completionOnly"] = json!(true);
                    }
                }
            }
            return value;
        }
        if value["kind"] == "upload"
            && matches!(
                value["state"].as_str(),
                Some("failed" | "cancelled" | "interrupted")
            )
        {
            let Some(id) = value["id"].as_str() else {
                return value;
            };
            match self.read_ordinary_retry(id).await {
                Ok(Some(locator)) => {
                    let allowed = self
                        .snapshot()
                        .and_then(|snapshot| {
                            locator.check_snapshot(&snapshot)?;
                            #[cfg(unix)]
                            {
                                let software = dto::id(&locator.binding, "softwareId")?;
                                let provider = dto::id(&locator.binding, "providerId")?;
                                let record = dto::software_record(&snapshot, software)?;
                                ensure!(
                                    ordinary_retry::pending_reference(record, provider)
                                        .is_some_and(|reference| reference["scope"]["workId"]
                                            == locator.binding["capture"]["workId"]),
                                    "Original capture was replaced"
                                );
                            }
                            Ok(())
                        })
                        .is_ok();
                    #[cfg(windows)]
                    let allowed = allowed
                        && match Uuid::parse_str(id) {
                            Ok(id) => self
                                .engine
                                .original_capture_retryable(id)
                                .await
                                .unwrap_or(false),
                            Err(_) => false,
                        };
                    value["kind"] = json!(locator.kind());
                    value["providerId"] = locator.binding["providerId"].clone();
                    value["softwareId"] = locator.binding["softwareId"].clone();
                    value["canRetry"] = json!(allowed);
                }
                // No authenticated locator means that this historical row does
                // not grant ordinary restart, even if its old access was cached.
                Ok(None) | Err(_) => value["canRetry"] = json!(false),
            }
        }
        value
    }

    async fn activities(&self) -> Result<Vec<Value>> {
        ensure!(
            !self.history_initialization_failed.load(Ordering::Acquire),
            "Native history is unavailable; no existing work was discarded"
        );
        let mut known = BTreeMap::new();
        let mut values = self
            .operations
            .lock()
            .map_err(|_| anyhow!("Operation state lock failed"))?
            .values()
            .enumerate()
            .map(|(index, operation)| {
                if let Some(id) = &operation.native_id {
                    known.insert(id.clone(), index);
                }
                operation.activity.clone()
            })
            .collect::<Vec<_>>();
        if let Some(batch) = self.batch.get() {
            // Durable groups must be discoverable after restart, not hidden
            // behind renderer-local remembered IDs. Corrupt/unbound journals
            // are errors, never silently omitted unfinished work.
            let groups = batch.recent_activity(dto::MAX_ACTIVITY).await?;
            for group in groups {
                let group = dto::activity(&group)?;
                if !values.iter().any(|value| value["id"] == group["id"]) {
                    values.push(group);
                }
            }
        }
        if let Ok(recent) = self.engine_call("recent", None, json!({})).await {
            if let Some(recent) = recent
                .as_array()
                .or_else(|| recent.get("activity").and_then(Value::as_array))
            {
                for value in recent.iter().take(dto::MAX_ACTIVITY) {
                    if let Some(&index) = value["id"].as_str().and_then(|id| known.get(id)) {
                        if values[index]["phase"] == "native_operation" {
                            if let Ok(status) = dto::engine_activity(value) {
                                Self::display_progress(&mut values[index], &status);
                            }
                        }
                        continue;
                    }
                    if let Ok(value) = dto::engine_activity(value) {
                        #[cfg(any(unix, windows))]
                        let value = self.project_ordinary_retry(value).await;
                        values.push(value);
                    }
                }
            }
        }
        values.sort_by(|a, b| b["startedAt"].as_str().cmp(&a["startedAt"].as_str()));
        values.truncate(dto::MAX_ACTIVITY);
        values.iter().map(dto::activity).collect()
    }

    async fn cancel(&self, id: &str) -> Result<Value> {
        dto::canonical_operation_uuid(id)?;
        if let Some(batch) = self.batch.get().filter(|batch| batch.has_batch(id)) {
            return batch.cancel(id).await;
        }
        let native_id = {
            let mut operations = self
                .operations
                .lock()
                .map_err(|_| anyhow!("Operation state lock failed"))?;
            if let Some(operation) = operations.get_mut(id) {
                ensure!(
                    !dto::terminal(&operation.activity),
                    "The operation is already terminal"
                );
                ensure!(
                    operation.activity["canCancel"] == true,
                    "The native operation cannot be cancelled in its current phase"
                );
                operation.cancelled = true;
                operation.native_id.clone()
            } else {
                Some(id.to_owned())
            }
        };
        #[cfg(unix)]
        {
            if let Ok(operation) = Uuid::parse_str(id) {
                self.retry_authorities.revoke_operation(operation)?;
            }
            if let Some(operation) = native_id.as_deref().and_then(|id| Uuid::parse_str(id).ok()) {
                self.retry_authorities.revoke_operation(operation)?;
            }
        }
        if let Some(native_id) = native_id {
            self.engine_call("cancel", None, json!({"operationId":native_id}))
                .await?;
        }
        self.operation(id).await
    }

    async fn retry(
        &self,
        id: &str,
        #[cfg(any(unix, windows))] approved_completion_only: Option<bool>,
    ) -> Result<Value> {
        dto::canonical_operation_uuid(id)?;
        if let Some(batch) = self.batch.get().filter(|batch| batch.has_batch(id)) {
            return batch.retry(id);
        }
        let known = self
            .operations
            .lock()
            .map_err(|_| anyhow!("Operation state lock failed"))?
            .get(id)
            .map(|original| {
                (
                    original.retry.clone(),
                    original_retry_source(original),
                    original.activity["state"].clone(),
                )
            });
        if let Some((_, _, state)) = &known {
            ensure!(
                matches!(state.as_str(), Some("failed" | "cancelled" | "interrupted")),
                "Only failed, cancelled or interrupted operations can be retried"
            );
        }
        #[cfg(any(unix, windows))]
        {
            let source = known
                .as_ref()
                .and_then(|(_, native_id, _)| native_id.as_deref())
                .unwrap_or(id);
            if let Some(locator) = self.read_ordinary_retry(source).await? {
                return self
                    .dispatch_ordinary_retry(
                        source,
                        locator,
                        #[cfg(any(unix, windows))]
                        approved_completion_only,
                    )
                    .await;
            }
            #[cfg(any(unix, windows))]
            ensure!(
                approved_completion_only != Some(true),
                "Original capture completion locator is missing"
            );
            ensure!(
                !known
                    .as_ref()
                    .and_then(|(plan, _, _)| plan.as_ref())
                    .is_some_and(|plan| plan.params["_nativeOrdinarySource"].is_string()),
                "Authenticated ordinary retry locator is missing"
            );
        }
        let (plan, native_id, _) = known.context("This retry has no authenticated original capture plan. Start a newly approved operation; the saved cloud history is unchanged.")?;
        let mut plan =
            plan.ok_or_else(|| anyhow!("This operation has no retryable storage plan"))?;
        #[cfg(windows)]
        ensure!(
            plan.action != "upload" || !self.engine.native_capture_supported(),
            "The original Windows capture has no authenticated restart locator"
        );
        ensure!(plan.action != "download","Restore retry is unsupported while retained outputs cannot be safely reused; choose a new native-confirmed empty destination.");
        ensure!(
            plan.scope == self.source_scope(&plan.params)?,
            "The original approved provider/root scope changed; obtain a new native approval"
        );
        #[cfg(unix)]
        ensure!(native_id.is_some() || plan.captured.is_none() || !plan.params["_nativeRetryPolicy"].is_object(),
            "The original native capture has no retryable source operation; a new capture requires separate approval");
        if let Some(captured) = &plan.captured {
            // Freeze the actual original logical file selection, including the
            // original full-software enumeration. A retry cannot add new files.
            if captured["fileIds"].is_array() {
                plan.params["fileIds"] = captured["fileIds"].clone();
            }
        }
        let kind = match plan.action.as_str() {
            "upload" => "upload",
            "download" => "download",
            "delete" => "delete",
            _ => bail!("This operation cannot be retried"),
        };
        #[cfg(unix)]
        let original_work = if plan.action == "upload"
            && native_id.is_some()
            && plan.params["_nativeRetryPolicy"].is_object()
        {
            let captured = plan
                .captured
                .as_ref()
                .context("Original retry capture identity missing")?;
            let work_id = dto::id(captured, "workId")?.to_owned();
            let generation = captured["generation"]
                .as_u64()
                .context("Original retry generation missing")?;
            let record =
                dto::software_record(&self.snapshot()?, dto::id(&plan.params, "softwareId")?)?
                    .clone();
            let tracking = self.tracking.clone();
            Some(
                tokio::task::spawn_blocking(move || -> Result<Value> {
                    let original = tracking.original_work(&record, &work_id, generation)?;
                    original.revalidate()?;
                    original.work()
                })
                .await
                .context("Original retry work reader did not join")??,
            )
        } else {
            None
        };
        #[cfg(not(unix))]
        let original_work = None;
        // Legacy retry retains its original path. V4 never calls begin_upload
        // for a replacement work token or silently captures a newer revision.
        self.start_operation(
            kind,
            &plan.action,
            plan.params,
            original_work,
            native_id,
            plan.captured,
        )
    }

    async fn autosave_worker(
        weak: Weak<Self>,
        mut receiver: mpsc::Receiver<QueueItem>,
        mut stop: oneshot::Receiver<()>,
    ) {
        loop {
            let item = tokio::select! {
                biased;
                _ = &mut stop => break,
                request = receiver.recv() => match request {Some(request)=>request,None=>break},
            };
            let (request, bytes) = match item {
                QueueItem::Work(request, bytes) => (request, bytes),
                QueueItem::Barrier(ack) => {
                    let _ = ack.send(());
                    continue;
                }
            };
            let Some(service) = weak.upgrade() else { break };
            // Protect the handoff before reducing the queue close counter.
            service.lifetime.active.fetch_add(1, Ordering::SeqCst);
            service.lifetime.queued.fetch_sub(1, Ordering::SeqCst);
            service
                .lifetime
                .queued_bytes
                .fetch_sub(bytes, Ordering::SeqCst);
            let handoff = Active {
                lifetime: service.lifetime.clone(),
                admitted: false,
            };
            let params = dto::copy_fields(&request, &["softwareId", "providerId"]);
            let result = async {
                dto::id(&request, "workId")?;
                dto::id(&request, "softwareId")?;
                dto::id(&request, "providerId")?;
                // Tracker validates persistent device-vault grants at startup
                // and before enqueue. Recheck again off the notify callback.
                service
                    .tracking_call("verify_autosave_work", request.clone())
                    .await?;
                service.start_operation(
                    "autosave",
                    "upload",
                    params,
                    Some(request.clone()),
                    None,
                    None,
                )?;
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if result.is_err() && service.finalize_work(&request, false).await.is_err() {
                service
                    .lifetime
                    .finalization_blocked
                    .store(true, Ordering::Release);
            }
            drop(handoff);
        }
    }
}

fn original_retry_source(operation: &Operation) -> Option<String> {
    operation.native_id.clone().or_else(|| {
        #[cfg(any(unix, windows))]
        if let Some(plan) = &operation.retry {
            return plan.params["_nativeOrdinarySource"]
                .as_str()
                .map(str::to_owned);
        }
        None
    })
}

fn capture_summary(work: &Value, params: &Value) -> Result<Value> {
    let mut summary = json!({
        "workId":work["workId"],"generation":work["generation"],
        "selectionDigest":dto::fingerprint(&work["fileIds"])?,
        "captureSource":{"snapshotIdentity":work["captureSource"]["snapshotIdentity"],"stage":work["captureSource"]["stage"]},
    });
    if params.get("fileIds").is_some() || work["automatic"] == true {
        summary["fileIds"] = work["fileIds"].clone();
    }
    Ok(summary)
}

fn retain_retry(plan: &RetryPlan) -> Option<RetryPlan> {
    if plan.params["providerId"]
        .as_str()
        .is_some_and(|id| id.starts_with("faststore-"))
    {
        return None;
    }
    // A new tracker work token cannot silently replace the original source
    // receipt's work identity. Durable receipt-backed retry must reattach that
    // exact work first; do not advertise the legacy recapture retry as equivalent.
    if plan.captured.as_ref().is_some_and(|capture| {
        capture["captureSource"]["stage"] == "awaiting_native_capture_receipt"
    }) && !(cfg!(unix) && plan.params["_nativeRetryPolicy"].is_object())
        && !(cfg!(windows) && plan.params["_nativeOrdinarySource"].is_string())
    {
        return None;
    }
    // UI history has an independent bound. Whole-software retry binds original
    // snapshot+selection digests, not another 186k-file metadata tree.
    dto::bounded(&plan.params, 512 * 1024).ok()?;
    if let Some(captured) = &plan.captured {
        dto::bounded(captured, 512 * 1024).ok()?;
    }
    Some(plan.clone())
}

fn provider_health_scope(provider: &Value) -> Result<String> {
    dto::fingerprint(&dto::copy_fields(
        provider,
        &[
            "id",
            "kind",
            "bucket",
            "prefix",
            "credentialRef",
            "repositoryKeyRef",
            "sourceProfileId",
            "profileFingerprint",
            "authorityGeneration",
            "authorityRevision",
            "publicScope",
        ],
    ))
}

/// Only native, fixed provider probe errors cross the desktop error boundary.
pub fn provider_health_diagnostic(error: &anyhow::Error) -> Option<&'static str> {
    error
        .downcast_ref::<quicksave_noland::ProviderProbeFailure>()
        .map(|failure| failure.message())
        .or_else(|| {
            error
                .downcast_ref::<quicksave_noland::ProviderRootCreationFailure>()
                .map(|failure| failure.message())
        })
}

fn verified_health(report: &Value) -> bool {
    if report["connectionVerified"] == true {
        return report["canList"] == true
            && report["canRead"] == true
            && report["canWrite"] == true
            && report["error"].is_null();
    }
    report["canList"] == true
        && report["repositoryAccessible"] == true
        && match report["repositoryEmpty"].as_bool() {
            Some(true) => report["canRead"] == false && report["keyVerified"] == false,
            Some(false) => report["canRead"] == true && report["keyVerified"] == true,
            None => false,
        }
}

fn scoped_cursor(cursor: Option<&Value>, scope: &str) -> Result<Option<String>> {
    let Some(cursor) = cursor.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let cursor = cursor
        .as_str()
        .ok_or_else(|| anyhow!("Invalid page cursor"))?;
    ensure!(
        cursor.len() <= 8192,
        "Page cursor exceeds the bounded limit"
    );
    let (bound, value) = cursor
        .split_once(':')
        .ok_or_else(|| anyhow!("Page cursor is not scope bound"))?;
    ensure!(
        bound == scope,
        "Page cursor belongs to a different source scope"
    );
    Ok(Some(value.to_owned()))
}

fn wrap_cursor(listing: &mut Value, scope: &str) -> Result<()> {
    if let Some(cursor) = listing.get("nextCursor").and_then(Value::as_str) {
        ensure!(
            cursor.len() <= 4096,
            "Native page cursor exceeds the bounded limit"
        );
        listing["nextCursor"] = json!(format!("{scope}:{cursor}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
