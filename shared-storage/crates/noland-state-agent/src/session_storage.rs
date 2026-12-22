//! Agent-local identity adapter. All transfer/scheduling methods delegate
//! unchanged; only immutable catalog ciphertext can be served from a hint.
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use noland_crypto::{derive_keys, MasterKey};
use noland_rclone_adapter::{EphemeralRcloneSession, ProviderKind, ProviderRootIdentity};
use noland_state_core::{AppId, CatalogDocument, Result, StateError};
use noland_storage::*;
use uuid::Uuid;

use crate::StateAgent;

#[cfg(test)]
mod tests;

pub(crate) struct SessionStorage<'a, P> {
    inner: ProviderLease<'a, P>,
    agent: &'a StateAgent,
    master: &'a MasterKey,
    identity: ProviderRootIdentity,
    binding: String,
    stable_namespace: bool,
    hits: AtomicU64,
    misses: AtomicU64,
    cache_us: AtomicU64,
    native_operation: Option<Uuid>,
    upload_diagnostics: Option<UploadDiagnostics>,
}

// Native hosts retain the credential/session owner until repository release.
// Borrow its provider so the source pipeline uses that same transport.
enum ProviderLease<'a, P> {
    Owned(P),
    Borrowed(&'a P),
}

impl<P> std::ops::Deref for ProviderLease<'_, P> {
    type Target = P;
    fn deref(&self) -> &P {
        match self {
            Self::Owned(provider) => provider,
            Self::Borrowed(provider) => provider,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum UploadIo {
    VerifyDestination,
    ReadRepository,
    ReadClaim,
    WriteClaim,
    UploadPacks,
    WriteMetadata,
    PublishBundle,
    PublishCatalog,
    ReleaseClaim,
}

impl UploadIo {
    fn read(key: &RemoteKey) -> Self {
        if Self::is_claim(key) {
            Self::ReadClaim
        } else {
            Self::ReadRepository
        }
    }

    fn write(key: &RemoteKey) -> Self {
        let path = key.as_str();
        if Self::is_claim(key) {
            Self::WriteClaim
        } else if path.starts_with("catalog/") {
            Self::PublishCatalog
        } else if path.starts_with("bundles/") && path.ends_with("/COMMITTED") {
            Self::PublishBundle
        } else {
            Self::WriteMetadata
        }
    }

    fn is_claim(key: &RemoteKey) -> bool {
        key.as_str() == "maintenance/activity" || key.as_str().starts_with("maintenance/activity/")
    }
}

struct UploadDiagnostics {
    operation: Uuid,
    provider: ProviderKind,
    reported: AtomicU64,
}

impl UploadDiagnostics {
    fn report(&self, mut output: impl Write, step: UploadIo, error: &StateError) {
        let reason = match error {
            StateError::NotFound(_)
                if matches!(step, UploadIo::ReadRepository | UploadIo::ReadClaim) =>
            {
                return
            }
            StateError::NotFound(_) => "not_found",
            StateError::Conflict(_) => "conflict",
            StateError::Integrity(_) | StateError::Crypto(_) | StateError::Json(_) => "integrity",
            StateError::Io(_) => "local_io",
            StateError::Storage(message) => storage_failure_kind(message),
            _ => "native_failure",
        };
        // Several pack groups can fail together. Log each step at most once per
        // session, and never emit any part of a path, provider error or config.
        let bit = 1 << step as u8;
        if self.reported.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
            let _ = writeln!(output,
                "[QuickSave native upload I/O] operation={} provider={} stage={step:?} outcome=failed reason={reason}",
                self.operation, self.provider.as_str());
        }
    }
}

fn storage_failure_kind(message: &str) -> &'static str {
    let class = [
        ("rclone failed (", "); private provider output withheld"),
        (
            "rclone metadata read failed (",
            "); provider diagnostics withheld",
        ),
        (
            "rclone pack verification failed (",
            "); provider diagnostics withheld",
        ),
    ]
    .into_iter()
    .find_map(|(prefix, suffix)| message.strip_prefix(prefix)?.strip_suffix(suffix));
    match class {
        Some("Authentication") => "authentication_or_access",
        Some("RateLimited") => "rate_limited",
        Some("Retryable") => "temporary_failure",
        Some("Permanent") => "permanent_failure",
        Some("NotFound") => "not_found",
        Some("ImmutableConflict") => "immutable_conflict",
        _ => "storage_failure",
    }
}

impl<'a, P> SessionStorage<'a, P> {
    pub(crate) fn new(
        inner: P,
        agent: &'a StateAgent,
        session: &EphemeralRcloneSession,
        master: &'a MasterKey,
    ) -> Self {
        Self::with_provider(ProviderLease::Owned(inner), agent, session, master)
    }

    pub(crate) fn borrowed(
        inner: &'a P,
        agent: &'a StateAgent,
        session: &EphemeralRcloneSession,
        master: &'a MasterKey,
    ) -> Self {
        Self::with_provider(ProviderLease::Borrowed(inner), agent, session, master)
    }

    fn with_provider(
        inner: ProviderLease<'a, P>,
        agent: &'a StateAgent,
        session: &EphemeralRcloneSession,
        master: &'a MasterKey,
    ) -> Self {
        let identity = crate::storage_scope::bound_session_identity(session, master);
        let stable_namespace = identity.remote_name.starts_with("namespace-v2-");
        let binding = crate::storage_scope::binding(Some(identity.clone()), master)
            .expect("bound session has an identity");
        Self {
            inner,
            agent,
            master,
            identity,
            binding,
            stable_namespace,
            hits: 0.into(),
            misses: 0.into(),
            cache_us: 0.into(),
            native_operation: Uuid::parse_str(&session.operation_id).ok(),
            upload_diagnostics: None,
        }
    }

    pub(crate) fn with_upload_diagnostics(mut self) -> Self
    where
        P: SharedStorageProvider,
    {
        if self.agent.config.native_host {
            if let (Some(operation), Some(provider)) =
                (self.native_operation, self.inner.provider_kind())
            {
                self.upload_diagnostics = Some(UploadDiagnostics {
                    operation,
                    provider,
                    reported: 0.into(),
                });
            }
        }
        self
    }

    fn report_upload_io<T>(&self, step: UploadIo, result: Result<T>) -> Result<T> {
        if let (Some(diagnostics), Err(error)) = (&self.upload_diagnostics, &result) {
            diagnostics.report(std::io::stderr().lock(), step, error);
        }
        result
    }

    pub(crate) fn metadata_metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "immutable_hits": self.hits.load(Ordering::Relaxed),
            "immutable_misses": self.misses.load(Ordering::Relaxed),
            "local_cache_us": self.cache_us.load(Ordering::Relaxed),
            "scope_mode": if self.stable_namespace { "stable_namespace" } else { "exact_private_config" },
        })
    }

    fn receipt(&self, binding: &str, key: &RemoteKey, bytes: &[u8]) -> String {
        let mut hash = blake3::Hasher::new_keyed(&self.master.0);
        hash.update(b"noland-immutable-catalog-v1\0");
        hash.update(binding.as_bytes());
        hash.update(&[0]);
        hash.update(key.as_str().as_bytes());
        hash.update(&[0]);
        hash.update(bytes);
        hash.finalize().to_hex().to_string()
    }

    fn native_upload_publication_guard(&self) -> Result<()> {
        if !self.agent.config.native_host {
            return Ok(());
        }
        if let Some(id) = self.native_operation {
            if self.agent.native_has_publication_guard(id)
                || self
                    .agent
                    .db
                    .get_operation(id)?
                    .is_some_and(|op| op.kind == "backup")
            {
                return self.agent.native_check_publication_guard(id);
            }
        }
        Ok(()) // Non-upload protocols retain their original independent guards.
    }

    fn native_deletion_guard(&self) -> Result<()> {
        if self.agent.config.native_host {
            if let Some(id) = self.native_operation {
                if self
                    .agent
                    .db
                    .get_operation(id)?
                    .is_some_and(|operation| operation.kind == "delete")
                {
                    return self.agent.native_check_publication_guard(id);
                }
            }
        }
        Ok(())
    }
}

fn catalog_commit_id(key: &RemoteKey) -> Option<Uuid> {
    let id = key
        .as_str()
        .strip_prefix("catalog/commits/")?
        .strip_suffix(".enc")?;
    Uuid::parse_str(id)
        .ok()
        .filter(|parsed| parsed.to_string() == id)
}

#[async_trait]
impl<P: SharedStorageProvider> SharedStorageProvider for SessionStorage<'_, P> {
    fn server_admission(&self) -> Option<&dyn noland_storage::ServerAdmission> {
        self.inner.server_admission()
    }
    fn finish_upload_inventory(&self) {
        self.inner.finish_upload_inventory();
    }

    async fn health_check(&self) -> Result<Health> {
        self.inner.health_check().await
    }
    async fn ensure_root(&self) -> Result<()> {
        self.report_upload_io(UploadIo::VerifyDestination, self.inner.ensure_root().await)
    }
    async fn stat(&self, key: &RemoteKey) -> Result<Option<RemoteMeta>> {
        self.report_upload_io(UploadIo::read(key), self.inner.stat(key).await)
    }
    async fn upload_immutable(&self, local: &Path, key: &RemoteKey) -> Result<RemoteMeta> {
        self.native_deletion_guard()?;
        self.report_upload_io(
            UploadIo::UploadPacks,
            self.inner.upload_immutable(local, key).await,
        )
    }
    async fn download(&self, key: &RemoteKey, dest: &Path) -> Result<()> {
        self.inner.download(key, dest).await
    }
    async fn read_small(&self, key: &RemoteKey, limit: u64) -> Result<Vec<u8>> {
        if limit > MAX_SMALL_READ_BYTES {
            return Err(StateError::Invalid(
                "small read limit exceeds metadata bound".into(),
            ));
        }
        let step = UploadIo::read(key);
        let Some(id) = catalog_commit_id(key) else {
            return self.report_upload_io(step, self.inner.read_small(key, limit).await);
        };
        let binding = &self.binding;
        let started = Instant::now();
        let cached = self
            .agent
            .db
            .cached_metadata(binding, key.as_str())
            .ok()
            .flatten();
        self.cache_us.fetch_add(
            started.elapsed().as_micros().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        if let Some(cached) = cached {
            let valid_receipt = blake3::Hash::from_hex(&cached.receipt).ok()
                == blake3::Hash::from_hex(self.receipt(binding, key, &cached.payload)).ok();
            if valid_receipt {
                // Never cache absence/existence or hide a transport error. Every
                // hit rechecks the current immutable object, in addition to
                // load_catalog's fresh LATEST/COMMITTED/tombstone checks.
                let current = self
                    .stat(key)
                    .await?
                    .ok_or_else(|| StateError::NotFound(key.as_str().into()))?;
                if current.size > limit {
                    return Err(StateError::Integrity(
                        "metadata envelope exceeds size limit".into(),
                    ));
                }
                if current.size == cached.payload.len() as u64 {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(cached.payload);
                }
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let bytes = self.report_upload_io(step, self.inner.read_small(key, limit).await)?;
        let started = Instant::now();
        // Cache only small immutable catalogs; no whole-index memory duplication.
        if bytes.len() <= 8 * 1024 * 1024 {
            let catalog: CatalogDocument =
                open_metadata(&derive_keys(self.master).catalog, b"catalog", bytes.clone())?;
            if catalog.catalog_commit_id != id {
                return Err(StateError::Integrity("catalog commit ID mismatch".into()));
            }
            let receipt = self.receipt(binding, key, &bytes);
            if let Err(error) =
                self.agent
                    .db
                    .cache_authenticated_metadata(binding, key.as_str(), &bytes, &receipt)
            {
                tracing::warn!(%error, "immutable catalog cache unavailable; remote read succeeded");
            }
        }
        self.cache_us.fetch_add(
            started.elapsed().as_micros().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        Ok(bytes)
    }
    async fn list_prefix(&self, prefix: &RemoteKey) -> Result<Vec<RemoteEntry>> {
        self.report_upload_io(UploadIo::read(prefix), self.inner.list_prefix(prefix).await)
    }
    async fn put_small_versioned(
        &self,
        bytes: bytes::Bytes,
        key: &RemoteKey,
    ) -> Result<RemoteMeta> {
        self.native_deletion_guard()?;
        if key.as_str() == "catalog/LATEST" {
            self.native_upload_publication_guard()?;
        }
        self.report_upload_io(
            UploadIo::write(key),
            self.inner.put_small_versioned(bytes, key).await,
        )
    }
    async fn prepare_upload(&self, bytes: u64) -> Option<noland_storage::link::Profile> {
        self.inner.prepare_upload(bytes).await
    }
    fn upload_feedback(&self) -> Option<noland_storage::link::Profile> {
        self.inner.upload_feedback()
    }
    async fn prepare_download(&self, bytes: u64) -> Option<noland_storage::link::Profile> {
        self.inner.prepare_download(bytes).await
    }
    fn supports_streaming_downloads(&self) -> bool {
        self.inner.supports_streaming_downloads()
    }
    async fn download_stream_observed(
        &self,
        key: &RemoteKey,
        scratch: &Path,
        consumer: &dyn DownloadStreamConsumer,
        observer: Option<&(dyn DownloadObserver + '_)>,
    ) -> Result<()> {
        self.inner
            .download_stream_observed(key, scratch, consumer, observer)
            .await
    }
    async fn download_observed(
        &self,
        key: &RemoteKey,
        dest: &Path,
        observer: Option<&(dyn DownloadObserver + '_)>,
    ) -> Result<()> {
        self.inner.download_observed(key, dest, observer).await
    }
    async fn check_full_deletion_support(&self) -> Result<()> {
        self.inner.check_full_deletion_support().await
    }
    async fn delete_object(&self, key: &RemoteKey) -> Result<()> {
        self.native_deletion_guard()?;
        self.report_upload_io(UploadIo::ReleaseClaim, self.inner.delete_object(key).await)
    }
    async fn delete_prevalidated(&self, object: &PrevalidatedDeletion) -> Result<()> {
        self.native_deletion_guard()?;
        self.inner.delete_prevalidated(object).await
    }
    async fn stat_for_deletion(&self, key: &RemoteKey) -> Result<Option<RemoteMeta>> {
        self.report_upload_io(
            UploadIo::ReleaseClaim,
            self.inner.stat_for_deletion(key).await,
        )
    }
    fn deletion_concurrency(&self) -> usize {
        self.inner.deletion_concurrency()
    }
    async fn remove_empty_bundle(&self, app: &AppId, bundle: Uuid) -> Result<()> {
        self.inner.remove_empty_bundle(app, bundle).await
    }
    async fn upload_immutable_bulk(&self, uploads: &[ImmutableUpload]) -> Result<Vec<RemoteMeta>> {
        self.report_upload_io(
            UploadIo::UploadPacks,
            self.inner.upload_immutable_bulk(uploads).await,
        )
    }
    async fn upload_immutable_bulk_observed(
        &self,
        uploads: &[ImmutableUpload],
        observer: Option<&(dyn ImmutableUploadObserver + '_)>,
    ) -> Result<Vec<RemoteMeta>> {
        let result = self
            .inner
            .upload_immutable_bulk_observed(uploads, observer)
            .await;
        self.report_upload_io(UploadIo::UploadPacks, result)
    }
    async fn upload_immutable_bulk_known_observed(
        &self,
        uploads: &[ImmutableUpload],
        known: &RemoteKnownSet,
        observer: Option<&(dyn ImmutableUploadObserver + '_)>,
    ) -> Result<Vec<RemoteMeta>> {
        let result = self
            .inner
            .upload_immutable_bulk_known_observed(uploads, known, observer)
            .await;
        self.report_upload_io(UploadIo::UploadPacks, result)
    }
    fn supports_parallel_upload_groups(&self) -> bool {
        self.inner.supports_parallel_upload_groups()
    }
    fn supports_targeted_uploads(&self) -> bool {
        self.inner.supports_targeted_uploads()
    }
    fn transfer_tuning(&self) -> TransferTuning {
        self.inner.transfer_tuning()
    }
    async fn put_metadata_batch(&self, batch: &MetadataBatch) -> Result<Vec<RemoteMeta>> {
        self.native_deletion_guard()?;
        let step = batch
            .entries()
            .first()
            .map_or(UploadIo::WriteMetadata, |entry| UploadIo::write(&entry.key));
        if self.agent.config.native_host && self.inner.server_admission().is_some() {
            // Managed publication validates the entire ordered batch and checks
            // this same native guard again at the actual visibility POST.
            self.native_upload_publication_guard()?;
            return self.report_upload_io(step, self.inner.put_metadata_batch(batch).await);
        }
        if self.agent.config.native_host && batch.committed().is_some() {
            // Recheck after ordinary metadata I/O, immediately before the
            // visibility marker. A slow metadata upload must not retain stale
            // provider/tracking/autosave authority until COMMITTED.
            let ordinary = self
                .inner
                .put_metadata_batch(&MetadataBatch::new(batch.entries().to_vec()))
                .await;
            let mut written = self.report_upload_io(step, ordinary)?;
            self.native_upload_publication_guard()?;
            let committed = batch.committed().expect("checked native marker");
            let result = self
                .inner
                .put_metadata_batch(&MetadataBatch::new(vec![committed.clone()]))
                .await;
            written.extend(self.report_upload_io(UploadIo::write(&committed.key), result)?);
            return Ok(written);
        }
        self.report_upload_io(step, self.inner.put_metadata_batch(batch).await)
    }
    fn provider_kind(&self) -> Option<ProviderKind> {
        self.inner.provider_kind()
    }
    fn capabilities(&self) -> Option<&ProviderCapabilities> {
        self.inner.capabilities()
    }
    fn append_only_repository(&self) -> bool { self.inner.append_only_repository() }
    fn storage_identity(&self) -> Option<ProviderRootIdentity> {
        Some(self.identity.clone())
    }
    fn deletion_command_metrics(&self) -> noland_storage::DeletionCommandMetrics {
        self.inner.deletion_command_metrics()
    }
    fn operation_metrics(&self) -> StorageOperationMetrics {
        self.inner.operation_metrics()
    }
    fn metadata_read_metrics(&self) -> MetadataReadMetrics {
        self.inner.metadata_read_metrics()
    }
}
