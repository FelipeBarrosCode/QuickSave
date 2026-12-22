use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::stream::{
    self, PeerContext, PeerRates, StreamPolicy, StreamReadFailure, StreamTransferDiagnostics,
};
use async_trait::async_trait;
use bytes::Bytes;
use noland_rclone_adapter::{
    classify_remote_error, EphemeralRcloneSession, ProviderCapabilities, ProviderKind,
    ProviderRootIdentity, RcloneRoot, RemoteErrorClass, TransferProfile, TransferTuning,
};
use noland_state_core::{Result, StateError};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::OnceCell;

mod fetch;
async fn send_exact_read_key(mut stdin: ChildStdin, key: &RemoteKey) -> std::io::Result<()> {
    stdin.write_all(key.as_str().as_bytes()).await?;
    stdin.write_all(b"\n").await?;
    stdin.shutdown().await
}
#[cfg(unix)]
mod pack_reader;
#[cfg(unix)]
mod persistent;
mod upload_attempt;
#[cfg(unix)]
struct DaemonProcess {
    child: ReapedChild,
    _attempt: Option<crate::native_credentials::NativeCredentialAttempt>,
}
#[cfg(unix)]
type PackReadLease = Arc<pack_reader::PackServer>;
#[cfg(not(unix))]
type PackReadLease = ();
pub(crate) mod session_renewal;
mod setup;
use setup::RootListing;
pub use setup::{DestinationSetupError, DestinationSetupOptions};
#[cfg(all(test, unix))]
mod native_credential_tests;
pub(crate) mod upload;
#[cfg(all(test, windows))]
mod windows_credential_tests;

use crate::{
    forbid_rclone_sync, transfer::validate_remote_key, AdaptiveConcurrency, DownloadObserver,
    DownloadStreamConsumer, Health, ImmutableUpload, ImmutableUploadCompletion,
    ImmutableUploadObserver, MetadataBatch, MetadataWrite, RemoteEntry, RemoteKey, RemoteMeta,
    SharedRetryGate, SharedStorageProvider, StorageOperationMetrics,
};

#[derive(Default)]
struct StorageCounters {
    rclone_invocations: AtomicU64,
    deletion_attempts: AtomicU64,
    deletion_command_ms: AtomicU64,
    deletion_retry_wait_ms: AtomicU64,
    deletion_retries: AtomicU64,
    deletion_requests: AtomicU64,
    remote_stat_calls: AtomicU64,
    remote_list_calls: AtomicU64,
    remote_mkdir_calls: AtomicU64,
    remote_upload_calls: AtomicU64,
    remote_download_calls: AtomicU64,
    bytes_uploaded: AtomicU64,
    bytes_downloaded: AtomicU64,
    metadata_reads: fetch::MetadataReadCounters,
}

impl StorageCounters {
    fn snapshot(&self) -> StorageOperationMetrics {
        StorageOperationMetrics {
            rclone_invocations: self.rclone_invocations.load(Ordering::Relaxed),
            remote_stat_calls: self.remote_stat_calls.load(Ordering::Relaxed),
            remote_list_calls: self.remote_list_calls.load(Ordering::Relaxed),
            remote_mkdir_calls: self.remote_mkdir_calls.load(Ordering::Relaxed),
            remote_upload_calls: self.remote_upload_calls.load(Ordering::Relaxed),
            remote_download_calls: self.remote_download_calls.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
        }
    }
}

struct RcloneFailure {
    class: RemoteErrorClass,
    message: String,
}

impl RcloneFailure {
    fn into_state_error(self) -> StateError {
        if crate::native_runtime::enabled() {
            return self.into_private_state_error();
        }
        StateError::Storage(format!(
            "rclone failed ({:?}): {}",
            self.class, self.message
        ))
    }

    fn into_private_state_error(self) -> StateError {
        StateError::Storage(format!(
            "rclone failed ({:?}); private provider output withheld",
            self.class
        ))
    }
}

#[derive(Clone, Copy)]
enum ControlOutput<'a> {
    General,
    Directory,
    ExactInventory,
    Stat(&'a RemoteKey),
    List(&'a RemoteKey),
}

struct DownloadAttemptTiming {
    elapsed: std::time::Duration,
    observer_wait: std::time::Duration,
}

/// Cancellation-safe progress framing. A missing newline must not grow an
/// unbounded String before a post-read length check can reject it.
struct BoundedProgressLines<R> {
    reader: BufReader<R>,
    pending: Vec<u8>,
}
impl<R: tokio::io::AsyncRead + Unpin> BoundedProgressLines<R> {
    fn new(reader: R) -> Self {
        Self {
            reader: BufReader::new(reader),
            pending: Vec::new(),
        }
    }

    async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        const MAX_LINE: usize = 256 * 1024;
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                if self.pending.is_empty() {
                    return Ok(None);
                }
                break;
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let count = newline.map_or(available.len(), |index| index + 1);
            if count > MAX_LINE - self.pending.len() {
                return Err(std::io::Error::other("oversized rclone progress record"));
            }
            self.pending.extend_from_slice(&available[..count]);
            self.reader.consume(count);
            if newline.is_some() {
                break;
            }
        }
        if self.pending.last() == Some(&b'\n') {
            self.pending.pop();
            if self.pending.last() == Some(&b'\r') {
                self.pending.pop();
            }
        }
        String::from_utf8(std::mem::take(&mut self.pending))
            .map(Some)
            .map_err(|_| std::io::Error::other("rclone progress is not UTF-8"))
    }
}

impl DownloadAttemptTiming {
    fn network_sample(&self) -> Option<std::time::Duration> {
        let network = self.elapsed.saturating_sub(self.observer_wait);
        // Local journal/progress work is not provider congestion. As with
        // ordered downloads, discard significantly backpressured samples.
        (!network.is_zero() && self.observer_wait <= network / 3).then_some(network)
    }
}

/// Tokio's kill_on_drop prevents detached work, but reaping normally happens
/// later. Keep staging/lease cleanup behind a bounded kill-and-reap on cancelled
/// futures as well. The runtime reaper remains the fallback for an unkillable OS
/// process; no unbounded wait is performed on an executor thread.
struct ReapedChild(
    tokio::process::Child,
    Option<Arc<crate::native_credentials::NativeConfigHandoff>>,
);

impl std::ops::Deref for ReapedChild {
    type Target = tokio::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ReapedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ReapedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        let _ = self.0.start_kill();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while std::time::Instant::now() < deadline {
            match self.0.try_wait() {
                Ok(Some(_)) => return,
                Err(_) => {
                    if let Some(handoff) = &self.1 {
                        handoff.retain_after_unreaped_child();
                    }
                    return;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(2)),
            }
        }
        if let Some(handoff) = &self.1 {
            handoff.retain_after_unreaped_child();
        }
    }
}

async fn read_error_tail(
    mut stream: impl tokio::io::AsyncRead + Unpin,
) -> std::io::Result<Vec<u8>> {
    let mut tail = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            return Ok(tail);
        }
        tail.extend_from_slice(&buffer[..count]);
        if tail.len() > 16 * 1024 {
            tail.drain(..tail.len() - 16 * 1024);
        }
    }
}

async fn drain_stream_errors(
    stderr: impl tokio::io::AsyncRead + Unpin,
    done: tokio::sync::oneshot::Receiver<std::time::Instant>,
    exit_timeout: std::time::Duration,
) -> (std::io::Result<Vec<u8>>, u64) {
    let tail = read_error_tail(stderr);
    tokio::pin!(tail);
    tokio::select! {
        result = &mut tail => (result, 0),
        ended = done => {
            let ended = ended.unwrap_or_else(|_| std::time::Instant::now());
            let result = tokio::time::timeout(exit_timeout, &mut tail).await
                .unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "rclone stderr did not close after the stream ended")));
            (result, stream::micros(ended.elapsed()))
        }
    }
}

async fn kill_and_reap_for_retry(child: &mut ReapedChild) -> Result<()> {
    let _ = child.start_kill();
    tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .map_err(|_| {
            StateError::Storage("rclone did not exit; refusing an overlapping retry".into())
        })??;
    Ok(())
}

async fn read_capped_output(
    stream: impl tokio::io::AsyncRead + Unpin,
    limit: u64,
    overflow: &'static str,
) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    stream.take(limit + 1).read_to_end(&mut bytes).await?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::other(overflow));
    }
    Ok(bytes)
}

fn spawn_checked(
    command: &mut Command,
    handoff: Option<&crate::native_credentials::NativeConfigHandoff>,
) -> std::io::Result<tokio::process::Child> {
    if let Some(handoff) = handoff {
        return handoff.spawn_checked(command);
    }
    command.spawn()
}

async fn reaped_output(
    command: &mut Command,
    handoff: Option<Arc<crate::native_credentials::NativeConfigHandoff>>,
    exact_inventory: bool,
) -> std::io::Result<std::process::Output> {
    let child = spawn_checked(command.kill_on_drop(true), handoff.as_deref())?;
    let mut child = ReapedChild(child, handoff);
    let stdout = child.stdout.take().expect("piped rclone stdout");
    let stderr = child.stderr.take().expect("piped rclone stderr");
    let errors = async {
        if exact_inventory {
            // Losing earlier diagnostics could turn a mixed denial / exit 3
            // into virtual-prefix absence. Reject overflow rather than tail it.
            read_capped_output(
                stderr,
                16 * 1024,
                "rclone inventory diagnostics exceed 16 KiB",
            )
            .await
        } else {
            read_error_tail(stderr).await
        }
    };
    let (stdout, stderr, status) = tokio::try_join!(
        read_capped_output(
            stdout,
            64 * 1024 * 1024,
            "rclone control output exceeds 64 MiB"
        ),
        errors,
        child.wait()
    )?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// Builds safe rclone argument lists from provider-neutral operations and a
/// provider-specific transfer profile.
#[derive(Debug, Clone)]
pub struct RcloneCommandBuilder {
    provider: ProviderKind,
    profile: TransferProfile,
}

impl RcloneCommandBuilder {
    pub fn new(
        provider: ProviderKind,
        backend_type: impl Into<String>,
        profile: TransferProfile,
    ) -> Result<Self> {
        let backend_type = backend_type.into();
        noland_rclone_adapter::validate_provider_backend(provider, &backend_type)
            .map_err(|error| StateError::Invalid(error.to_string()))?;
        if let Some(arg) = profile
            .rclone_backend_args
            .iter()
            .find(|arg| !noland_rclone_adapter::provider_arg_is_allowed(provider, arg))
        {
            return Err(StateError::Invalid(format!(
                "Provider-specific rclone option {arg} cannot be used with {}",
                provider.label(),
            )));
        }
        Ok(Self { provider, profile })
    }

    pub fn upload_copyto_args(
        &self,
        local: String,
        destination: String,
        immutable: bool,
    ) -> Result<Vec<String>> {
        let mut args = vec!["copyto".into()];
        if immutable {
            args.push("--immutable".into());
        }
        self.push_backend_options(&mut args);
        args.extend([local, destination]);
        Ok(args)
    }

    pub fn download_copyto_args(
        &self,
        tuning: &TransferTuning,
        source: String,
        destination: String,
    ) -> Vec<String> {
        let mut args = vec![
            "copyto".into(),
            "--stats".into(),
            "500ms".into(),
            "--stats-one-line".into(),
            "--use-json-log".into(),
            "--multi-thread-streams".into(),
            tuning
                .rclone_download_streams
                .max(1)
                .min(tuning.max_parallel_downloads.max(1))
                .min(ProviderCapabilities::for_provider(self.provider).max_download_concurrency)
                .to_string(),
        ];
        self.push_backend_options(&mut args);
        args.extend([source, destination]);
        args
    }

    pub fn download_stream_args(&self, source: String) -> Vec<String> {
        // cat produces an ordered stream; copyto's multistream output may have holes.
        // Parallelism is across packs, with OS pipe backpressure instead of disk copies.
        let mut args = Self::exact_read_args();
        self.push_backend_options(&mut args);
        args.push(source);
        args
    }

    pub fn read_small_args(&self, source_root: String) -> Vec<String> {
        // Supply exactly one literal key via stdin. Unlike `cat remote:key`,
        // files-from cannot turn a directory into concatenated descendants, and
        // directly opens the requested object rather than traversing history.
        let mut args = Self::exact_read_args();
        args.extend(
            [
                "--buffer-size",
                "0",
                "--retries",
                "1",
                "--low-level-retries",
                "1",
            ]
            .map(str::to_owned),
        );
        self.push_backend_options(&mut args);
        args.push(source_root);
        args
    }

    fn exact_read_args() -> Vec<String> {
        vec![
            "cat".into(),
            "--files-from-raw".into(),
            "-".into(),
            "--no-traverse".into(),
            "--error-on-no-transfer".into(),
            "--checkers".into(),
            "1".into(),
            "--transfers".into(),
            "1".into(),
        ]
    }

    pub fn upload_copy_args(
        &self,
        tuning: &TransferTuning,
        source: String,
        destination: String,
        immutable: bool,
    ) -> Result<Vec<String>> {
        let mut args = vec!["copy".into()];
        if immutable {
            args.push("--immutable".into());
        }
        args.push("--no-traverse".into());
        self.push_backend_options(&mut args);
        args.extend([
            "--transfers".into(),
            self.upload_transfers(tuning).to_string(),
            "--checkers".into(),
            tuning.rclone_checkers.max(1).to_string(),
            "--stats".into(),
            "500ms".into(),
            "--stats-one-line".into(),
            "--use-json-log".into(),
            source,
            destination,
        ]);
        Ok(args)
    }

    pub fn global_args(&self) -> &[String] {
        &self.profile.rclone_global_args
    }

    pub fn profile(&self) -> &TransferProfile {
        &self.profile
    }

    fn upload_transfers(&self, tuning: &TransferTuning) -> usize {
        tuning
            .rclone_transfers
            .max(1)
            .min(tuning.max_parallel_uploads.max(1))
            .min(ProviderCapabilities::for_provider(self.provider).max_upload_concurrency)
    }

    fn push_backend_options(&self, args: &mut Vec<String>) {
        args.extend(self.profile.rclone_backend_args.iter().cloned());
    }
}

/// rclone-backed provider. Backup transfers use `copy` / `copyto` only.
/// Provider-specific remotes are created by `noland-rclone-adapter`.
pub struct RcloneStorage {
    #[cfg(unix)]
    persistent: Option<persistent::Pool>,
    #[cfg(unix)]
    publication_phase: std::sync::atomic::AtomicBool,
    #[cfg(unix)]
    pack_reader: Option<pack_reader::PackReader>,
    pub remote: String,
    pub root: String,
    pub extra_args: Vec<String>,
    pub backend_type: String,
    pub provider: String,
    provider_kind: ProviderKind,
    verified_drive_root: bool,
    capabilities: ProviderCapabilities,
    command_builder: RcloneCommandBuilder,
    tuning: TransferTuning,
    retry_gate: Arc<SharedRetryGate>,
    upload_limiter: Arc<AdaptiveConcurrency>,
    upload_peers: PeerRates,
    #[cfg(test)]
    upload_executable: Option<PathBuf>,
    download_limiter: Arc<AdaptiveConcurrency>,
    stream_peers: PeerRates,
    stream_policy: StreamPolicy,
    control_timeout: std::time::Duration,
    deletion_control: bool,
    #[cfg(test)]
    control_executable: Option<PathBuf>,
    #[cfg(test)]
    stream_executable: Option<PathBuf>,
    #[cfg(test)]
    progress_executable: Option<PathBuf>,
    root_ready: OnceCell<()>,
    native_operation: Option<uuid::Uuid>,
    native_scratch: Option<PathBuf>,
    credential_handoff: Option<Arc<crate::native_credentials::NativeConfigHandoff>>,
    session_upload_ceiling: Option<usize>,
    native_transfer_policy: Option<crate::NativeTransferPolicy>,
    metrics: StorageCounters,
}

impl RcloneStorage {
    pub fn new(remote: impl Into<String>, root: impl Into<String>) -> Self {
        let tuning = TransferTuning::default();
        let provider_kind = ProviderKind::Local;
        let capabilities = ProviderCapabilities::for_provider(provider_kind);
        let profile = TransferProfile::for_provider(provider_kind, provider_kind.backend_type())
            .expect("the built-in local profile must be valid");
        let command_builder =
            RcloneCommandBuilder::new(provider_kind, provider_kind.backend_type(), profile.clone())
                .expect("the built-in local command profile must be valid");
        Self {
            remote: remote.into(),
            root: root.into(),
            extra_args: Vec::new(),
            backend_type: provider_kind.backend_type().into(),
            provider: provider_kind.as_str().into(),
            provider_kind,
            verified_drive_root: false,
            capabilities,
            command_builder,
            retry_gate: Arc::new(SharedRetryGate::new(tuning.clone())),
            upload_limiter: AdaptiveConcurrency::for_uploads(&tuning),
            upload_peers: PeerRates::default(),
            #[cfg(test)]
            upload_executable: None,
            download_limiter: AdaptiveConcurrency::for_downloads(&tuning),
            stream_peers: PeerRates::default(),
            stream_policy: StreamPolicy::default(),
            #[cfg(unix)]
            pack_reader: None,
            #[cfg(unix)]
            persistent: None,
            #[cfg(unix)]
            publication_phase: Default::default(),
            control_timeout: std::time::Duration::from_secs(120),
            deletion_control: false,
            #[cfg(test)]
            control_executable: None,
            #[cfg(test)]
            stream_executable: None,
            #[cfg(test)]
            progress_executable: None,
            tuning,
            root_ready: OnceCell::new(),
            native_operation: None,
            native_scratch: None,
            credential_handoff: None,
            session_upload_ceiling: None,
            native_transfer_policy: None,
            metrics: StorageCounters::default(),
        }
    }

    pub fn try_from_session(session: &EphemeralRcloneSession, config_path: &Path) -> Result<Self> {
        crate::native_runtime::validate_session(session)?;
        let tuning = TransferTuning::default();
        let provider_kind = ProviderKind::parse(&session.provider).ok_or_else(|| {
            StateError::Invalid(format!("unknown storage provider `{}`", session.provider))
        })?;
        let configured_backend = noland_rclone_adapter::configured_backend_type(
            &session.config_ini,
            &session.remote_name,
        )
        .ok_or_else(|| {
            StateError::Invalid(format!(
                "rclone config has no backend type for remote `{}`",
                session.remote_name
            ))
        })?;
        if configured_backend != session.backend_type {
            return Err(StateError::Invalid(format!(
                "rclone session backend `{}` does not match configured backend `{configured_backend}`",
                session.backend_type
            )));
        }
        let profile = TransferProfile::for_provider(provider_kind, configured_backend)
            .map_err(|error| StateError::Invalid(error.to_string()))?;
        let capabilities = ProviderCapabilities::for_provider(provider_kind);
        let command_builder =
            RcloneCommandBuilder::new(provider_kind, &session.backend_type, profile.clone())?;
        let mut extra_args = vec!["--config".into(), config_path.display().to_string()];
        extra_args.extend(command_builder.global_args().iter().cloned());
        if crate::native_runtime::enabled()
            && provider_kind == ProviderKind::GoogleDrive
            && drive_uses_default_root(session)
        {
            // Drive accepts the account's "root" alias directly. Otherwise
            // each short-lived rclone process makes a root-ID lookup first.
            // Keep the persisted session and retry identity bytes unchanged.
            extra_args.push("--drive-root-folder-id=root".into());
        }
        if session
            .upload_concurrency
            .is_some_and(|value| value == 0 || value > capabilities.max_upload_concurrency)
        {
            return Err(StateError::Invalid(
                "session upload concurrency exceeds provider capability".into(),
            ));
        }
        let storage = Self {
            remote: session.remote_name.clone(),
            root: session.root.clone(),
            backend_type: session.backend_type.clone(),
            provider: session.provider.clone(),
            provider_kind,
            verified_drive_root: session.verified_drive_destination().is_some(),
            capabilities,
            command_builder,
            extra_args,
            retry_gate: Arc::new(SharedRetryGate::new(tuning.clone())),
            upload_limiter: AdaptiveConcurrency::for_uploads(&tuning),
            upload_peers: PeerRates::default(),
            #[cfg(test)]
            upload_executable: None,
            download_limiter: AdaptiveConcurrency::for_downloads(&tuning),
            stream_peers: PeerRates::default(),
            stream_policy: StreamPolicy::default(),
            #[cfg(unix)]
            pack_reader: None,
            #[cfg(unix)]
            persistent: None,
            #[cfg(unix)]
            publication_phase: Default::default(),
            control_timeout: std::time::Duration::from_secs(120),
            deletion_control: false,
            #[cfg(test)]
            control_executable: None,
            #[cfg(test)]
            stream_executable: None,
            #[cfg(test)]
            progress_executable: None,
            tuning: tuning.clone(),
            root_ready: OnceCell::new(),
            native_operation: uuid::Uuid::parse_str(&session.operation_id)
                .ok()
                .filter(|id| crate::native_runtime::enabled() && !id.is_nil()),
            native_scratch: crate::native_runtime::enabled()
                .then(|| config_path.parent().unwrap_or(config_path).to_path_buf()),
            credential_handoff: crate::native_credentials::NativeConfigHandoff::for_storage(
                session,
                config_path,
            )?,
            session_upload_ceiling: session.upload_concurrency,
            native_transfer_policy: crate::native_transfer_policy::for_session(session)?,
            metrics: StorageCounters::default(),
        };
        Ok(storage.with_transfer_tuning(tuning))
    }

    pub fn with_transfer_tuning(mut self, tuning: TransferTuning) -> Self {
        let tuning = self
            .native_transfer_policy
            .as_ref()
            .and_then(|policy| policy.tuning.clone())
            .unwrap_or(tuning);
        let mut tuning = tuning.normalized();
        tuning.max_parallel_uploads = tuning
            .max_parallel_uploads
            .min(self.capabilities.max_upload_concurrency)
            .min(self.session_upload_ceiling.unwrap_or(usize::MAX))
            .min(
                self.native_transfer_policy
                    .as_ref()
                    .and_then(|policy| policy.upload_ceiling)
                    .unwrap_or(usize::MAX),
            )
            .clamp(1, 32);
        tuning.max_parallel_downloads = tuning
            .max_parallel_downloads
            .min(self.capabilities.max_download_concurrency)
            .min(
                self.native_transfer_policy
                    .as_ref()
                    .and_then(|policy| policy.download_ceiling)
                    .unwrap_or(usize::MAX),
            )
            .clamp(1, 32);
        tuning.rclone_download_streams = tuning
            .rclone_download_streams
            .min(tuning.max_parallel_downloads)
            .max(1);
        self.retry_gate = Arc::new(SharedRetryGate::new(tuning.clone()));
        self.upload_limiter = AdaptiveConcurrency::for_uploads(&tuning);
        self.upload_peers = PeerRates::default();
        self.download_limiter = AdaptiveConcurrency::for_downloads(&tuning);
        self.stream_peers = PeerRates::default();
        self.tuning = tuning;
        self
    }

    pub fn transfer_tuning(&self) -> &TransferTuning {
        &self.tuning
    }

    /// Scope finite command deadlines to manual maintenance, never to long pack
    /// transfers or application runtimes sharing this provider implementation.
    pub fn for_deletion(mut self) -> Self {
        self.deletion_control = true;
        self
    }

    pub fn provider_kind(&self) -> ProviderKind {
        self.provider_kind
    }

    fn deletion_args(&self, key: &RemoteKey) -> Result<Vec<String>> {
        crate::deletion::validate_deletable_key(key)?;
        let mut args = vec!["deletefile".into(), self.remote_path(key)];
        args.extend(
            self.permanent_delete_flags()
                .iter()
                .map(|flag| (*flag).into()),
        );
        Ok(args)
    }

    fn permanent_delete_flags(&self) -> &'static [&'static str] {
        match self.provider_kind() {
            ProviderKind::GoogleDrive => &["--drive-use-trash=false"],
            ProviderKind::BackblazeB2 => &["--b2-hard-delete"],
            ProviderKind::MicrosoftOneDrive => &["--onedrive-hard-delete"],
            _ => &[],
        }
    }

    pub fn capabilities(&self) -> &ProviderCapabilities {
        &self.capabilities
    }

    pub fn transfer_profile(&self) -> &TransferProfile {
        self.command_builder.profile()
    }

    pub fn root_cache_key(&self) -> String {
        self.identity().cache_key()
    }

    fn identity(&self) -> ProviderRootIdentity {
        ProviderRootIdentity::new(&self.provider, &self.backend_type, &self.remote, &self.root)
    }

    pub fn provider_label(&self) -> String {
        format!("rclone:{}", self.backend_type)
    }

    pub fn remote_path(&self, key: &RemoteKey) -> String {
        self.remote_root().key_path(key.as_str())
    }

    fn renewable_r2(&self) -> bool {
        self.credential_handoff
            .as_ref()
            .is_some_and(|guard| guard.renewable_r2())
    }

    fn root_remote(&self) -> String {
        if self.renewable_r2() {
            // The grant covers prefix/ but not the bare prefix. Without the
            // slash rclone can probe it as a file and list its parent on 403.
            return self.remote_root().key_path("");
        }
        self.remote_root().remote_path()
    }

    fn root_mkdir_args(&self) -> Vec<String> {
        vec!["mkdir".into(), self.root_remote()]
    }

    fn remote_root(&self) -> RcloneRoot {
        RcloneRoot {
            remote_name: self.remote.clone(),
            root: self.root.clone(),
        }
    }

    fn record_remote_error(&self, class: RemoteErrorClass) {
        self.upload_limiter.record_error(class);
        self.download_limiter.record_error(class);
    }

    async fn run(&self, args: Vec<String>) -> Result<String> {
        self.run_classified(args)
            .await
            .map_err(RcloneFailure::into_state_error)
    }

    async fn run_timed(&self, args: Vec<String>) -> Result<(String, std::time::Duration)> {
        self.run_classified_timed(args)
            .await
            .map_err(RcloneFailure::into_state_error)
    }

    async fn run_classified(
        &self,
        args: Vec<String>,
    ) -> std::result::Result<String, RcloneFailure> {
        self.run_classified_timed(args)
            .await
            .map(|(output, _)| output)
    }

    async fn run_classified_timed(
        &self,
        args: Vec<String>,
    ) -> std::result::Result<(String, std::time::Duration), RcloneFailure> {
        self.run_classified_with_deadline(
            args,
            self.deletion_control.then_some(self.control_timeout),
            None,
            ControlOutput::General,
        )
        .await
    }

    async fn run_control(&self, args: Vec<String>) -> std::result::Result<String, RcloneFailure> {
        self.run_classified_with_deadline(
            args,
            Some(self.control_timeout),
            None,
            ControlOutput::General,
        )
        .await
        .map(|(output, _)| output)
    }

    fn command(&self, _control: bool) -> std::io::Result<Command> {
        #[cfg(test)]
        if _control {
            if let Some(executable) = &self.control_executable {
                // Avoid macOS validation of a freshly written executable script;
                // fixture deadlines must exercise the command, not its launch.
                let mut command = Command::new("/bin/sh");
                command.arg(executable);
                return Ok(command);
            }
        }
        crate::native_runtime::command()
    }

    pub fn with_upload_session(mut self) -> Self {
        #[cfg(unix)]
        {
            self.persistent = Some(persistent::Pool::default());
        }
        self
    }

    #[cfg(unix)]
    fn upload_pool(&self) -> Option<&persistent::Pool> {
        #[cfg(test)]
        if self.control_executable.is_some() || self.upload_executable.is_some() {
            return None;
        }
        if self.publication_phase.load(Ordering::Acquire) {
            return None;
        }
        self.persistent.as_ref()
    }

    #[cfg(unix)]
    fn check_daemon_grant(&self) -> Result<()> {
        if let Some(guard) = &self.credential_handoff {
            guard.with_current_grant(|| Ok(()))?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn daemon_command(&self) -> Result<Command> {
        Ok(crate::native_runtime::command()?)
    }

    #[cfg(unix)]
    async fn start_daemon(&self, command: &mut Command) -> Result<DaemonProcess> {
        let attempt = self.begin_native_attempt().await?;
        let child = ReapedChild(
            spawn_checked(command, self.credential_handoff.as_deref())?,
            self.credential_handoff.clone(),
        );
        Ok(DaemonProcess {
            child,
            _attempt: attempt,
        })
    }

    #[cfg(unix)]
    fn close_inventory_pool(&self) {
        if let Some(pool) = &self.persistent {
            self.publication_phase.store(true, Ordering::Release);
            pool.close();
        }
    }

    #[cfg(unix)]
    async fn pooled_inventory(
        &self,
        mode: ControlOutput<'_>,
    ) -> Option<std::result::Result<String, RcloneFailure>> {
        let pool = self.upload_pool()?;
        let key = match mode {
            ControlOutput::Stat(k) | ControlOutput::List(k) => k,
            _ => return None,
        };
        Some(
            pool.inventory(self, key, matches!(mode, ControlOutput::List(_)))
                .await,
        )
    }

    /// Source No Land pack-read pool; the credential session outlives storage.
    pub fn with_reused_pack_reads(self, config: &Path) -> Self {
        #[cfg(unix)]
        {
            let mut storage = self;
            if matches!(
                storage.provider_kind,
                ProviderKind::GoogleDrive | ProviderKind::CloudflareR2 | ProviderKind::FastStore
            ) {
                storage.pack_reader = pack_reader::PackReader::in_private_session(
                    config,
                    storage.credential_handoff.clone(),
                );
            }
            storage
        }
        #[cfg(not(unix))]
        {
            let _ = config;
            self
        }
    }

    async fn spawn_pack_reader(
        &self,
        key: &RemoteKey,
        args: &[String],
        reuse: bool,
    ) -> Result<(ReapedChild, Option<PackReadLease>)> {
        #[cfg(unix)]
        if let Some(reader) = self.pack_reader.as_ref().filter(|_| reuse) {
            let packs = self.remote_path(&RemoteKey::new("packs"));
            if let Some((mut command, lease)) = reader
                .stream_command(
                    &self.extra_args,
                    &packs,
                    key,
                    &self.metrics.rclone_invocations,
                )
                .await
            {
                if let Ok(child) = command.spawn() {
                    return Ok((ReapedChild(child, None), Some(lease)));
                }
            }
        }
        #[cfg(not(unix))]
        let _ = (key, reuse);
        self.metrics
            .rclone_invocations
            .fetch_add(1, Ordering::Relaxed);
        #[cfg(not(test))]
        let mut command = crate::native_runtime::command()?;
        #[cfg(test)]
        let mut command = if let Some(script) = self.stream_executable.as_deref() {
            let mut command = Command::new("/bin/sh");
            command.arg(script);
            command
        } else {
            crate::native_runtime::command()?
        };
        command
            .args(&self.extra_args)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Ok((
            ReapedChild(
                spawn_checked(&mut command, self.credential_handoff.as_deref())?,
                self.credential_handoff.clone(),
            ),
            None,
        ))
    }

    async fn begin_native_attempt(
        &self,
    ) -> Result<Option<crate::native_credentials::NativeCredentialAttempt>> {
        self.begin_native_attempt_mode(false).await
    }

    async fn begin_native_attempt_mode(
        &self,
        publication: bool,
    ) -> Result<Option<crate::native_credentials::NativeCredentialAttempt>> {
        crate::native_credentials::require_confirmed_reaps()?;
        if self.credential_handoff.is_some() && !crate::native_runtime::enabled() && !cfg!(test) {
            return Err(StateError::Storage(
                "guarded native storage requires a preflighted pinned rclone runtime; PATH fallback is forbidden".into(),
            ));
        }
        if crate::native_runtime::local_test_only()
            && (self.provider_kind != ProviderKind::Local || self.credential_handoff.is_none())
        {
            return Err(StateError::UnsafePath(
                "test-only helper requires a guarded local-provider session".into(),
            ));
        }
        match &self.credential_handoff {
            Some(handoff) => {
                handoff.verify_storage(
                    &self.provider,
                    &self.backend_type,
                    &self.remote,
                    &self.root,
                    &self.extra_args,
                )?;
                Ok(Some(if publication {
                    handoff.publication_attempt().await?
                } else {
                    handoff.attempt().await?
                }))
            }
            None if ProviderKind::parse(&self.provider).is_some_and(|kind| kind.is_oauth()) => {
                Err(StateError::Conflict(
                    "OAuth storage requires its checked native-private credential sink".into(),
                ))
            }
            None => Ok(None),
        }
    }

    fn finish_native_attempt(
        attempt: Option<crate::native_credentials::NativeCredentialAttempt>,
    ) -> Result<()> {
        attempt.map_or(Ok(()), |attempt| attempt.finish())
    }

    /// Explicit publication/success barrier, in addition to every subprocess's
    /// checked completion. Callers must preserve their separate authority guard.
    pub fn checkpoint_native_credentials(&self) -> Result<()> {
        crate::native_credentials::require_confirmed_reaps()?;
        self.credential_handoff
            .as_ref()
            .map_or(Ok(()), |handoff| handoff.checkpoint())
    }

    fn staging_tree(&self, label: &str, near: Option<&Path>) -> Result<StagingTree> {
        if let Some(root) = &self.native_scratch {
            return StagingTree::create_under(root, label);
        }
        match near {
            Some(source) => StagingTree::near(label, source),
            None => StagingTree::new(label),
        }
    }

    async fn run_classified_with_deadline(
        &self,
        args: Vec<String>,
        deadline: Option<std::time::Duration>,
        authorize_root_creation: Option<&(dyn Fn() -> bool + Sync)>,
        output_mode: ControlOutput<'_>,
    ) -> std::result::Result<(String, std::time::Duration), RcloneFailure> {
        let directory_absence_only = matches!(
            output_mode,
            ControlOutput::Directory | ControlOutput::ExactInventory
        );
        let exact_inventory = matches!(output_mode, ControlOutput::ExactInventory);
        forbid_rclone_sync(&args).map_err(|error| RcloneFailure {
            class: RemoteErrorClass::Permanent,
            message: error.to_string(),
        })?;
        if let Some(arg) =
            self.extra_args.iter().chain(args.iter()).find(|arg| {
                !noland_rclone_adapter::provider_arg_is_allowed(self.provider_kind, arg)
            })
        {
            return Err(RcloneFailure {
                class: RemoteErrorClass::Permanent,
                message: format!(
                    "Provider-specific rclone option {arg} cannot be used with {}",
                    self.provider_kind.label(),
                ),
            });
        }
        let max_attempts = if authorize_root_creation.is_some() {
            1
        } else {
            self.tuning.max_attempts.max(1)
        };
        for attempt in 1..=max_attempts {
            let admission_started = std::time::Instant::now();
            self.retry_gate.wait_for_turn().await;
            if deadline.is_some() {
                self.metrics.deletion_retry_wait_ms.fetch_add(
                    admission_started.elapsed().as_millis() as u64,
                    Ordering::Relaxed,
                );
            }
            let publication = args.first().map(String::as_str) == Some("copyto")
                && args.last().is_some_and(|path| {
                    path == &self.remote_path(&RemoteKey::new("catalog/LATEST"))
                        || path.ends_with("/COMMITTED")
                });
            #[cfg(unix)]
            if publication {
                self.close_inventory_pool();
            }
            let credential_attempt =
                self.begin_native_attempt_mode(publication)
                    .await
                    .map_err(|_| RcloneFailure {
                        class: RemoteErrorClass::Permanent,
                        message: "native credential handoff failed; private output withheld".into(),
                    })?;
            #[cfg(unix)]
            if let Some(result) = self.pooled_inventory(output_mode).await {
                Self::finish_native_attempt(credential_attempt).map_err(|_| RcloneFailure {
                    class: RemoteErrorClass::Permanent,
                    message: "native credential handoff failed; private output withheld".into(),
                })?;
                if let Err(failure) = &result {
                    self.record_remote_error(failure.class);
                    if failure.class.is_retryable() && attempt < max_attempts {
                        self.retry_gate.wait_for_retry(attempt, failure.class).await;
                        continue;
                    }
                }
                return result.map(|output| (output, admission_started.elapsed()));
            }
            let mut cmd = self
                .command(deadline.is_some())
                .map_err(|_| RcloneFailure {
                    class: RemoteErrorClass::Permanent,
                    message: "installed rclone identity could not be verified".into(),
                })?;
            cmd.args(&self.extra_args)
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if authorize_root_creation.is_some_and(|check| !check()) {
                let message = if Self::finish_native_attempt(credential_attempt).is_err() {
                    "native credential handoff failed; private output withheld"
                } else {
                    "native root creation authority changed; private output withheld"
                };
                return Err(RcloneFailure {
                    class: RemoteErrorClass::Permanent,
                    message: message.into(),
                });
            }
            let handoff = credential_attempt
                .as_ref()
                .map(|attempt| attempt.config_handoff());
            let started = std::time::Instant::now();
            if deadline.is_some() {
                self.metrics
                    .deletion_attempts
                    .fetch_add(1, Ordering::Relaxed);
                if attempt > 1 {
                    self.metrics
                        .deletion_retries
                        .fetch_add(1, Ordering::Relaxed);
                }
                if args.first().map(String::as_str) == Some("deletefile") {
                    self.metrics
                        .deletion_requests
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            self.metrics
                .rclone_invocations
                .fetch_add(1, Ordering::Relaxed);
            if args.first().map(String::as_str) == Some("mkdir") {
                self.metrics
                    .remote_mkdir_calls
                    .fetch_add(1, Ordering::Relaxed);
            }
            let output = match deadline {
                Some(deadline) => {
                    match tokio::time::timeout(
                        deadline,
                        reaped_output(&mut cmd, handoff, exact_inventory),
                    )
                    .await
                    {
                        Ok(output) => output,
                        // The child future is killed/reaped before this return. A
                        // provider may already have accepted a mutation. Do not
                        // overlap a retry or claim rollback of its remote effects.
                        Err(_) => {
                            Self::finish_native_attempt(credential_attempt).map_err(|_| {
                                RcloneFailure {
                                    class: RemoteErrorClass::Permanent,
                                    message:
                                        "native credential handoff failed; private output withheld"
                                            .into(),
                                }
                            })?;
                            return Err(RcloneFailure {
                            class: RemoteErrorClass::Retryable,
                            message: if authorize_root_creation.is_some() {
                                "destination setup request timed out; cloud outcome is unknown"
                            } else if directory_absence_only {
                                "destination listing timed out"
                            } else {
                                "deletion control request timed out; cloud outcome is unknown; resume only the same confirmed deletion plan"
                            }.into(),
                        });
                        }
                    }
                }
                None => reaped_output(&mut cmd, handoff, exact_inventory).await,
            };
            let helper_elapsed = started.elapsed();
            if deadline.is_some() {
                self.metrics
                    .deletion_command_ms
                    .fetch_add(helper_elapsed.as_millis() as u64, Ordering::Relaxed);
            }
            Self::finish_native_attempt(credential_attempt).map_err(|_| RcloneFailure {
                class: RemoteErrorClass::Permanent,
                message: "native credential handoff failed; private output withheld".into(),
            })?;
            if let Some(operation) = self.native_operation.filter(|_| {
                std::env::var_os("QUICKSAVE_DEV_UPLOAD_TIMING").as_deref()
                    == Some(std::ffi::OsStr::new("1"))
            }) {
                use std::io::Write;
                let command = match args.first().map(String::as_str) {
                    Some("lsd") => "lsd",
                    Some("lsjson") => "lsjson",
                    Some("cat") => "cat",
                    Some("mkdir") => "mkdir",
                    Some("copyto") => "copyto",
                    Some("deletefile") => "deletefile",
                    _ => "other",
                };
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "[QuickSave rclone control] operation={operation} command={command} attempt={attempt} admission_ms={} helper_ms={} total_ms={}",
                    started.duration_since(admission_started).as_millis(),
                    helper_elapsed.as_millis(),
                    admission_started.elapsed().as_millis(),
                );
            }
            let output = match output {
                Ok(output) => output,
                Err(error) => {
                    let failure = RcloneFailure {
                        class: classify_remote_error(None, &error.to_string()),
                        message: error.to_string(),
                    };
                    self.record_remote_error(failure.class);
                    if failure.class.is_retryable() && attempt < max_attempts {
                        self.wait_for_control_retry(attempt, failure.class, deadline.is_some())
                            .await;
                        continue;
                    }
                    return Err(failure);
                }
            };
            let diagnostics = String::from_utf8_lossy(&output.stderr);
            let message = diagnostics.trim();
            if exact_inventory && std::str::from_utf8(&output.stderr).is_err() {
                return Err(RcloneFailure {
                    class: RemoteErrorClass::Permanent,
                    message: "rclone inventory diagnostics are not UTF-8".into(),
                });
            }
            if output.status.success() {
                let stdout = if exact_inventory {
                    if !message.is_empty() {
                        return Err(RcloneFailure {
                            class: classify_remote_error(None, message),
                            message: "rclone inventory reported unexpected diagnostics".into(),
                        });
                    }
                    String::from_utf8(output.stdout).map_err(|_| RcloneFailure {
                        class: RemoteErrorClass::Permanent,
                        message: "rclone inventory is not UTF-8".into(),
                    })?
                } else {
                    String::from_utf8_lossy(&output.stdout).into_owned()
                };
                return Ok((stdout, started.elapsed()));
            }
            let status = output.status.code();
            let mut class = classify_remote_error(status, message);
            if directory_absence_only && class == RemoteErrorClass::NotFound && status != Some(3) {
                // FileNotFound is useful for object reads, not proof of a missing directory.
                class = RemoteErrorClass::Permanent;
            }
            if exact_inventory && class == RemoteErrorClass::NotFound {
                // lsjson can start writing the array before it discovers absence.
                // Any reported entry contradicts the missing-directory status.
                let no_entries = std::str::from_utf8(&output.stdout).is_ok_and(|text| {
                    matches!(text.trim(), "" | "[")
                        || serde_json::from_str::<Vec<ListedObject>>(text)
                            .is_ok_and(|entries| entries.is_empty())
                });
                if !no_entries {
                    return Err(RcloneFailure {
                        class: RemoteErrorClass::Permanent,
                        message: "rclone inventory output contradicts directory absence".into(),
                    });
                }
            }
            let failure = RcloneFailure {
                class,
                message: message.into(),
            };
            self.record_remote_error(failure.class);
            if failure.class.is_retryable() && attempt < max_attempts {
                self.wait_for_control_retry(attempt, failure.class, deadline.is_some())
                    .await;
                continue;
            }
            return Err(failure);
        }
        unreachable!("rclone retry count is always at least one")
    }

    async fn wait_for_control_retry(&self, attempt: u32, class: RemoteErrorClass, control: bool) {
        let started = std::time::Instant::now();
        self.retry_gate.wait_for_retry(attempt, class).await;
        if control {
            self.metrics
                .deletion_retry_wait_ms
                .fetch_add(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }

    async fn stat_inner(&self, key: &RemoteKey, control: bool) -> Result<Option<RemoteMeta>> {
        validate_remote_key(key)?;
        let _permit = self.download_limiter.acquire().await?;
        self.metrics
            .remote_stat_calls
            .fetch_add(1, Ordering::Relaxed);
        let args = vec![
            "lsjson".into(),
            "--stat".into(),
            "--no-modtime".into(),
            "--no-mimetype".into(),
            self.remote_path(key),
        ];
        let result = self
            .run_classified_with_deadline(
                args,
                (control || self.deletion_control).then_some(self.control_timeout),
                None,
                if control {
                    ControlOutput::General
                } else {
                    ControlOutput::Stat(key)
                },
            )
            .await
            .map(|(output, _)| output);
        match result {
            Ok(out) => {
                let object: ListedObject = serde_json::from_str(&out)
                    .map_err(|_| StateError::Integrity("cloud object stat is malformed".into()))?;
                if object.is_dir {
                    Ok(None)
                } else if object.size < 0 {
                    Err(StateError::Integrity(
                        "cloud object has an unknown size".into(),
                    ))
                } else {
                    Ok(Some(RemoteMeta {
                        key: key.clone(),
                        size: object.size as u64,
                    }))
                }
            }
            Err(failure) if failure.class == RemoteErrorClass::NotFound => Ok(None),
            Err(failure) => Err(failure.into_state_error()),
        }
    }

    async fn run_with_progress(
        &self,
        args: Vec<String>,
        mut on_progress: impl FnMut(u64) -> Result<()>,
    ) -> Result<DownloadAttemptTiming> {
        forbid_rclone_sync(&args)?;
        if let Some(arg) =
            self.extra_args.iter().chain(args.iter()).find(|arg| {
                !noland_rclone_adapter::provider_arg_is_allowed(self.provider_kind, arg)
            })
        {
            return Err(StateError::Invalid(format!(
                "Provider-specific rclone option {arg} cannot be used with {}",
                self.provider_kind.label(),
            )));
        }

        let max_attempts = self.tuning.max_attempts.max(1);
        for attempt in 1..=max_attempts {
            self.retry_gate.wait_for_turn().await;
            let credential_attempt = self.begin_native_attempt().await?;
            let started = std::time::Instant::now();
            let mut observer_wait = std::time::Duration::ZERO;
            self.metrics
                .rclone_invocations
                .fetch_add(1, Ordering::Relaxed);
            let mut cmd = crate::native_runtime::command()?;
            #[cfg(test)]
            if let Some(executable) = &self.progress_executable {
                cmd = Command::new("/bin/sh");
                cmd.arg(executable);
            }
            cmd.args(&self.extra_args)
                .args(&args)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            let mut child = match spawn_checked(&mut cmd, self.credential_handoff.as_deref()) {
                Ok(child) => ReapedChild(
                    child,
                    credential_attempt
                        .as_ref()
                        .map(|attempt| attempt.config_handoff()),
                ),
                Err(error) => {
                    let failure = RcloneFailure {
                        class: classify_remote_error(None, &error.to_string()),
                        message: error.to_string(),
                    };
                    self.record_remote_error(failure.class);
                    if failure.class.is_retryable() && attempt < max_attempts {
                        self.retry_gate.wait_for_retry(attempt, failure.class).await;
                        continue;
                    }
                    return Err(failure.into_state_error());
                }
            };
            let stderr = child.stderr.take().ok_or_else(|| {
                StateError::Storage("rclone progress stream was not available".into())
            })?;
            let mut lines = BoundedProgressLines::new(stderr);
            let mut error_output = String::new();
            let mut pressure_tick = tokio::time::interval(
                self.stream_policy
                    .observation_interval
                    .max(std::time::Duration::from_millis(1)),
            );
            pressure_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let line = tokio::select! {
                    line = lines.next_line() => line?,
                    _ = pressure_tick.tick() => {
                        self.download_limiter
                            .observe_local_pressure((self.stream_policy.io_pressure)());
                        continue;
                    }
                };
                let Some(line) = line else { break };
                if let Some(bytes) = parse_rclone_stats_bytes(&line) {
                    let local = std::time::Instant::now();
                    let observed = on_progress(bytes);
                    observer_wait = observer_wait.saturating_add(local.elapsed());
                    if let Err(error) = observed {
                        let _ = child.kill().await;
                        return Err(error);
                    }
                } else {
                    if !error_output.is_empty() {
                        error_output.push('\n');
                    }
                    error_output.push_str(&line);
                    if error_output.len() > 16 * 1024 {
                        let mut start = error_output.len() - 16 * 1024;
                        while !error_output.is_char_boundary(start) {
                            start += 1;
                        }
                        error_output.drain(..start);
                    }
                }
            }
            let status = child.wait().await?;
            Self::finish_native_attempt(credential_attempt)?;
            if status.success() {
                return Ok(DownloadAttemptTiming {
                    elapsed: started.elapsed(),
                    observer_wait,
                });
            }
            let failure = RcloneFailure {
                class: classify_remote_error(status.code(), error_output.trim()),
                message: error_output.trim().to_string(),
            };
            self.record_remote_error(failure.class);
            if failure.class.is_retryable() && attempt < max_attempts {
                self.retry_gate.wait_for_retry(attempt, failure.class).await;
                continue;
            }
            return Err(failure.into_state_error());
        }
        unreachable!("rclone retry count is always at least one")
    }

    async fn copy_staged(
        &self,
        stage: &StagingTree,
        immutable: bool,
        observer: Option<&(dyn ImmutableUploadObserver + '_)>,
    ) -> Result<()> {
        let waiting = std::time::Instant::now();
        let size = if stage
            .objects
            .iter()
            .any(|o| o.key.as_str().starts_with("packs/"))
        {
            stage.bytes
        } else {
            0
        };
        let profile =
            crate::link::prepare(self.provider_kind, true, size, &self.upload_limiter).await;
        let width = stage.files.min(self.tuning.rclone_transfers);
        let requested = if stage.files == 1 {
            profile.map_or(1, |p| {
                p.upload_parts(&self.capabilities, &self.command_builder.profile().rclone_backend_args, size)
            })
        } else {
            width
        };
        let mut permit = self.upload_limiter.acquire_slots(requested).await?;
        let parts = if stage.files == 1 { permit.slots() } else { 1 };
        let limiter_wait = waiting.elapsed();
        let mut current_tuning = self.tuning.clone();
        current_tuning.rclone_transfers = permit.slots().min(stage.files);
        current_tuning.max_parallel_uploads = permit.slots();
        current_tuning.rclone_checkers = current_tuning.rclone_checkers.min(permit.slots());
        let mut args = self.command_builder.upload_copy_args(
            &current_tuning,
            stage.root.display().to_string(),
            self.root_remote(),
            immutable,
        )?;
        // A failed probe must not let backend defaults multiply the granted slots.
        crate::link::Profile::tune_upload(profile, &mut args, parts);
        let mut remaining = stage.files;
        let result = self
            .run_upload(
                args,
                &stage.objects,
                observer,
                |_, _| {
                    remaining = remaining.saturating_sub(1);
                    permit.retain_slots(remaining);
                    Ok(())
                },
                limiter_wait,
                upload::UploadPolicy {
                    io_pressure: self.stream_policy.io_pressure,
                    transfer_slots: current_tuning.rclone_transfers * parts,
                    ..upload::UploadPolicy::default()
                },
            )
            .await;
        drop(permit);
        result.map(|_| ())
    }

    async fn put_metadata_entries(&self, entries: &[MetadataWrite]) -> Result<Vec<RemoteMeta>> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let mut output = Vec::with_capacity(entries.len());
        let tuning = self.tuning.normalized();
        let mut offset = 0;
        while offset < entries.len() {
            let end = (offset + tuning.max_bulk_files).min(entries.len());
            let chunk = &entries[offset..end];
            let mut stage = self.staging_tree("metadata", None)?;
            for entry in chunk {
                validate_remote_key(&entry.key)?;
                stage.write(&entry.key, &entry.bytes)?;
            }
            self.copy_staged(&stage, false, None).await?;
            for entry in chunk {
                output.push(RemoteMeta {
                    key: entry.key.clone(),
                    size: entry.bytes.len() as u64,
                });
            }
            offset = end;
        }
        Ok(output)
    }

    fn log_pack_stage<T>(
        &self,
        operation: Option<uuid::Uuid>,
        stage: &'static str,
        result: Result<T>,
    ) -> Result<T> {
        if let (Some(operation), Err(error)) = (operation, &result) {
            let _ = write_pack_stage_failure(
                std::io::stderr().lock(),
                operation,
                self.provider_kind,
                stage,
                error,
            );
        }
        result
    }

    async fn upload_compared(
        &self,
        uploads: &[ImmutableUpload],
        comparison: crate::RemoteKnownComparison,
        observer: Option<&(dyn ImmutableUploadObserver + '_)>,
    ) -> Result<Vec<RemoteMeta>> {
        comparison.ensure_immutable()?;
        let native_pack_operation = self.native_operation;
        self.metrics
            .remote_upload_calls
            .fetch_add(uploads.len() as u64, Ordering::Relaxed);
        let tuning = self.tuning.normalized();
        let mut uploaded_by_key: HashMap<RemoteKey, RemoteMeta> = comparison
            .known
            .into_iter()
            .map(|meta| (meta.key.clone(), meta))
            .collect();
        if let Some(observer) = observer {
            let known = uploads
                .iter()
                .filter(|upload| uploaded_by_key.contains_key(&upload.key))
                .cloned()
                .collect::<Vec<_>>();
            if !known.is_empty() {
                observer.completed(&known, ImmutableUploadCompletion::ReusedRemote)?;
            }
        }
        let mut offset = 0;
        while offset < comparison.missing.len() {
            let mut end = offset;
            let mut bytes = 0u64;
            // rclone retains the last 100 transfer/check records per job.
            let max_files = tuning.max_bulk_files.min(48);
            while end < comparison.missing.len() && end - offset < max_files {
                let size = self
                    .log_pack_stage(
                        native_pack_operation,
                        "inspect_local_pack",
                        std::fs::metadata(&comparison.missing[end].local).map_err(StateError::from),
                    )?
                    .len();
                if size > tuning.max_bulk_bytes {
                    return Err(StateError::Invalid(
                        "immutable object exceeds transfer byte budget".into(),
                    ));
                }
                if bytes.saturating_add(size) > tuning.max_bulk_bytes {
                    break;
                }
                bytes += size;
                end += 1;
            }
            let mut stage = self.log_pack_stage(
                native_pack_operation,
                "create_staging_tree",
                self.staging_tree("immutable", Some(&comparison.missing[offset].local)),
            )?;
            for upload in &comparison.missing[offset..end] {
                self.log_pack_stage(
                    native_pack_operation,
                    "stage_pack",
                    stage.link_or_copy(&upload.local, &upload.key),
                )?;
            }
            // Even keys absent from the inventory go through --immutable. The
            // listing is an optimization, never permission to overwrite a race.
            self.copy_staged(&stage, true, observer).await?;
            for upload in &comparison.missing[offset..end] {
                uploaded_by_key.insert(
                    upload.key.clone(),
                    RemoteMeta {
                        key: upload.key.clone(),
                        size: self
                            .log_pack_stage(
                                native_pack_operation,
                                "inspect_pack_after_copy",
                                std::fs::metadata(&upload.local).map_err(StateError::from),
                            )?
                            .len(),
                    },
                );
            }
            offset = end;
        }
        uploads
            .iter()
            .map(|upload| {
                uploaded_by_key.remove(&upload.key).ok_or_else(|| {
                    StateError::Storage(format!(
                        "bulk upload produced no result for {}",
                        upload.key.as_str()
                    ))
                })
            })
            .collect()
    }
}

fn drive_uses_default_root(session: &EphemeralRcloneSession) -> bool {
    let section = format!("[{}]", session.remote_name);
    let mut lines = session
        .config_ini
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', ';']));
    lines.next() == Some(section.as_str())
        && lines.all(|line| {
            line.split_once('=').is_some_and(|(key, _)| {
                matches!(key.trim(), "type" | "token" | "client_id" | "client_secret")
            })
        })
}

fn write_pack_stage_failure(
    mut output: impl std::io::Write,
    operation: uuid::Uuid,
    provider: ProviderKind,
    stage: &'static str,
    error: &StateError,
) -> std::io::Result<()> {
    use std::io::ErrorKind;
    let reason = match error {
        StateError::Io(io) => match io.kind() {
            ErrorKind::NotFound => "missing_local_file",
            ErrorKind::PermissionDenied => "local_access_denied",
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => "local_storage_full",
            _ => "local_io",
        },
        StateError::UnsafePath(_) => "unsafe_local_path",
        StateError::Integrity(_) => "local_integrity",
        _ => "local_stage_failed",
    };
    writeln!(output, "[QuickSave rclone pack staging] operation={operation} provider={} stage={stage} reason={reason}", provider.as_str())
}

struct StagingTree {
    root: PathBuf,
    files: usize,
    bytes: u64,
    objects: Vec<ImmutableUpload>,
    #[cfg(windows)]
    native_source: noland_snapshot::SourcePath,
    #[cfg(windows)]
    native_directory: std::fs::File,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "PascalCase")]
struct ListedObject {
    path: String,
    size: i64,
    is_dir: bool,
}

pub const REPOSITORY_SETUP_FOLDERS: [&str; 5] =
    ["catalog", "bundles", "packs", "checkpoints", "instances"];

fn parse_listing(prefix: &RemoteKey, output: &str) -> Result<Vec<RemoteEntry>> {
    let objects: Vec<ListedObject> = serde_json::from_str(output)
        .map_err(|_| StateError::Integrity("cloud inventory is malformed or incomplete".into()))?;
    let mut seen = std::collections::HashSet::new();
    objects
        .into_iter()
        .map(|object| {
            if object.path.split('/').any(|p| {
                p.is_empty() || matches!(p, "." | "..") || p.contains(['\\', '\0', '\n', '\r'])
            }) {
                return Err(StateError::UnsafePath(
                    "noncanonical cloud inventory path".into(),
                ));
            }
            crate::transfer::validate_remote_key(&RemoteKey::new(&object.path))?;
            let key = prefix.join(&object.path);
            if !seen.insert(key.clone()) || (!object.is_dir && object.size < 0) {
                return Err(StateError::Integrity(
                    "cloud inventory contains ambiguous objects or sizes".into(),
                ));
            }
            Ok(RemoteEntry {
                key,
                size: object.size.max(0) as u64,
                is_prefix: object.is_dir,
            })
        })
        .collect()
}

impl StagingTree {
    fn new(label: &str) -> Result<Self> {
        Self::create_under(&std::env::temp_dir(), label)
    }

    fn near(label: &str, source: &Path) -> Result<Self> {
        if let Some(parent) = source.parent() {
            if let Ok(stage) = Self::create_under(parent, label) {
                return Ok(stage);
            }
        }
        Self::new(label)
    }

    fn create_under(parent: &Path, label: &str) -> Result<Self> {
        #[cfg(unix)]
        let parent = std::fs::canonicalize(parent)?;
        let root = parent.join(format!(".noland-rclone-{label}-{}", uuid::Uuid::new_v4()));
        crate::native_fs::create_private_directory(&root)?;
        #[cfg(windows)]
        let native_source = noland_snapshot::SourcePath::new(&root)?;
        #[cfg(windows)]
        let native_directory = crate::native_fs::directory_handle(&root)?;
        Ok(Self {
            root,
            files: 0,
            bytes: 0,
            objects: Vec::new(),
            #[cfg(windows)]
            native_source,
            #[cfg(windows)]
            native_directory,
        })
    }

    fn path_for(&self, key: &RemoteKey) -> Result<PathBuf> {
        validate_remote_key(key)?;
        Ok(self.root.join(key.as_str()))
    }

    fn link_or_copy(&mut self, source: &Path, key: &RemoteKey) -> Result<()> {
        let destination = self.path_for(key)?;
        #[cfg(windows)]
        {
            let parent = destination
                .parent()
                .ok_or_else(|| StateError::UnsafePath("staging file has no parent".into()))?;
            crate::native_fs::ensure_private_directory(parent)?;
            crate::native_fs::verify_directory(
                &self.native_source,
                &self.native_directory,
                &self.root,
            )?;
            let target = noland_snapshot::SourcePath::new(&destination)?;
            let mut input = noland_snapshot::SourcePath::new(source)?.open_regular()?;
            let size = input.metadata()?.len();
            if std::fs::hard_link(source, &destination).is_err() {
                let mut file = target.open_partial_private(true)?;
                std::io::copy(&mut input, &mut file)?;
            }
            self.objects
                .push(ImmutableUpload::new(destination, key.clone()));
            self.files += 1;
            self.bytes = self.bytes.saturating_add(size);
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            if let Some(parent) = destination.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if std::fs::hard_link(source, &destination).is_err() {
                std::fs::copy(source, &destination)?;
            }
            self.objects
                .push(ImmutableUpload::new(destination, key.clone()));
            self.files += 1;
            self.bytes = self.bytes.saturating_add(std::fs::metadata(source)?.len());
            Ok(())
        }
    }

    fn write(&mut self, key: &RemoteKey, bytes: &[u8]) -> Result<()> {
        let destination = self.path_for(key)?;
        #[cfg(windows)]
        {
            use std::io::Write;
            let parent = destination
                .parent()
                .ok_or_else(|| StateError::UnsafePath("staging file has no parent".into()))?;
            crate::native_fs::ensure_private_directory(parent)?;
            crate::native_fs::verify_directory(
                &self.native_source,
                &self.native_directory,
                &self.root,
            )?;
            let mut file =
                noland_snapshot::SourcePath::new(&destination)?.open_partial_private(true)?;
            file.write_all(bytes)?;
        }
        #[cfg(not(windows))]
        {
            if let Some(parent) = destination.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&destination, bytes)?;
        }
        self.objects
            .push(ImmutableUpload::new(destination, key.clone()));
        self.files += 1;
        self.bytes = self.bytes.saturating_add(bytes.len() as u64);
        Ok(())
    }
}

impl Drop for StagingTree {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let cleanup = || -> Result<()> {
                use std::collections::BTreeSet;
                crate::native_fs::verify_directory(
                    &self.native_source,
                    &self.native_directory,
                    &self.root,
                )?;
                let mut directories = BTreeSet::new();
                for object in &self.objects {
                    if !object.local.starts_with(&self.root) {
                        return Err(StateError::UnsafePath(
                            "staging object escaped its owned root".into(),
                        ));
                    }
                    let parent = object.local.parent().ok_or_else(|| {
                        StateError::UnsafePath("staging object has no parent".into())
                    })?;
                    let directory = crate::native_fs::directory_handle(parent)?;
                    let leaf = object
                        .local
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| StateError::UnsafePath("staging leaf is invalid".into()))?;
                    let child = noland_snapshot::SourcePath::child(&directory, leaf.into())?;
                    match child.metadata() {
                        Ok(expected) => {
                            crate::native_windows::remove_staged_file(&directory, leaf, &expected)?
                        }
                        Err(StateError::Io(error))
                            if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error),
                    }
                    let mut parent = parent;
                    while parent != self.root {
                        directories.insert(parent.to_path_buf());
                        parent = parent.parent().ok_or_else(|| {
                            StateError::UnsafePath("staging directory escaped root".into())
                        })?;
                    }
                }
                let mut directories: Vec<_> = directories.into_iter().collect();
                directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
                for path in directories {
                    let source = noland_snapshot::SourcePath::new(&path)?;
                    let directory = crate::native_fs::directory_handle(&path)?;
                    crate::native_fs::remove_empty_directory(&source, &directory)?;
                }
                crate::native_fs::remove_empty_directory(
                    &self.native_source,
                    &self.native_directory,
                )
            };
            // An error retains only this private staging namespace. The outer
            // checked session finish refuses a successful cleanup of leftovers.
            let _ = cleanup();
        }
        #[cfg(not(windows))]
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[async_trait]
impl SharedStorageProvider for RcloneStorage {
    fn finish_upload_inventory(&self) {
        #[cfg(unix)]
        self.close_inventory_pool();
    }

    async fn check_full_deletion_support(&self) -> Result<()> {
        if self.permanent_delete_flags().is_empty() {
            return Ok(());
        }
        let mut args = vec!["deletefile".into(), "--help".into()];
        args.extend(
            self.permanent_delete_flags()
                .iter()
                .map(|flag| (*flag).into()),
        );
        // Help parses flags without accessing any objects or cloud credentials.
        self.run(args).await.map_err(|_|StateError::Storage("installed rclone lacks the provider's permanent-delete options; update rclone before deleting (no deletion started)".into()))?;
        Ok(())
    }
    async fn remove_empty_bundle(
        &self,
        app: &noland_state_core::AppId,
        bundle: uuid::Uuid,
    ) -> Result<()> {
        let key = RemoteKey::new(noland_state_core::bundle_dir(app, bundle));
        crate::transfer::validate_remote_key(&key)?;
        let mut args = vec!["rmdir".into(), self.remote_path(&key)];
        args.extend(
            self.permanent_delete_flags()
                .iter()
                .map(|flag| (*flag).into()),
        );
        match self.run_classified(args).await {
            Ok(_) => {}
            Err(failure) if failure.class == RemoteErrorClass::NotFound => {}
            Err(failure) => return Err(failure.into_state_error()),
        }
        Ok(())
    }
    async fn delete_object(&self, key: &RemoteKey) -> Result<()> {
        crate::deletion::validate_deletable_key(key)?;
        if self.stat_for_deletion(key).await?.is_some() {
            // Trash still consumes Drive quota; delete this exact object permanently.
            self.run_control(self.deletion_args(key)?)
                .await
                .map_err(RcloneFailure::into_state_error)?;
        }
        if self.stat_for_deletion(key).await?.is_some() {
            return Err(StateError::Storage(
                "deleted object is still present".into(),
            ));
        }
        Ok(())
    }

    async fn delete_prevalidated(&self, object: &crate::PrevalidatedDeletion) -> Result<()> {
        match self.run_control(self.deletion_args(object.key())?).await {
            Ok(_) => Ok(()),
            Err(failure) if failure.class == RemoteErrorClass::NotFound => Ok(()),
            Err(failure) => Err(failure.into_state_error()),
        }
    }

    async fn stat_for_deletion(&self, key: &RemoteKey) -> Result<Option<RemoteMeta>> {
        self.stat_inner(key, true).await
    }

    async fn health_check(&self) -> Result<Health> {
        let deadline = (self.deletion_control || self.provider_kind.uses_bucket_root())
            .then_some(self.control_timeout);
        match self
            .list_configured_root(RootListing::DirectoryNames, deadline)
            .await
        {
            Ok(detail) => Ok(Health {
                ok: true,
                provider: self.provider_label(),
                detail: detail.unwrap_or_else(|| {
                    "virtual prefix absent; exact bucket or container listing succeeded".into()
                }),
            }),
            Err(err) => Ok(Health {
                ok: false,
                provider: self.provider_label(),
                detail: err.into_state_error().to_string(),
            }),
        }
    }

    async fn ensure_root(&self) -> Result<()> {
        self.root_ready
            .get_or_try_init(|| async {
                if self.native_scratch.is_some() {
                    if self.credential_handoff.is_none() {
                        return Err(StateError::Conflict(
                            "native upload destination verification requires a guarded provider session"
                                .into(),
                        ));
                    }
                    // An absent virtual prefix needs no mkdir. Check that its bucket
                    // still lists under the same session before allowing the upload.
                    // This does not pin the destination against later remote changes.
                    return match self
                        .list_configured_root(RootListing::DirectoryNames, Some(self.control_timeout))
                        .await
                    {
                        Ok(_) => Ok(()),
                        Err(failure) if failure.class == RemoteErrorClass::NotFound => {
                            Err(StateError::NotFound(
                                "configured upload destination does not exist; create it explicitly before uploading".into(),
                            ))
                        }
                        Err(failure) => Err(failure.into_private_state_error()),
                    };
                }
                self.run(self.root_mkdir_args()).await?;
                // Native destinations have already taken the guarded path above.
                if matches!(self.backend_type.as_str(), "s3" | "b2" | "azureblob" | "google cloud storage") {
                    return Ok(());
                }
                for child in REPOSITORY_SETUP_FOLDERS {
                    let _ = self
                        .run(vec!["mkdir".into(), self.remote_path(&RemoteKey::new(child))])
                        .await;
                }
                Ok::<(), StateError>(())
            })
            .await?;
        Ok(())
    }

    async fn stat(&self, key: &RemoteKey) -> Result<Option<RemoteMeta>> {
        self.stat_inner(key, false).await
    }

    async fn upload_immutable(&self, local: &Path, key: &RemoteKey) -> Result<RemoteMeta> {
        validate_remote_key(key)?;
        let size = std::fs::metadata(local)?.len();
        self.metrics
            .remote_upload_calls
            .fetch_add(1, Ordering::Relaxed);
        let mut stage = self.staging_tree("single", Some(local))?;
        stage.link_or_copy(local, key)?;
        self.copy_staged(&stage, true, None).await?;
        Ok(RemoteMeta {
            key: key.clone(),
            size,
        })
    }

    async fn upload_immutable_bulk(&self, uploads: &[ImmutableUpload]) -> Result<Vec<RemoteMeta>> {
        self.upload_immutable_bulk_observed(uploads, None).await
    }

    async fn upload_immutable_bulk_observed(
        &self,
        uploads: &[ImmutableUpload],
        observer: Option<&(dyn ImmutableUploadObserver + '_)>,
    ) -> Result<Vec<RemoteMeta>> {
        if uploads.is_empty() {
            return Ok(Vec::new());
        }
        let comparison = crate::RemoteKnownComparison {
            missing: uploads.to_vec(),
            ..Default::default()
        };
        self.upload_compared(uploads, comparison, observer).await
    }

    async fn upload_immutable_bulk_known_observed(
        &self,
        uploads: &[ImmutableUpload],
        known: &crate::RemoteKnownSet,
        observer: Option<&(dyn ImmutableUploadObserver + '_)>,
    ) -> Result<Vec<RemoteMeta>> {
        self.upload_compared(uploads, known.compare(uploads)?, observer)
            .await
    }

    fn transfer_tuning(&self) -> TransferTuning {
        self.tuning.clone()
    }

    fn supports_parallel_upload_groups(&self) -> bool {
        true
    }

    fn supports_targeted_uploads(&self) -> bool {
        true
    }

    async fn download(&self, key: &RemoteKey, dest: &Path) -> Result<()> {
        self.download_observed(key, dest, None).await
    }

    async fn read_small(&self, key: &RemoteKey, limit: u64) -> Result<Vec<u8>> {
        self.read_small_bounded(key, limit).await
    }

    async fn download_observed(
        &self,
        key: &RemoteKey,
        dest: &Path,
        observer: Option<&(dyn DownloadObserver + '_)>,
    ) -> Result<()> {
        self.download_limiter
            .observe_local_pressure((self.stream_policy.io_pressure)());
        let permit = self
            .download_limiter
            .acquire_slots(self.tuning.rclone_download_streams)
            .await?;
        self.metrics
            .remote_download_calls
            .fetch_add(1, Ordering::Relaxed);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut current_tuning = self.tuning.clone();
        current_tuning.rclone_download_streams = permit.slots();
        let args = self.command_builder.download_copyto_args(
            &current_tuning,
            self.remote_path(key),
            dest.display().to_string(),
        );
        if let Some(observer) = observer {
            observer.transfer_started()?;
        }
        // Even callers without a UI observer need bounded, periodic pressure
        // observations so a temporary local cap can clear before file EOF.
        let result = self
            .run_with_progress(args, |bytes| {
                observer.map_or(Ok(()), |observer| observer.transfer_progress(bytes))
            })
            .await;
        if let Ok(timing) = &result {
            let bytes = std::fs::metadata(dest).map(|meta| meta.len()).unwrap_or(0);
            let pressured = (self.stream_policy.io_pressure)();
            self.download_limiter.observe_local_pressure(pressured);
            if !pressured {
                if let Some(network) = timing.network_sample() {
                    self.download_limiter
                        .record_success(bytes / permit.slots() as u64, network);
                }
            }
        }
        drop(permit);
        result?;
        if let Ok(metadata) = std::fs::metadata(dest) {
            self.metrics
                .bytes_downloaded
                .fetch_add(metadata.len(), Ordering::Relaxed);
        }
        Ok(())
    }

    async fn prepare_upload(&self, bytes: u64) -> Option<crate::link::Profile> {
        #[cfg(unix)]
        self.publication_phase.store(false, Ordering::Release);
        crate::link::prepare(self.provider_kind, true, bytes, &self.upload_limiter).await
    }
    fn upload_feedback(&self) -> Option<crate::link::Profile> {
        crate::link::upload_history(self.provider_kind, self.upload_limiter.current())
    }
    async fn prepare_download(&self, bytes: u64) -> Option<crate::link::Profile> {
        crate::link::prepare(self.provider_kind, false, bytes, &self.download_limiter).await
    }
    fn supports_streaming_downloads(&self) -> bool {
        true
    }

    async fn download_stream_observed(
        &self,
        key: &RemoteKey,
        _scratch: &Path,
        consumer: &dyn DownloadStreamConsumer,
        observer: Option<&(dyn DownloadObserver + '_)>,
    ) -> Result<()> {
        crate::fetch::validate_exact_read_key(key)?;
        let waiting = std::time::Instant::now();
        self.download_limiter
            .observe_local_pressure((self.stream_policy.io_pressure)());
        let _permit = self.download_limiter.acquire().await?;
        let mut diagnostics = StreamTransferDiagnostics {
            worker_ceiling: self.download_limiter.max(),
            effective_worker_limit: self.download_limiter.current(),
            reserved_transfer_slots: self.download_limiter.active(),
            queued_transfer_requests: self.download_limiter.queued(),
            controller_epoch: self.download_limiter.epoch(),
            limiter_wait_us: stream::micros(waiting.elapsed()),
            ..StreamTransferDiagnostics::default()
        };
        let mut args = self
            .command_builder
            .download_stream_args(self.root_remote());
        let range = consumer.byte_range();
        crate::link::range_args(&mut args, range)?;
        forbid_rclone_sync(&args)?;
        if let Some(arg) =
            self.extra_args.iter().chain(args.iter()).find(|arg| {
                !noland_rclone_adapter::provider_arg_is_allowed(self.provider_kind, arg)
            })
        {
            return Err(StateError::Invalid(format!(
                "unsupported provider streaming option {arg}"
            )));
        }
        self.metrics
            .remote_download_calls
            .fetch_add(1, Ordering::Relaxed);
        for attempt in 1..=self.tuning.max_attempts.max(1) {
            let waiting = std::time::Instant::now();
            self.retry_gate.wait_for_turn().await;
            let mut credential_attempt = self.begin_native_attempt().await?;
            diagnostics.retry_wait_us = diagnostics
                .retry_wait_us
                .saturating_add(stream::micros(waiting.elapsed()));
            diagnostics.attempt = attempt;
            diagnostics.attempt_bytes = 0;
            diagnostics.phase = "receiving".into();
            diagnostics.effective_worker_limit = self.download_limiter.current();
            diagnostics.reserved_transfer_slots = self.download_limiter.active();
            diagnostics.queued_transfer_requests = self.download_limiter.queued();
            diagnostics.controller_epoch = self.download_limiter.epoch();
            let processing = std::time::Instant::now();
            consumer.restart().await?;
            diagnostics.consumer_us = diagnostics
                .consumer_us
                .saturating_add(stream::micros(processing.elapsed()));
            if let Some(observer) = observer {
                observer.transfer_started()?;
            }
            let (mut child, pack_read_lease) = self
                .spawn_pack_reader(
                    key,
                    &args,
                    range.is_none() && attempt == 1 && self.tuning.max_attempts > 1,
                )
                .await?;
            let reused_client = pack_read_lease.is_some();
            diagnostics.reused_client = reused_client;
            stream::observe(observer, &diagnostics)?;
            let stdin = child.stdin.take();
            let input = async move {
                match stdin {
                    Some(stdin) => send_exact_read_key(stdin, key).await,
                    None if reused_client => Ok(()),
                    None => Err(std::io::Error::other("rclone stdin missing")),
                }
            };
            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| StateError::Storage("rclone stdout missing".into()))?;
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| StateError::Storage("rclone stderr missing".into()))?;
            let before_network = diagnostics.network_wait_us;
            let before_consumer = diagnostics.consumer_us;
            let allow_slow_restart =
                diagnostics.slow_restarts == 0 && attempt < self.tuning.max_attempts.max(1);
            let starting_pressure = (self.stream_policy.io_pressure)();
            self.download_limiter
                .observe_local_pressure(starting_pressure);
            let initial_context = PeerContext::new(
                self.download_limiter.active(),
                1,
                self.download_limiter.epoch(),
            );
            let sample_stable = std::sync::atomic::AtomicBool::new(!starting_pressure);
            let stable = &sample_stable;
            let pressure_cache =
                std::cell::Cell::new((std::time::Instant::now(), starting_pressure));
            let observation_interval = self
                .stream_policy
                .observation_interval
                .max(std::time::Duration::from_millis(1));
            let observe_context = move || {
                let (observed, mut pressured) = pressure_cache.get();
                if observed.elapsed() >= observation_interval {
                    pressured = (self.stream_policy.io_pressure)();
                    pressure_cache.set((std::time::Instant::now(), pressured));
                    self.download_limiter.observe_local_pressure(pressured);
                }
                let context = PeerContext::new(
                    self.download_limiter.active(),
                    1,
                    self.download_limiter.epoch(),
                );
                if pressured || context != initial_context {
                    stable.store(false, Ordering::Relaxed);
                }
                context
            };
            let (done, ended) = tokio::sync::oneshot::channel();
            // No detached tasks. An unsuccessful read kills the child before
            // draining stderr; successful EOF bounds only exit housekeeping.
            let stream = async {
                let result = stream::read_attempt(
                    &mut stdout,
                    consumer,
                    observer,
                    &mut diagnostics,
                    &self.stream_peers,
                    self.stream_policy,
                    allow_slow_restart,
                    &self.metrics.bytes_downloaded,
                    observe_context,
                )
                .await;
                if result.is_err() {
                    let _ = child.start_kill();
                }
                let _ = done.send(std::time::Instant::now());
                result
            };
            let (read, (tail, exit_wait), input) = tokio::join!(
                stream,
                drain_stream_errors(stderr, ended, self.stream_policy.exit_timeout),
                tokio::time::timeout(self.stream_policy.idle_timeout, input),
            );
            diagnostics.process_exit_wait_us =
                diagnostics.process_exit_wait_us.saturating_add(exit_wait);
            let mut reason = None;
            let mut retry_class = RemoteErrorClass::Retryable;
            let bytes = match read {
                Ok(bytes) => bytes,
                Err(StreamReadFailure::Local(error)) => {
                    kill_and_reap_for_retry(&mut child).await?;
                    diagnostics.phase = "consumer_error".into();
                    let _ = stream::observe(observer, &diagnostics);
                    return Err(error);
                }
                Err(error) => {
                    match error {
                        StreamReadFailure::Idle => {
                            diagnostics.idle_restarts +=
                                u32::from(attempt < self.tuning.max_attempts.max(1))
                        }
                        StreamReadFailure::SlowPeer => diagnostics.slow_restarts += 1,
                        StreamReadFailure::Local(_) => unreachable!(),
                    }
                    reason = Some(error.message());
                    0
                }
            };
            let tail = match tail {
                Ok(tail) => tail,
                Err(_) => {
                    diagnostics.exit_restarts +=
                        u32::from(attempt < self.tuning.max_attempts.max(1));
                    reason.get_or_insert("rclone stderr did not finish after stream EOF");
                    Vec::new()
                }
            };
            if reason.is_none() {
                let waiting = std::time::Instant::now();
                let status =
                    tokio::time::timeout(self.stream_policy.exit_timeout, child.wait()).await;
                diagnostics.process_exit_wait_us = diagnostics
                    .process_exit_wait_us
                    .saturating_add(stream::micros(waiting.elapsed()));
                match status {
                    Ok(status) => {
                        let status = status?;
                        Self::finish_native_attempt(credential_attempt.take())?;
                        if status.success() {
                            if !matches!(input, Ok(Ok(()))) {
                                return Err(StateError::Storage(
                                    "rclone did not accept the pack lookup key".into(),
                                ));
                            }
                            let receive = std::time::Duration::from_micros(
                                diagnostics.network_wait_us.saturating_sub(before_network),
                            );
                            let consumed = std::time::Duration::from_micros(
                                diagnostics.consumer_us.saturating_sub(before_consumer),
                            );
                            let processing = std::time::Instant::now();
                            let finished = consumer.finish().await;
                            diagnostics.consumer_us = diagnostics
                                .consumer_us
                                .saturating_add(stream::micros(processing.elapsed()));
                            if let Err(error) = finished {
                                diagnostics.phase = "consumer_error".into();
                                let _ = stream::observe(observer, &diagnostics);
                                return Err(error);
                            }
                            // Disk/decoder backpressure is not provider congestion.
                            let pressured = (self.stream_policy.io_pressure)();
                            self.download_limiter.observe_local_pressure(pressured);
                            if !pressured && consumed <= receive / 3 {
                                self.download_limiter.record_success(bytes, receive);
                                crate::link::observe(
                                    self.provider_kind,
                                    false,
                                    bytes,
                                    receive,
                                    diagnostics.first_payload_wait_us,
                                    self.download_limiter.active(),
                                );
                                if sample_stable.load(Ordering::Relaxed)
                                    && PeerContext::new(
                                        self.download_limiter.active(),
                                        1,
                                        self.download_limiter.epoch(),
                                    ) == initial_context
                                {
                                    self.stream_peers.record_with_context(
                                        bytes,
                                        receive,
                                        consumed,
                                        initial_context,
                                    );
                                }
                            }
                            diagnostics.effective_worker_limit = self.download_limiter.current();
                            diagnostics.reserved_transfer_slots = self.download_limiter.active();
                            diagnostics.queued_transfer_requests = self.download_limiter.queued();
                            diagnostics.controller_epoch = self.download_limiter.epoch();
                            diagnostics.phase = "completed".into();
                            stream::observe(observer, &diagnostics)?;
                            return Ok(());
                        }
                        if reused_client {
                            // Source behavior: the HTTP bridge can mask the
                            // provider error; classify the next direct attempt.
                            reason = Some("reused Drive stream failed");
                        } else {
                            let failure = RcloneFailure {
                                class: classify_remote_error(
                                    status.code(),
                                    &String::from_utf8_lossy(&tail),
                                ),
                                message: String::from_utf8_lossy(&tail).trim().to_string(),
                            };
                            self.record_remote_error(failure.class);
                            if !failure.class.is_retryable()
                                || attempt == self.tuning.max_attempts.max(1)
                            {
                                diagnostics.phase = "failed".into();
                                let _ = stream::observe(observer, &diagnostics);
                                return Err(failure.into_state_error());
                            }
                            retry_class = failure.class;
                            reason = Some("retryable provider failure");
                        }
                    }
                    Err(_) => {
                        diagnostics.exit_restarts +=
                            u32::from(attempt < self.tuning.max_attempts.max(1));
                        reason = Some("rclone did not exit after stream EOF");
                    }
                }
            }
            let reason = reason.expect("unsuccessful stream has a retry reason");
            // Never race two readers/decoders for the same pack, or abandon a
            // child using the ephemeral session while starting another attempt.
            kill_and_reap_for_retry(&mut child).await?;
            Self::finish_native_attempt(credential_attempt)?;
            diagnostics.phase = if attempt < self.tuning.max_attempts.max(1) {
                "retrying"
            } else {
                "failed"
            }
            .into();
            stream::observe(observer, &diagnostics)?;
            if attempt == self.tuning.max_attempts.max(1) {
                return Err(StateError::Storage(reason.into()));
            }
            tracing::warn!(object = %key.as_str(), attempt, reason,
                network_wait_us = diagnostics.network_wait_us,
                consumer_us = diagnostics.consumer_us, "restarting stalled pack stream");
            if let Some(observer) = observer {
                observer.transfer_retrying(reason)?;
            }
            let waiting = std::time::Instant::now();
            self.retry_gate.wait_for_retry(attempt, retry_class).await;
            diagnostics.retry_wait_us = diagnostics
                .retry_wait_us
                .saturating_add(stream::micros(waiting.elapsed()));
        }
        unreachable!("rclone always makes at least one attempt")
    }

    async fn list_prefix(&self, prefix: &RemoteKey) -> Result<Vec<RemoteEntry>> {
        let exact_root = prefix.as_str().is_empty();
        if !exact_root {
            validate_remote_key(prefix)?;
        }
        let _permit = self.download_limiter.acquire().await?;
        self.metrics
            .remote_list_calls
            .fetch_add(1, Ordering::Relaxed);
        if exact_root {
            let output = self
                .list_configured_root(RootListing::ConnectionInventory, Some(self.control_timeout))
                .await
                .map_err(RcloneFailure::into_private_state_error)?;
            return match output {
                Some(output) => parse_listing(prefix, &output),
                // Only the typed and corroborated virtual-prefix case can return None.
                None => Ok(Vec::new()),
            };
        }
        let out = match self
            .run_classified_with_deadline(
                vec![
                    "lsjson".into(),
                    "-R".into(),
                    "--no-modtime".into(),
                    "--no-mimetype".into(),
                    self.remote_path(prefix),
                ],
                self.deletion_control.then_some(self.control_timeout),
                None,
                ControlOutput::List(prefix),
            )
            .await
        {
            Ok((out, _)) => out,
            Err(failure) if failure.class == RemoteErrorClass::NotFound => "[]".into(),
            Err(failure) => return Err(failure.into_state_error()),
        };
        parse_listing(prefix, &out)
    }

    async fn put_small_versioned(&self, bytes: Bytes, key: &RemoteKey) -> Result<RemoteMeta> {
        self.metrics
            .remote_upload_calls
            .fetch_add(1, Ordering::Relaxed);
        let mut stage = self.staging_tree("metadata-single", None)?;
        stage.write(key, &bytes)?;
        #[cfg(unix)]
        if self.upload_pool().is_some() && key.as_str()!="catalog/LATEST" && !key.as_str().ends_with("/COMMITTED") {
            self.copy_staged(&stage,false,None).await?;
            return Ok(RemoteMeta{key:key.clone(),size:bytes.len() as u64});
        }
        let tmp = stage.path_for(key)?;
        let result = async {
            let permit = self.upload_limiter.acquire().await?;
            let args = self.command_builder.upload_copyto_args(
                tmp.display().to_string(),
                self.remote_path(key),
                false,
            )?;
            let result = self.run_timed(args).await;
            if let Ok((_, elapsed)) = &result {
                self.upload_limiter
                    .record_success(bytes.len() as u64, *elapsed);
            }
            drop(permit);
            result
        }
        .await
        .map(|_| {
            self.metrics
                .bytes_uploaded
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            RemoteMeta {
                key: key.clone(),
                size: bytes.len() as u64,
            }
        });
        result
    }

    async fn put_metadata_batch(&self, batch: &MetadataBatch) -> Result<Vec<RemoteMeta>> {
        #[cfg(unix)]
        self.close_inventory_pool();
        self.metrics
            .remote_upload_calls
            .fetch_add(batch.total_len() as u64, Ordering::Relaxed);
        let mut written = self.put_metadata_entries(batch.entries()).await?;
        if let Some(committed) = batch.committed() {
            // This separate invocation is the visibility boundary and must remain last.
            written.extend(
                self.put_metadata_entries(std::slice::from_ref(committed))
                    .await?,
            );
        }
        Ok(written)
    }

    fn provider_kind(&self) -> Option<ProviderKind> {
        Some(self.provider_kind)
    }

    fn capabilities(&self) -> Option<&ProviderCapabilities> {
        Some(&self.capabilities)
    }

    fn append_only_repository(&self) -> bool {
        self.provider_kind == ProviderKind::FastStore
    }
    fn storage_identity(&self) -> Option<ProviderRootIdentity> {
        Some(self.identity())
    }

    fn deletion_command_metrics(&self) -> crate::DeletionCommandMetrics {
        crate::DeletionCommandMetrics {
            attempts: self.metrics.deletion_attempts.load(Ordering::Relaxed),
            command_ms: self.metrics.deletion_command_ms.load(Ordering::Relaxed),
            retry_wait_ms: self.metrics.deletion_retry_wait_ms.load(Ordering::Relaxed),
            retries: self.metrics.deletion_retries.load(Ordering::Relaxed),
            deletes: self.metrics.deletion_requests.load(Ordering::Relaxed),
        }
    }
    fn operation_metrics(&self) -> StorageOperationMetrics {
        self.metrics.snapshot()
    }

    fn metadata_read_metrics(&self) -> crate::MetadataReadMetrics {
        self.metrics.metadata_reads.snapshot()
    }
}

pub struct EphemeralSessionGuard {
    directory: PathBuf,
    #[cfg(any(unix, windows))]
    directory_path: noland_snapshot::SourcePath,
    #[cfg(any(unix, windows))]
    directory_handle: std::fs::File,
    credential_handoff: Option<Arc<crate::native_credentials::NativeConfigHandoff>>,
    finalized: bool,
    _live: crate::native_credentials::NativeLiveSession,
}

impl EphemeralSessionGuard {
    /// Consume only after ALL children have been reaped, on success AND error.
    /// Persistence/validation/cleanup errors are returned, never hidden by Drop.
    /// On a failed handoff retain private artifacts rather than erase a rotation.
    pub fn finish(mut self) -> Result<()> {
        self.finalized = true;
        if let Some(handoff) = &self.credential_handoff {
            handoff.close()?;
        }
        #[cfg(any(unix, windows))]
        {
            remove_pinned_session_files(&self.directory_path, &self.directory_handle).or_else(
                |error| {
                    #[cfg(windows)]
                    if matches!(&error, StateError::Io(io) if io.kind() == std::io::ErrorKind::DirectoryNotEmpty)
                        && windows_session_residue(&self.directory_path, &self.directory_handle, false).is_ok()
                    {
                        use std::io::Write;
                        let _ = writeln!(std::io::stderr().lock(),
                            "[QuickSave native credential] stage=session_cleanup outcome=ok reason=only_transfer_staging_retained");
                        return Ok(());
                    }
                    Err(crate::native_credentials::trace_handoff_failure("session_cleanup", error))
                },
            )?;
            if let Some(handoff) = &self.credential_handoff {
                handoff.retire();
            }
            return Ok(());
        }
        #[cfg(not(any(unix, windows)))]
        Err(StateError::Storage(
            "native credential finalization requires handle-bound cleanup".into(),
        ))
    }
}

impl Drop for EphemeralSessionGuard {
    fn drop(&mut self) {
        if self.finalized {
            return;
        }
        if let Some(handoff) = &self.credential_handoff {
            // Cancellation/error teardown gets a final best-effort handoff.
            // A failed OAuth persistence is sticky and retains credentials.
            if handoff.close().is_err() && handoff.must_retain() {
                return;
            }
        }
        let _ = &self.directory;
        #[cfg(any(unix, windows))]
        if remove_pinned_session_files(&self.directory_path, &self.directory_handle).is_ok() {
            if let Some(handoff) = &self.credential_handoff {
                handoff.retire();
            }
        }
    }
}

pub fn write_guarded_ephemeral_session(
    run_root: &Path,
    session: &EphemeralRcloneSession,
) -> Result<(PathBuf, EphemeralSessionGuard)> {
    validate_session_document(session)?;
    let run_root = create_native_run_root(run_root)?;
    ensure_storage_root(&run_root)?;
    // A logical session can be reused by nested callers or separate processes
    // before repository admission. Never share its credential-file lifetime.
    let execution_id = uuid::Uuid::new_v4().to_string();
    let live = crate::native_credentials::NativeLiveSession::register(
        &run_root.join("storage").join(&execution_id),
    )?;
    let directory = create_private_session_dir(&run_root, &execution_id)?;
    #[cfg(any(unix, windows))]
    let directory_path = noland_snapshot::SourcePath::new(&directory)?;
    #[cfg(any(unix, windows))]
    let directory_handle = crate::native_fs::directory_handle(&directory)?;
    let mut guard = EphemeralSessionGuard {
        directory: directory.clone(),
        #[cfg(any(unix, windows))]
        directory_path,
        #[cfg(any(unix, windows))]
        directory_handle,
        credential_handoff: None,
        finalized: false,
        _live: live,
    };
    #[cfg(windows)]
    crate::windows_acl::enable_config_inheritance(&guard.directory_handle)?;
    // Construct the guard before the first credential write. Cleanup unlinks
    // only known leaves through this pinned directory; it never wipes an inode
    // that could have been hard-linked elsewhere. session.json retains the ID.
    let config_path = write_session_files(&directory, session, true)?;
    #[cfg(any(unix, windows))]
    {
        guard.credential_handoff = Some(crate::native_credentials::NativeConfigHandoff::create(
            &config_path,
            &guard.directory_handle,
            session,
        )?);
        guard
            .credential_handoff
            .as_ref()
            .ok_or_else(|| StateError::Storage("native credential handoff is unavailable".into()))?
            .initialize_from_native_cache()?;
    }
    Ok((config_path, guard))
}

pub fn write_ephemeral_session(
    run_root: &Path,
    session: &EphemeralRcloneSession,
) -> Result<PathBuf> {
    validate_session_document(session)?;
    let run_root = create_native_run_root(run_root)?;
    ensure_storage_root(&run_root)?;
    // Retain the raw API's logical path for legacy callers.
    let dir = run_root.join("storage").join(&session.operation_id);
    crate::native_fs::ensure_private_directory(&dir)?;
    let result = write_session_files(&dir, session, false);
    if result.is_err() {
        let _ = shred_owned_session_dir(&dir);
    }
    result
}

fn validate_session_component(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 255
        || matches!(id, "." | "..")
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(StateError::Invalid(
            "invalid ephemeral session identity".into(),
        ));
    }
    Ok(())
}

fn validate_session_document(session: &EphemeralRcloneSession) -> Result<()> {
    validate_session_component(&session.operation_id)?;
    let kind = ProviderKind::parse(&session.provider)
        .ok_or_else(|| StateError::Invalid("ephemeral session provider is invalid".into()))?;
    noland_rclone_adapter::validate_provider_backend(kind, &session.backend_type)
        .map_err(|_| StateError::Invalid("ephemeral session backend is invalid".into()))?;
    if session.config_ini.len() > 2 * 1024 * 1024
        || session.root.len() > 32768
        || session.root.chars().any(char::is_control)
        || session.remote_name.len() > 255
        || session.remote_name.is_empty()
        || session.remote_name.chars().any(char::is_control)
        || session
            .remote_name
            .contains(['[', ']', ':', '\r', '\n', '\0'])
        || session.backend_type.len() > 128
        || session.provider.len() > 128
    {
        return Err(StateError::Invalid(
            "ephemeral session is outside its native document bounds".into(),
        ));
    }
    Ok(())
}

fn require_real_directory(directory: &Path) -> Result<()> {
    let _ = noland_snapshot::SourcePath::new(directory)?.open_directory()?;
    Ok(())
}

fn existing_native_run_root(run_root: &Path) -> Result<PathBuf> {
    // Only the native caller's trusted Unix root can use the macOS /var alias.
    // Windows never canonicalizes through a junction/reparse ancestor.
    #[cfg(unix)]
    return Ok(std::fs::canonicalize(run_root)?);
    #[cfg(windows)]
    {
        if !run_root.is_absolute() {
            return Err(StateError::UnsafePath(
                "native Windows run root must be absolute".into(),
            ));
        }
        require_real_directory(run_root)?;
        Ok(run_root.to_path_buf())
    }
}

fn create_native_run_root(run_root: &Path) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        std::fs::create_dir_all(run_root)?;
        existing_native_run_root(run_root)
    }
    #[cfg(windows)]
    {
        crate::native_fs::ensure_private_directory(run_root)?;
        existing_native_run_root(run_root)
    }
}

fn ensure_storage_root(run_root: &Path) -> Result<()> {
    let storage_root = run_root.join("storage");
    crate::native_fs::ensure_private_directory(&storage_root)
}

fn create_private_session_dir(run_root: &Path, execution_id: &str) -> Result<PathBuf> {
    ensure_storage_root(run_root)?;
    let directory = run_root.join("storage").join(execution_id);
    // Exclusive descriptor-relative creation, including protected Windows ACL.
    crate::native_fs::create_private_directory(&directory)?;
    Ok(directory)
}

fn write_session_files(
    dir: &Path,
    session: &EphemeralRcloneSession,
    create_new: bool,
) -> Result<PathBuf> {
    #[derive(serde::Serialize)]
    struct Document<'a> {
        #[serde(flatten)]
        session: &'a EphemeralRcloneSession,
        #[serde(skip_serializing_if = "Option::is_none")]
        native_credential_scope: Option<[u8; 32]>,
    }
    let native_credential_scope = if create_new {
        crate::native_credentials::recovery_scope_for_session(session)?
    } else {
        None
    };
    let document = zeroize::Zeroizing::new(serde_json::to_vec(&Document {
        session,
        native_credential_scope,
    })?);
    if document.len() > 6 * 1024 * 1024 {
        return Err(StateError::Invalid(
            "ephemeral session document exceeds 6 MiB".into(),
        ));
    }
    let config_path = dir.join("rclone.conf");
    let write_private = |path: &Path, contents: &[u8]| -> Result<()> {
        use std::io::Write;
        #[cfg(any(unix, windows))]
        let source = noland_snapshot::SourcePath::new(path)?;
        #[cfg(any(unix, windows))]
        let mut file = if create_new {
            source.open_partial_private(true)?
        } else {
            source.open_or_create_private()?
        };
        #[cfg(not(any(unix, windows)))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.set_len(0)?;
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    };
    write_private(&config_path, session.config_ini.as_bytes())?;
    let session_path = dir.join("session.json");
    write_private(&session_path, &document)?;
    #[cfg(any(unix, windows))]
    noland_snapshot::native_metadata::flush_directory(
        &noland_snapshot::SourcePath::new(dir)?.open_directory()?,
    )?;
    Ok(config_path)
}

pub fn shred_ephemeral_session(run_root: &Path, operation_id: &str) -> Result<()> {
    validate_session_component(operation_id)?;
    if !run_root.exists() {
        return Ok(());
    }
    let run_root = existing_native_run_root(run_root)?;
    let storage_root = run_root.join("storage");
    if !storage_root.exists() {
        return Ok(());
    }
    require_real_directory(&storage_root)?;
    shred_owned_session_dir(&storage_root.join(operation_id))
}

fn shred_owned_session_dir(directory: &Path) -> Result<()> {
    if crate::native_credentials::live_directory(directory)? {
        return Err(StateError::Conflict(
            "live credential session cannot be removed".into(),
        ));
    }
    if !directory.exists() {
        return Ok(());
    }
    #[cfg(any(unix, windows))]
    {
        let source = noland_snapshot::SourcePath::new(directory)?;
        let handle = crate::native_fs::directory_handle(directory)?;
        remove_pinned_session_files(&source, &handle)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(StateError::Message(
            "native handle-bound credential cleanup is unsupported".into(),
        ))
    }
}

const SESSION_LEAVES: &[&str] = &[
    "auth.json",
    "rclone.conf",
    "session.json",
    "rclone-native.tmp",
];

#[cfg(windows)]
fn windows_session_residue(
    source: &noland_snapshot::SourcePath,
    directory: &std::fs::File,
    allow_session_leaves: bool,
) -> Result<()> {
    use noland_snapshot::native_metadata::directory_names;
    let held = crate::native_fs::identity(directory)?;
    let unexpected =
        || StateError::UnsafePath("unrecognized artifact in private credential session".into());
    if crate::native_fs::path_identity(source)? != held {
        return Err(unexpected());
    }
    crate::native_fs::verify_private_directory(directory)?;
    let names = directory_names(directory)?;
    if names.len() > 1024 {
        return Err(unexpected());
    }
    for name in names {
        let leaf = name.to_str().ok_or_else(unexpected)?;
        if allow_session_leaves && SESSION_LEAVES.contains(&leaf) {
            continue;
        }
        // Transfer staging holds repository objects, not rclone configuration.
        // Never follow it recursively, delete it here, or ignore unknown leaves.
        let id = ["metadata-single", "metadata", "immutable", "single"]
            .iter()
            .find_map(|label| {
                leaf.strip_prefix(".noland-rclone-")?
                    .strip_prefix(label)?
                    .strip_prefix('-')
            })
            .and_then(|id| {
                uuid::Uuid::parse_str(id)
                    .ok()
                    .filter(|parsed| parsed.to_string() == id)
            });
        if !id.is_some_and(|id| id.get_version_num() == 4) {
            return Err(unexpected());
        }
        let child = noland_snapshot::SourcePath::child(directory, name)?.open_directory()?;
        crate::native_fs::verify_private_directory(&child)?;
    }
    if crate::native_fs::path_identity(source)? != held {
        return Err(unexpected());
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn remove_pinned_session_files(
    source: &noland_snapshot::SourcePath,
    directory: &std::fs::File,
) -> Result<()> {
    let held = crate::native_fs::identity(directory)?;
    if crate::native_fs::path_identity(source)? != held {
        return Err(StateError::UnsafePath(
            "credential session directory was replaced; retaining artifacts".into(),
        ));
    }
    crate::native_fs::verify_private_directory(directory)?;
    // Unlink only known leaves through the owned directory. Never overwrite an
    // inode: a hard link could make that an out-of-scope data wipe. Never sweep
    // unknown files/subdirectories, and do not claim SSD secure erasure.
    // Refuse unknown residue before deleting the recovery document, so a
    // failed legacy-layout cleanup cannot leave an unidentifiable session.
    #[cfg(windows)]
    windows_session_residue(source, directory, true)?;
    for &filename in SESSION_LEAVES {
        let child = noland_snapshot::SourcePath::child(directory, filename.into())?;
        let expected = match child.metadata() {
            Ok(metadata) => metadata,
            Err(StateError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !expected.is_file() && !expected.is_symlink() {
            return Err(StateError::UnsafePath(
                "unexpected credential artifact retained".into(),
            ));
        }
        child.delete_leaf(&expected)?;
    }
    if crate::native_fs::path_identity(source)? != held {
        return Err(StateError::UnsafePath(
            "credential session directory was replaced; retaining artifacts".into(),
        ));
    }
    crate::native_fs::remove_empty_directory(source, directory)
}

pub fn shred_all_ephemeral_sessions(run_root: &Path) -> Result<()> {
    crate::native_credentials::require_confirmed_reaps()?;
    if !run_root.exists() {
        return Ok(());
    }
    let run_root = existing_native_run_root(run_root)?;
    let storage_root = run_root.join("storage");
    if !storage_root.exists() {
        return Ok(());
    }
    require_real_directory(&storage_root)?;
    let _inventory_root = noland_snapshot::SourcePath::new(&storage_root)?.open_directory()?;
    for (index, entry) in std::fs::read_dir(&storage_root)?.enumerate() {
        if index >= 1024 {
            return Err(StateError::Storage(
                "ephemeral session inventory exceeds its bound".into(),
            ));
        }
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if crate::native_credentials::live_directory(&entry.path())? {
                continue;
            }
            let file_name = entry.file_name();
            if let Some(operation_id) = file_name.to_str() {
                // A process crash may occur after provider token rotation but
                // before vault CAS. Do not erase that evidence on startup.
                // Unknown/incomplete sessions are retained too, never guessed
                // safe. Native recovery uses the checked API below.
                match read_retained_session(&entry.path()) {
                    Ok(retained)
                        if ProviderKind::parse(&retained.session.provider)
                            .is_some_and(|kind| !kind.is_oauth()) => {}
                    _ => continue,
                }
                shred_ephemeral_session(&run_root, operation_id)?;
            }
        } else {
            return Err(StateError::UnsafePath(
                "unexpected ephemeral-session artifact retained".into(),
            ));
        }
    }
    // Do not delete the shared registry root while other guarded sessions may
    // appear. Owned execution directories are the cleanup unit.
    Ok(())
}

#[derive(serde::Deserialize)]
struct RetainedNativeSession {
    #[serde(flatten)]
    session: EphemeralRcloneSession,
    #[serde(default)]
    native_credential_scope: Option<[u8; 32]>,
}
impl Drop for RetainedNativeSession {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.session.config_ini.zeroize();
    }
}

fn read_retained_session(directory: &Path) -> Result<RetainedNativeSession> {
    use std::io::Read;
    #[cfg(any(unix, windows))]
    {
        let directory_handle = crate::native_fs::directory_handle(directory)?;
        let source = noland_snapshot::SourcePath::child(&directory_handle, "session.json".into())?;
        let mut file = source.open_regular()?;
        crate::native_fs::verify_private_file(&file)?;
        let before = crate::native_fs::FileState::read(&file)?;
        if before.len() > 6 * 1024 * 1024 {
            return Err(StateError::UnsafePath(
                "retained credential session is unsafe or oversized".into(),
            ));
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        (&mut file)
            .take(6 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 6 * 1024 * 1024
            || !before.same_file(&file)?
            || !before.same_file(&source.open_regular()?)?
        {
            return Err(StateError::Conflict(
                "retained credential session changed".into(),
            ));
        }
        let retained: RetainedNativeSession = serde_json::from_slice(&bytes).map_err(|_| {
            StateError::Integrity("retained credential session is malformed".into())
        })?;
        validate_session_document(&retained.session)?;
        Ok(retained)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = directory;
        Err(StateError::Storage(
            "native credential recovery requires handle-bound reads".into(),
        ))
    }
}

/// Non-secret native recovery coordinates; no config/tokens or serialization.
pub struct RetainedCredentialSession {
    pub execution_id: String,
    pub operation_id: String,
    pub provider: String,
    pub remote_name: String,
    pub root: String,
}

pub fn retained_credential_sessions(run_root: &Path) -> Result<Vec<RetainedCredentialSession>> {
    crate::native_credentials::require_confirmed_reaps()?;
    if !run_root.exists() {
        return Ok(Vec::new());
    }
    let run_root = existing_native_run_root(run_root)?;
    let storage = run_root.join("storage");
    if !storage.exists() {
        return Ok(Vec::new());
    }
    require_real_directory(&storage)?;
    let _inventory_root = noland_snapshot::SourcePath::new(&storage)?.open_directory()?;
    let mut out = Vec::new();
    for (index, entry) in std::fs::read_dir(&storage)?.enumerate() {
        if index >= 1024 {
            return Err(StateError::Storage(
                "retained session inventory exceeds its bound".into(),
            ));
        }
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            return Err(StateError::UnsafePath(
                "unexpected retained session artifact".into(),
            ));
        }
        if crate::native_credentials::live_directory(&entry.path())? {
            continue;
        }
        let execution_id = entry
            .file_name()
            .into_string()
            .map_err(|_| StateError::UnsafePath("invalid retained session name".into()))?;
        validate_session_component(&execution_id)?;
        let retained = match read_retained_session(&entry.path()) {
            Ok(retained) => retained,
            #[cfg(windows)]
            Err(StateError::Io(ref error)) if error.kind() == std::io::ErrorKind::NotFound => {
                // Older builds could delete all credential leaves and then
                // fail to remove the directory if transfer staging remained.
                // Only the exact private credential-free shape may be skipped.
                let path = entry.path();
                let source = noland_snapshot::SourcePath::new(&path)?;
                let directory = crate::native_fs::directory_handle(&path)?;
                windows_session_residue(&source, &directory, false).map_err(|error| {
                    crate::native_credentials::trace_handoff_failure(
                        "retained_session_inventory",
                        error,
                    )
                })?;
                continue;
            }
            Err(error) => return Err(error),
        };
        let session = &retained.session;
        if ProviderKind::parse(&session.provider).is_some_and(|kind| kind.is_oauth()) {
            out.push(RetainedCredentialSession {
                execution_id,
                operation_id: session.operation_id.clone(),
                provider: session.provider.clone(),
                remote_name: session.remote_name.clone(),
                root: session.root.clone(),
            });
        }
    }
    Ok(out)
}

/// After native recovery consent, register a sink for a fresh vault-bound access
/// with the original operation ID, then call this. The original/current config
/// must preserve every routing/client field. CAS precedes owned-file cleanup.
#[cfg(any(unix, windows))]
pub fn finish_retained_credential_session(
    run_root: &Path,
    execution_id: &str,
    expected: &EphemeralRcloneSession,
) -> Result<()> {
    validate_session_component(execution_id)?;
    validate_session_document(expected)?;
    let run_root = existing_native_run_root(run_root)?;
    let storage = run_root.join("storage");
    require_real_directory(&storage)?;
    let directory = storage.join(execution_id);
    let live = crate::native_credentials::NativeLiveSession::register(&directory)?;
    let directory_path = noland_snapshot::SourcePath::new(&directory)?;
    let directory_handle = crate::native_fs::directory_handle(&directory)?;
    let mut guard = EphemeralSessionGuard {
        directory: directory.clone(),
        directory_path,
        directory_handle,
        credential_handoff: None,
        finalized: true,
        _live: live,
    };
    let original = read_retained_session(&directory)?;
    let config = directory.join("rclone.conf");
    guard.credential_handoff = Some(
        crate::native_credentials::NativeConfigHandoff::create_for_recovery(
            &config,
            &guard.directory_handle,
            &original.session,
            original.native_credential_scope,
            expected,
        )?,
    );
    // Do not initialize from cache here: that would erase an unpersisted rotation.
    guard.finish()
}

fn parse_rclone_stats_bytes(line: &str) -> Option<u64> {
    let value = serde_json::from_str::<serde_json::Value>(line).ok()?;
    value
        .get("bytes")
        .and_then(serde_json::Value::as_u64)
        .or_else(|| value.get("stats")?.get("bytes")?.as_u64())
}

#[cfg(test)]
fn assert_copy_only(command: &[String]) -> Result<()> {
    forbid_rclone_sync(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use noland_rclone_adapter::{
        session_from_input, AdapterCredential, AdapterInput, ProviderKind, TokenMode,
    };
    use std::collections::BTreeMap;

    #[cfg(unix)]
    fn cleanup_fixture() -> (PathBuf, EphemeralRcloneSession) {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "quicksave-session-cleanup-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&root).unwrap();
        let session = EphemeralRcloneSession {
            operation_id: "synthetic-session".into(),
            provider: "local".into(),
            backend_type: "local".into(),
            remote_name: "fixture".into(),
            root: "/local-only".into(),
            config_ini: "[fixture]\ntype = local\n".into(),
            expires_at_unix: 0,
            upload_concurrency: None,
        };
        (root, session)
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_unlinks_hardlinks_without_wiping_outside_bytes() {
        let (root, session) = cleanup_fixture();
        let (config, guard) = write_guarded_ephemeral_session(&root.join("run"), &session).unwrap();
        let outside = root.join("outside-sentinel");
        std::fs::write(&outside, b"synthetic unrelated bytes must survive").unwrap();
        std::fs::remove_file(&config).unwrap();
        std::fs::hard_link(&outside, &config).unwrap();
        drop(guard);
        assert_eq!(
            std::fs::read(&outside).unwrap(),
            b"synthetic unrelated bytes must survive"
        );
        assert!(!config.parent().unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_does_not_sweep_a_replaced_session_directory() {
        use std::os::unix::fs::PermissionsExt;
        let (root, session) = cleanup_fixture();
        let (config, guard) = write_guarded_ephemeral_session(&root.join("run"), &session).unwrap();
        let directory = config.parent().unwrap().to_path_buf();
        let kept = root.join("kept-original");
        std::fs::rename(&directory, &kept).unwrap();
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&config, b"foreign replacement must survive").unwrap();
        drop(guard);
        assert_eq!(
            std::fs::read(&config).unwrap(),
            b"foreign replacement must survive"
        );
        assert!(kept.join("session.json").is_file());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_retains_unknown_entries_instead_of_recursive_deletion() {
        let (root, session) = cleanup_fixture();
        let (config, guard) = write_guarded_ephemeral_session(&root.join("run"), &session).unwrap();
        let extra = config.parent().unwrap().join("unrelated-file");
        std::fs::write(&extra, b"retain this file").unwrap();
        drop(guard);
        assert_eq!(std::fs::read(&extra).unwrap(), b"retain this file");
        assert!(!config.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_rejects_a_storage_root_symlink_before_enumeration() {
        let (root, _) = cleanup_fixture();
        let run = root.join("run");
        let outside = root.join("outside");
        std::fs::create_dir(&run).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let sentinel = outside.join("sentinel");
        std::fs::write(&sentinel, b"outside root must survive").unwrap();
        std::os::unix::fs::symlink(&outside, run.join("storage")).unwrap();
        assert!(shred_all_ephemeral_sessions(&run).is_err());
        assert_eq!(
            std::fs::read(&sentinel).unwrap(),
            b"outside root must survive"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn metadata_batch_never_publishes_committed_until_all_ordinary_entries_succeed() {
        for fail_ordinary in [false, true] {
            let root = std::env::temp_dir()
                .join(format!("noland-metadata-order-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let script = root.join("fixture");
            let events = root.join("events");
            let completed = root.join("ordinary-done");
            let fail = root.join("fail");
            if fail_ordinary {
                std::fs::write(&fail, b"").unwrap();
            }
            std::fs::write(&script, format!(
                "set -eu\nstage=''\nfor arg in \"$@\"; do if [ -d \"$arg\" ]; then stage=\"$arg\"; fi; done\n[ -n \"$stage\" ]\nif [ -f \"$stage/metadata/COMMITTED\" ]; then\n [ -f {completed:?} ]\n [ ! -f \"$stage/metadata/index.enc\" ]\n [ ! -f \"$stage/metadata/manifest.enc\" ]\n [ ! -f \"$stage/metadata/manifest.hash\" ]\n printf 'committed\\n' >> {events:?}\nelse\n [ -f \"$stage/metadata/index.enc\" ]\n [ -f \"$stage/metadata/manifest.enc\" ]\n [ -f \"$stage/metadata/manifest.hash\" ]\n printf 'ordinary:start\\n' >> {events:?}\n if [ -f {fail:?} ]; then exit 7; fi\n : > {completed:?}\n printf 'ordinary:done\\n' >> {events:?}\nfi\n"
            )).unwrap();
            let mut storage = RcloneStorage::new("fixture", "approved-root");
            storage.upload_executable = Some(script);
            let batch = MetadataBatch::with_committed(
                ["index.enc", "manifest.enc", "manifest.hash"]
                    .into_iter()
                    .map(|name| {
                        MetadataWrite::new(
                            RemoteKey::new(format!("metadata/{name}")),
                            Bytes::from_static(b"sealed"),
                        )
                    })
                    .collect(),
                MetadataWrite::new(
                    RemoteKey::new("metadata/COMMITTED"),
                    Bytes::from_static(b"commit-id"),
                ),
            );
            let result = storage.put_metadata_batch(&batch).await;
            let observed = std::fs::read_to_string(&events).unwrap();
            if fail_ordinary {
                assert!(result.is_err());
                assert_eq!(observed, "ordinary:start\n");
                assert_eq!(storage.operation_metrics().rclone_invocations, 1);
            } else {
                assert_eq!(result.unwrap().len(), 4);
                assert_eq!(observed, "ordinary:start\nordinary:done\ncommitted\n");
                assert_eq!(storage.operation_metrics().rclone_invocations, 2);
            }
            assert_eq!(storage.upload_limiter.active(), 0);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(unix)]
    fn upload_root_fixture(body: &str) -> (StagingTree, PathBuf) {
        let fixture = StagingTree::new("upload-root-fixture").unwrap();
        let script = fixture.root.join("helper");
        std::fs::write(
            &script,
            format!("set -eu\nprintf '%s\\n' \"$@\" >> \"$0.argv\"\n{body}\n"),
        )
        .unwrap();
        (fixture, script)
    }

    #[cfg(unix)]
    fn guarded_upload_root_fixture(
        scratch: &Path,
        helper: PathBuf,
    ) -> (RcloneStorage, EphemeralSessionGuard) {
        let session = EphemeralRcloneSession {
            operation_id: "synthetic-upload-root".into(),
            provider: "local".into(),
            backend_type: "local".into(),
            remote_name: "fixture".into(),
            root: "/approved root".into(),
            config_ini: "[fixture]\ntype = local\n".into(),
            expires_at_unix: 0,
            upload_concurrency: None,
        };
        let (config, guard) =
            write_guarded_ephemeral_session(&scratch.join("run"), &session).unwrap();
        let mut storage = RcloneStorage::try_from_session(&session, &config).unwrap();
        assert!(storage.credential_handoff.is_some());
        // Simulate the pinned runtime selection without installing a global runtime.
        storage.native_scratch = Some(config.parent().unwrap().to_path_buf());
        storage.control_executable = Some(helper);
        (storage, guard)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_upload_root_checks_the_exact_destination_once() {
        let (fixture, helper) = upload_root_fixture("exit 0");
        let (storage, guard) = guarded_upload_root_fixture(&fixture.root, helper);
        let (first, second) = tokio::join!(storage.ensure_root(), storage.ensure_root());
        first.unwrap();
        second.unwrap();
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("helper.argv")).unwrap(),
            format!(
                "--config\n{}\nlsd\nfixture:/approved root\n",
                storage.extra_args[1]
            ),
        );
        guard.finish().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_upload_root_failures_never_mkdir_or_cache_the_result() {
        for (status, detail, expected) in [
            (
                3,
                "directory not found: private fixture detail",
                "not found: configured upload destination does not exist; create it explicitly before uploading",
            ),
            (
                3,
                "Permission denied: private fixture detail",
                "storage: rclone failed (Authentication); private provider output withheld",
            ),
            (
                2,
                "directory not found: private fixture detail",
                "storage: rclone failed (Permanent); private provider output withheld",
            ),
        ] {
            let (fixture, helper) =
                upload_root_fixture(&format!("printf '%s\\n' '{detail}' >&2\nexit {status}"));
            let (storage, guard) = guarded_upload_root_fixture(&fixture.root, helper);
            for _ in 0..2 {
                assert_eq!(storage.ensure_root().await.unwrap_err().to_string(), expected);
            }
            assert_eq!(
                std::fs::read_to_string(fixture.root.join("helper.argv")).unwrap(),
                format!("--config\n{}\nlsd\nfixture:/approved root\n", storage.extra_args[1])
                    .repeat(2),
            );
            guard.finish().unwrap();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_upload_root_without_a_guard_does_not_fall_back_to_legacy_setup() {
        let (fixture, helper) = upload_root_fixture("exit 0");
        let mut storage = RcloneStorage::new("fixture", "").for_deletion();
        storage.native_scratch = Some(fixture.root.clone());
        storage.control_executable = Some(helper);
        assert!(matches!(
            storage.ensure_root().await,
            Err(StateError::Conflict(_))
        ));
        assert!(!fixture.root.join("helper.argv").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_upload_root_uses_relative_mkdir_children_for_an_empty_root() {
        let (fixture, helper) = upload_root_fixture("exit 0");
        let mut storage = RcloneStorage::new("fixture", "").for_deletion();
        storage.control_executable = Some(helper);
        storage.ensure_root().await.unwrap();
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("helper.argv")).unwrap(),
            "mkdir\nfixture:\nmkdir\nfixture:catalog\nmkdir\nfixture:bundles\nmkdir\nfixture:packs\n\
             mkdir\nfixture:checkpoints\nmkdir\nfixture:instances\n",
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deletion_control_timeout_reaps_the_child_without_an_overlapping_retry() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("noland-deletion-timeout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("slow-control");
        let pids = root.join("pids");
        std::fs::write(
            &script,
            format!("#!/bin/sh\nprintf '%s\\n' \"$$\" >> {pids:?}\nexec sleep 30\n"),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut storage = RcloneStorage::new("fixture", "").for_deletion();
        storage.control_executable = Some(script);
        // Invoke fixtures through the system shell and leave a generous startup
        // allowance. The intentional 30s sleep, not script validation, must be
        // what exercises this bounded deadline.
        storage.control_timeout = std::time::Duration::from_secs(2);
        let result = storage
            .stat_for_deletion(&RemoteKey::new("packs/fixture"))
            .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("cloud outcome is unknown"));
        let observed = std::fs::read_to_string(pids).unwrap();
        assert_eq!(
            observed.lines().count(),
            1,
            "a timed-out delete must not immediately retry an uncertain provider request"
        );
        let status = std::process::Command::new("kill")
            .args(["-0", observed.trim()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "the child must be reaped before returning"
        );
        assert!(
            !RcloneStorage::new("fixture", "").deletion_control,
            "long backup/restore transfers must not inherit maintenance deadlines"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires real rclone; fresh local fixture, no cloud credentials"]
    async fn real_rclone_prevalidated_delete_uses_one_command_and_tolerates_absence() {
        let root =
            std::env::temp_dir().join(format!("noland-exact-delete-{}", uuid::Uuid::new_v4()));
        let id = uuid::Uuid::new_v4().to_string();
        let key = RemoteKey::new(noland_state_core::pack_key(&id));
        let config = root.join("local.conf");
        std::fs::create_dir_all(root.join("cloud").join(key.as_str()).parent().unwrap()).unwrap();
        std::fs::write(&config, "[fixture]\ntype = local\n").unwrap();
        let object = root.join("cloud").join(key.as_str());
        std::fs::write(&object, b"fixture payload").unwrap();
        let keep = root.join("cloud/keep");
        std::fs::write(&keep, b"unrelated").unwrap();
        let mut storage = RcloneStorage::new("fixture", root.join("cloud").to_string_lossy());
        storage.extra_args = vec!["--config".into(), config.to_string_lossy().into()];
        let capability = crate::PrevalidatedDeletion::fixture(key.clone());
        storage.delete_prevalidated(&capability).await.unwrap();
        assert_eq!(storage.operation_metrics().rclone_invocations, 1);
        assert_eq!(storage.operation_metrics().remote_stat_calls, 0);
        assert!(!object.exists());
        storage.delete_prevalidated(&capability).await.unwrap();
        assert!(storage.stat_for_deletion(&key).await.unwrap().is_none());
        let master = noland_crypto::MasterKey::generate();
        let guard =
            crate::RepositoryGuard::acquire(&storage, &master, uuid::Uuid::new_v4(), "test")
                .await
                .unwrap();
        let claim = root.join("cloud").join(guard.claim_key().as_str());
        assert!(claim.exists());
        let before = storage.operation_metrics();
        guard.release().await.unwrap();
        let after = storage.operation_metrics();
        assert_eq!(after.remote_stat_calls - before.remote_stat_calls, 2);
        assert_eq!(after.rclone_invocations - before.rclone_invocations, 4);
        assert!(!claim.exists());
        assert_eq!(std::fs::read(keep).unwrap(), b"unrelated");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    struct StreamFixture {
        root: PathBuf,
        storage: RcloneStorage,
    }

    #[cfg(unix)]
    impl StreamFixture {
        fn new(first_attempt: &str) -> Self {
            use std::os::unix::fs::PermissionsExt;
            let root = std::env::temp_dir()
                .join(format!("noland-stream-process-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let script = root.join("rclone-fixture");
            let source = format!("#!/bin/sh\nset -eu\nprintf '%s\\n' \"$@\" > {args:?}\ncat > {key:?}\nprintf '%s\\n' \"$$\" >> {pids:?}\nif [ ! -f {once:?} ]; then\n  printf '%s' \"$$\" > {first:?}\n  : > {once:?}\n  {first_attempt}\nfi\nif kill -0 \"$(cat {first:?})\" 2>/dev/null; then exit 9; fi\nprintf abcdef\n",
                args=root.join("args"), key=root.join("key"),
                pids=root.join("pids"), once=root.join("once"), first=root.join("first-pid"));
            std::fs::write(&script, source).unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let tuning = TransferTuning {
                max_attempts: 2,
                initial_backoff_ms: 1,
                max_backoff_ms: 1,
                ..TransferTuning::default()
            };
            let mut storage = RcloneStorage::new("fixture", "").with_transfer_tuning(tuning);
            storage.stream_executable = Some(script);
            // Leave room for macOS executable validation and process startup;
            // only the intentional sleep in the fixture should trigger a retry.
            storage.stream_policy = StreamPolicy {
                idle_timeout: std::time::Duration::from_secs(2),
                exit_timeout: std::time::Duration::from_millis(500),
                io_pressure: || false,
                ..StreamPolicy::default()
            };
            Self { root, storage }
        }
    }

    #[cfg(unix)]
    impl Drop for StreamFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[derive(Default)]
    struct StreamBuffer {
        range: Option<(u64, u64)>,
        bytes: std::sync::Mutex<Vec<u8>>,
        restarts: AtomicU64,
        reject: bool,
    }

    #[async_trait]
    impl DownloadStreamConsumer for StreamBuffer {
        fn byte_range(&self) -> Option<(u64, u64)> {
            self.range
        }
        async fn restart(&self) -> Result<()> {
            self.restarts.fetch_add(1, Ordering::Relaxed);
            self.bytes.lock().unwrap().clear();
            Ok(())
        }
        async fn write(&self, bytes: &[u8]) -> Result<()> {
            if self.reject {
                return Err(StateError::Integrity("fixture corruption".into()));
            }
            self.bytes.lock().unwrap().extend_from_slice(bytes);
            Ok(())
        }
        async fn finish(&self) -> Result<()> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bounded_cat_keeps_exact_key_and_range_on_retry() {
        let fixture = StreamFixture::new("printf broken; exit 5");
        let target = StreamBuffer {
            range: Some((2048, 6)),
            ..Default::default()
        };
        let key = RemoteKey::new("packs/ab/literal[?].pack");
        fixture
            .storage
            .download_stream_observed(&key, &fixture.root.join("unused"), &target, None)
            .await
            .unwrap();
        assert_eq!(target.restarts.load(Ordering::Relaxed), 2);
        assert_eq!(&*target.bytes.lock().unwrap(), b"abcdef");
        let args = std::fs::read_to_string(fixture.root.join("args")).unwrap();
        assert!(args
            .starts_with("cat\n--offset\n2048\n--count\n6\n--files-from-raw\n-\n--no-traverse\n"));
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("key")).unwrap(),
            format!("{}\n", key.as_str())
        );
    }

    #[derive(Default)]
    struct StreamObserver(std::sync::Mutex<Vec<StreamTransferDiagnostics>>);
    impl DownloadObserver for StreamObserver {
        fn transfer_progress_with_diagnostics(
            &self,
            _: u64,
            metrics: &StreamTransferDiagnostics,
        ) -> Result<()> {
            self.0.lock().unwrap().push(metrics.clone());
            Ok(())
        }
    }

    #[test]
    fn copyto_feedback_subtracts_small_observer_waits_and_rejects_local_backpressure() {
        use std::time::Duration;
        assert_eq!(
            DownloadAttemptTiming {
                elapsed: Duration::from_millis(100),
                observer_wait: Duration::from_millis(10),
            }
            .network_sample(),
            Some(Duration::from_millis(90))
        );
        for (elapsed, observer) in [(100, 80), (100, 100), (100, 101), (0, 0)] {
            assert!(DownloadAttemptTiming {
                elapsed: Duration::from_millis(elapsed),
                observer_wait: Duration::from_millis(observer),
            }
            .network_sample()
            .is_none());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn slow_copyto_observers_do_not_reduce_the_shared_network_limit() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        struct SlowObserver(AtomicU64);
        impl DownloadObserver for SlowObserver {
            fn transfer_progress(&self, _bytes: u64) -> Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(100));
                Ok(())
            }
        }

        let root =
            std::env::temp_dir().join(format!("noland-copyto-observer-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let script = root.join("copyto-fixture");
        std::fs::write(
            &script,
            "#!/bin/sh\nset -eu\nfor destination in \"$@\"; do :; done\nprintf payload > \"$destination\"\nprintf '%s\\n' '{\"stats\":{\"bytes\":7}}' >&2\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut storage =
            RcloneStorage::new("fixture", "root").with_transfer_tuning(TransferTuning {
                max_parallel_downloads: 4,
                rclone_download_streams: 2,
                ..Default::default()
            });
        storage.progress_executable = Some(script);
        storage.stream_policy.io_pressure = || false;
        storage
            .download_limiter
            .record_success(1024 * 1024, Duration::from_millis(1));
        storage
            .download_limiter
            .record_error(RemoteErrorClass::RateLimited);
        assert_eq!(storage.download_limiter.current(), 2);
        let observer = SlowObserver(AtomicU64::new(0));
        for index in 0..4 {
            let destination = root.join(format!("download/{index}"));
            tokio::time::timeout(
                Duration::from_secs(5),
                storage.download_observed(
                    &RemoteKey::new(format!("packs/{index}")),
                    &destination,
                    Some(&observer),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(std::fs::read(destination).unwrap(), b"payload");
        }
        assert_eq!(observer.0.load(Ordering::SeqCst), 4);
        assert_eq!(storage.download_limiter.current(), 2);
        assert_eq!(storage.download_limiter.active(), 0);
        assert_eq!(storage.operation_metrics().bytes_downloaded, 28);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unobserved_copyto_keeps_sampling_pressure_without_reducing_the_limit_to_one() {
        static SAMPLES: AtomicU64 = AtomicU64::new(0);
        fn pressure() -> bool {
            SAMPLES.fetch_add(1, Ordering::SeqCst) < 2
        }
        let mut fixture = StreamFixture::new(
            "for destination in \"$@\"; do :; done\nprintf payload > \"$destination\"\necho '{\"stats\":{\"bytes\":3}}' >&2\nsleep 0.08\necho '{\"stats\":{\"bytes\":7}}' >&2\nexit 0",
        );
        fixture.storage.progress_executable = fixture.storage.stream_executable.clone();
        fixture.storage.stream_policy.io_pressure = pressure;
        fixture.storage.stream_policy.observation_interval = std::time::Duration::from_millis(10);
        let destination = fixture.root.join("copyto-result");
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            fixture
                .storage
                .download_observed(&RemoteKey::new("packs/fixture"), &destination, None),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(std::fs::read(destination).unwrap(), b"payload");
        assert!(SAMPLES.load(Ordering::SeqCst) >= 3);
        assert_eq!(fixture.storage.download_limiter.current(), 2);
        assert_eq!(fixture.storage.download_limiter.active(), 0);
        assert_eq!(fixture.storage.operation_metrics().rclone_invocations, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unobserved_pack_stream_keeps_sampling_pressure_while_waiting_for_bytes() {
        static SAMPLES: AtomicU64 = AtomicU64::new(0);
        fn pressure() -> bool {
            SAMPLES.fetch_add(1, Ordering::SeqCst) < 2
        }
        let mut fixture = StreamFixture::new("printf abc\nsleep 0.08\nprintf def\nexit 0");
        fixture.storage.stream_policy.io_pressure = pressure;
        fixture.storage.stream_policy.observation_interval = std::time::Duration::from_millis(10);
        let consumer = StreamBuffer::default();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            fixture.storage.download_stream_observed(
                &RemoteKey::new("packs/fixture"),
                &fixture.root.join("unused"),
                &consumer,
                None,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&*consumer.bytes.lock().unwrap(), b"abcdef");
        assert!(SAMPLES.load(Ordering::SeqCst) >= 3);
        assert_eq!(fixture.storage.download_limiter.current(), 2);
        assert_eq!(fixture.storage.download_limiter.active(), 0);
        assert_eq!(fixture.storage.operation_metrics().rclone_invocations, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn actual_download_rate_limit_still_reduces_network_admission() {
        let mut fixture = StreamFixture::new("echo '429 rate limit exceeded' >&2\nexit 5");
        fixture.storage.progress_executable = fixture.storage.stream_executable.clone();
        fixture.storage.tuning.max_attempts = 1;
        let error = fixture
            .storage
            .download_observed(
                &RemoteKey::new("packs/fixture"),
                &fixture.root.join("missing"),
                None,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("RateLimited"));
        assert_eq!(fixture.storage.download_limiter.current(), 2);
        assert_eq!(fixture.storage.download_limiter.active(), 0);
        assert_eq!(fixture.storage.operation_metrics().rclone_invocations, 1);
    }

    #[test]
    fn automatic_or_legacy_tuning_cannot_exceed_provider_limits_in_either_direction() {
        for provider in [
            ProviderKind::GoogleDrive,
            ProviderKind::MicrosoftOneDrive,
            ProviderKind::AmazonS3,
            ProviderKind::Sftp,
        ] {
            let capabilities = ProviderCapabilities::for_provider(provider);
            let mut storage = RcloneStorage::new("fixture", "root");
            storage.provider_kind = provider;
            storage.capabilities = capabilities.clone();
            storage.command_builder = RcloneCommandBuilder::new(
                provider,
                provider.backend_type(),
                TransferProfile::for_provider(provider, provider.backend_type()).unwrap(),
            )
            .unwrap();
            let storage = storage.with_transfer_tuning(TransferTuning {
                max_parallel_uploads: usize::MAX,
                max_parallel_downloads: usize::MAX,
                rclone_download_streams: usize::MAX,
                ..Default::default()
            });
            assert_eq!(
                storage.tuning.max_parallel_uploads,
                capabilities.max_upload_concurrency
            );
            assert_eq!(
                storage.download_limiter.max(),
                capabilities.max_download_concurrency
            );
            assert_eq!(
                storage.tuning.rclone_download_streams,
                capabilities.max_download_concurrency
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ordered_download_and_copyto_reservations_share_one_provider_ceiling() {
        let fixture = StreamFixture::new("printf abcdef; exit 0");
        let copyto = fixture
            .storage
            .download_limiter
            .acquire_slots(3)
            .await
            .unwrap();
        let target = StreamBuffer::default();
        let observer = StreamObserver::default();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            fixture.storage.download_stream_observed(
                &RemoteKey::new("packs/test"),
                &fixture.root.join("unused"),
                &target,
                Some(&observer),
            ),
        )
        .await
        .expect("the ordered stream must use the single remaining connection slot")
        .unwrap();
        assert_eq!(&*target.bytes.lock().unwrap(), b"abcdef");
        let first = observer.0.lock().unwrap().first().unwrap().clone();
        assert_eq!(first.worker_ceiling, 4);
        assert_eq!(first.reserved_transfer_slots, 4);
        assert_eq!(fixture.storage.download_limiter.active(), 3);
        drop(copyto);
        assert_eq!(fixture.storage.download_limiter.active(), 0);
    }

    // Copied from No Land cc405b1b8cb5b40e6bc18337f446015ba2d02624.
    #[cfg(unix)]
    #[tokio::test]
    async fn restore_pack_workers_share_one_socket_and_retry_http_failures_directly() {
        let mut fixture = StreamFixture::new("printf direct; exit 0");
        // A short private fixture path is required to bind a UnixListener on
        // macOS. Production helpers use relative names in their private cwd.
        #[cfg(target_os = "macos")]
        let socket_root =
            StagingTree::create_under(Path::new("/private/tmp"), "pack-reader").unwrap();
        #[cfg(not(target_os = "macos"))]
        let socket_root = StagingTree::create_under(Path::new("/tmp"), "pack-reader").unwrap();
        let socket = socket_root.root.join("packs.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        fixture.storage.pack_reader = Some(pack_reader::PackReader::running_fixture(socket));
        let server = tokio::spawn(async move {
            for (key, reply) in [
                ("a1.pack", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"),
                ("a2.pack", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo"),
                (
                    "a3.pack",
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                ),
            ] {
                let (socket, _) = listener.accept().await.unwrap();
                let mut request = BufReader::new(socket);
                let mut line = String::new();
                request.read_line(&mut line).await.unwrap();
                assert_eq!(line, format!("GET /ab/{key} HTTP/1.1\r\n"));
                loop {
                    line.clear();
                    if request.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                request.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        });
        for (key, expected, reused) in [
            ("packs/ab/a1.pack", b"one".as_slice(), true),
            ("packs/ab/a2.pack", b"two".as_slice(), true),
            ("packs/ab/a3.pack", b"direct".as_slice(), false),
        ] {
            let consumer = StreamBuffer::default();
            let observer = StreamObserver::default();
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                fixture.storage.download_stream_observed(
                    &RemoteKey::new(key),
                    &fixture.root.join("unused"),
                    &consumer,
                    Some(&observer),
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&*consumer.bytes.lock().unwrap(), expected);
            let stats = observer.0.lock().unwrap();
            let last = stats.last().unwrap();
            assert_eq!(last.reused_client, reused);
            assert!(last.first_payload_wait_us.is_some());
            assert_eq!(last.attempt, if reused { 1 } else { 2 });
        }
        server.await.unwrap();
        assert_eq!(fixture.storage.operation_metrics().rclone_invocations, 1);
        assert_eq!(fixture.storage.download_limiter.active(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_pack_is_killed_and_reaped_before_retry_without_losing_wire_accounting() {
        let fixture = StreamFixture::new("printf abc; exec sleep 60");
        let target = StreamBuffer::default();
        let observer = StreamObserver::default();
        fixture
            .storage
            .download_stream_observed(
                &RemoteKey::new("packs/test"),
                &fixture.root.join("unused"),
                &target,
                Some(&observer),
            )
            .await
            .unwrap();
        assert_eq!(&*target.bytes.lock().unwrap(), b"abcdef");
        assert_eq!(target.restarts.load(Ordering::Relaxed), 2);
        assert_eq!(fixture.storage.operation_metrics().bytes_downloaded, 9);
        let metrics = observer.0.lock().unwrap().last().unwrap().clone();
        assert_eq!(metrics.attempt, 2);
        assert_eq!(metrics.idle_restarts, 1);
        assert_eq!(metrics.received_bytes, 9);
        assert_eq!(metrics.attempt_bytes, 6);
        assert_eq!(metrics.phase, "completed");
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("pids"))
                .unwrap()
                .lines()
                .count(),
            2
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_integrity_error_never_restarts_the_process_or_weakens_verification() {
        let fixture = StreamFixture::new("printf abc; exec sleep 60");
        let target = StreamBuffer {
            reject: true,
            ..StreamBuffer::default()
        };
        let result = fixture
            .storage
            .download_stream_observed(
                &RemoteKey::new("packs/test"),
                &fixture.root.join("unused"),
                &target,
                None,
            )
            .await;
        assert!(matches!(result, Err(StateError::Integrity(_))));
        assert_eq!(target.restarts.load(Ordering::Relaxed), 1);
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("pids"))
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn eof_without_process_exit_cannot_hold_a_pack_slot_indefinitely() {
        let fixture = StreamFixture::new("printf abc; exec 1>&-; exec sleep 60");
        let observer = StreamObserver::default();
        fixture
            .storage
            .download_stream_observed(
                &RemoteKey::new("packs/test"),
                &fixture.root.join("unused"),
                &StreamBuffer::default(),
                Some(&observer),
            )
            .await
            .unwrap();
        let metrics = observer.0.lock().unwrap().last().unwrap().clone();
        assert_eq!(metrics.attempt, 2);
        assert_eq!(metrics.exit_restarts, 1);
        assert!(metrics.process_exit_wait_us > 0);
    }

    #[test]
    fn storage_paths_preserve_absolute_and_relative_remote_roots() {
        for (root, expected_root, expected_key) in [
            ("", "remote:", "remote:packs/a"),
            ("/", "remote:/", "remote:/packs/a"),
            ("/srv/path", "remote:/srv/path", "remote:/srv/path/packs/a"),
            ("srv/path", "remote:srv/path", "remote:srv/path/packs/a"),
            ("/srv/path/", "remote:/srv/path", "remote:/srv/path/packs/a"),
        ] {
            let storage = RcloneStorage::new("remote", root);
            assert_eq!(storage.root_remote(), expected_root);
            assert_eq!(storage.root_mkdir_args(), ["mkdir", expected_root]);
            assert_eq!(
                storage.remote_path(&RemoteKey::new("packs/a")),
                expected_key
            );
        }
    }

    #[test]
    fn rejects_sync() {
        assert!(assert_copy_only(&["sync".into(), "src".into(), "dst".into()]).is_err());
        assert!(assert_copy_only(&["copy".into(), "src".into(), "dst".into()]).is_ok());
    }

    #[test]
    fn destructive_inventory_rejects_truncation_duplicates_and_unsafe_or_unknown_objects() {
        let prefix = RemoteKey::new("bundles");
        for malformed in [
            "",
            "[",
            r#"[{"Path":"a","Size":10,"IsDir":false},"#,
            r#"[{"Path":"a","Size":10,"IsDir":false},{"Path":"a","Size":10,"IsDir":false}]"#,
            r#"[{"Path":"../escape","Size":10,"IsDir":false}]"#,
            r#"[{"Path":"app//id","Size":10,"IsDir":false}]"#,
            r#"[{"Path":"app","Size":-1,"IsDir":false}]"#,
        ] {
            assert!(parse_listing(&prefix, malformed).is_err(), "{malformed}");
        }
        let entries=parse_listing(&prefix,r#"[{"Path":"app","Size":-1,"IsDir":true},{"Path":"app/data;ok","Size":7,"IsDir":false}]"#).unwrap();
        assert_eq!(entries[1].size, 7);
        assert_eq!(entries[1].key.as_str(), "bundles/app/data;ok");
    }

    #[test]
    fn full_delete_is_exact_and_drive_does_not_retain_payload_in_trash() {
        let key = RemoteKey::new(noland_state_core::pack_key(
            &uuid::Uuid::new_v4().to_string(),
        ));
        let mut storage = RcloneStorage::new("remote", "approved-root");
        for kind in [
            ProviderKind::Local,
            ProviderKind::GoogleDrive,
            ProviderKind::BackblazeB2,
            ProviderKind::MicrosoftOneDrive,
        ] {
            storage.provider_kind = kind;
            let args = storage.deletion_args(&key).unwrap();
            assert_eq!(args[0], "deletefile");
            assert_eq!(args[1], storage.remote_path(&key));
            assert_eq!(
                args.iter().any(|a| a == "--drive-use-trash=false"),
                kind == ProviderKind::GoogleDrive
            );
            assert_eq!(
                args.iter().any(|a| a == "--b2-hard-delete"),
                kind == ProviderKind::BackblazeB2
            );
            assert_eq!(
                args.iter().any(|a| a == "--onedrive-hard-delete"),
                kind == ProviderKind::MicrosoftOneDrive
            );
            assert!(!args
                .iter()
                .any(|a| matches!(a.as_str(), "purge" | "sync" | "delete")));
        }
        assert!(storage.deletion_args(&RemoteKey::new("packs")).is_err());
    }

    #[tokio::test]
    #[ignore = "requires rclone on PATH; only parses help flags with an empty config"]
    async fn real_rclone_permanent_flags_without_remote_io() {
        let mut storage = RcloneStorage::new("unused", "unused");
        storage.extra_args = vec!["--config".into(), "/dev/null".into()];
        for kind in [
            ProviderKind::GoogleDrive,
            ProviderKind::BackblazeB2,
            ProviderKind::MicrosoftOneDrive,
        ] {
            storage.provider_kind = kind;
            storage.check_full_deletion_support().await.unwrap();
        }
    }

    #[test]
    fn guarded_session_is_shredded_on_drop() {
        let run_root =
            std::env::temp_dir().join(format!("noland-session-{}", uuid::Uuid::new_v4()));
        let input = AdapterInput {
            provider: ProviderKind::Local,
            remote_name: "noland_local".into(),
            credentials: AdapterCredential::LocalPath {
                path: "/tmp/cloud".into(),
            },
            fields: BTreeMap::new(),
            bucket: None,
            prefix: Some("Noland Shared Storage".into()),
        };
        let session = session_from_input(&input, "op-guard", TokenMode::Ephemeral).unwrap();
        let (config, guard) = write_guarded_ephemeral_session(&run_root, &session).unwrap();
        let session_dir = config.parent().unwrap().to_path_buf();
        assert!(config.is_file());
        assert!(session_dir.is_dir());
        assert_ne!(session_dir, run_root.join("storage/op-guard"));
        let saved: EphemeralRcloneSession =
            serde_json::from_slice(&std::fs::read(session_dir.join("session.json")).unwrap())
                .unwrap();
        assert_eq!(saved.operation_id, "op-guard");
        drop(guard);

        assert!(!session_dir.exists());
        let _ = std::fs::remove_dir_all(run_root);
    }

    #[test]
    fn guarded_sessions_with_the_same_logical_id_own_distinct_credentials() {
        let run_root =
            std::env::temp_dir().join(format!("noland-session-{}", uuid::Uuid::new_v4()));
        let mut session = EphemeralRcloneSession {
            operation_id: "same-logical-session".into(),
            provider: "local".into(),
            backend_type: "local".into(),
            remote_name: "fixture".into(),
            root: "/local-only".into(),
            config_ini: "[fixture]\ntype = local\n# first private config\n".into(),
            expires_at_unix: 0,
            upload_concurrency: None,
        };
        for drop_first in [true, false] {
            session.config_ini = "[fixture]\ntype = local\n# first private config\n".into();
            let (first_path, first) = write_guarded_ephemeral_session(&run_root, &session).unwrap();
            session.config_ini = "[fixture]\ntype = local\n# second private config\n".into();
            let (second_path, second) =
                write_guarded_ephemeral_session(&run_root, &session).unwrap();
            assert_ne!(first_path, second_path);
            assert!(std::fs::read_to_string(&first_path)
                .unwrap()
                .contains("first private"));
            assert!(std::fs::read_to_string(&second_path)
                .unwrap()
                .contains("second private"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&first_path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
                assert_eq!(
                    std::fs::metadata(first_path.parent().unwrap())
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    0o700
                );
            }
            if drop_first {
                drop(first);
                assert!(!first_path.parent().unwrap().exists());
                assert!(second_path.is_file());
                drop(second);
            } else {
                drop(second);
                assert!(!second_path.parent().unwrap().exists());
                assert!(first_path.is_file());
                drop(first);
            }
            assert!(!first_path.parent().unwrap().exists());
            assert!(!second_path.parent().unwrap().exists());
            session.config_ini = "[fixture]\ntype = local\n# first private config\n".into();
        }
        std::fs::remove_dir_all(run_root).unwrap();
    }

    #[test]
    fn ephemeral_session_id_cannot_escape_its_storage_root() {
        let root =
            std::env::temp_dir().join(format!("noland-session-path-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let sentinel = root.join("sentinel");
        std::fs::write(&sentinel, b"keep").unwrap();
        let mut session = EphemeralRcloneSession {
            operation_id: String::new(),
            provider: "local".into(),
            backend_type: "local".into(),
            remote_name: "fixture".into(),
            root: "/local-only".into(),
            config_ini: "[fixture]\ntype = local\n".into(),
            expires_at_unix: 0,
            upload_concurrency: None,
        };
        for id in [
            "",
            ".",
            "..",
            "../sentinel",
            "/absolute",
            "a/b",
            "a\\b",
            "C:\\escape",
            "bad\0id",
            "bad\nid",
            "bad\rid",
        ] {
            session.operation_id = id.into();
            assert!(write_ephemeral_session(&root, &session).is_err());
            assert!(write_guarded_ephemeral_session(&root, &session).is_err());
            assert!(shred_ephemeral_session(&root, id).is_err());
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
            assert!(!root.join("storage").exists());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn forged_session_symlinks_never_write_or_shred_external_files() {
        use std::os::unix::fs::{symlink, DirBuilderExt};
        let root =
            std::env::temp_dir().join(format!("noland-session-links-{}", uuid::Uuid::new_v4()));
        // The admitted control fixture must be private. A pre-existing 0755
        // storage directory is correctly rejected before credential creation;
        // it must not mask the symlink attack this test is actually exercising.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root.join("storage"))
            .unwrap();
        std::fs::create_dir_all(root.join("outside")).unwrap();
        let outside = root.join("outside/rclone.conf");
        std::fs::write(&outside, b"keep").unwrap();
        symlink(root.join("outside"), root.join("storage/forged")).unwrap();
        let mut session = EphemeralRcloneSession {
            operation_id: "forged".into(),
            provider: "local".into(),
            backend_type: "local".into(),
            remote_name: "fixture".into(),
            root: "/local-only".into(),
            config_ini: "[fixture]\ntype = local\n".into(),
            expires_at_unix: 0,
            upload_concurrency: None,
        };
        assert!(write_ephemeral_session(&root, &session).is_err());
        assert!(shred_ephemeral_session(&root, "forged").is_err());
        session.operation_id = "fixture".into();
        let (config, guard) = write_guarded_ephemeral_session(&root, &session).unwrap();
        std::fs::remove_file(&config).unwrap();
        symlink(&outside, &config).unwrap();
        drop(guard);
        assert!(!config.parent().unwrap().exists());
        assert_eq!(std::fs::read(outside).unwrap(), b"keep");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn guarded_session_accepts_trusted_var_alias_and_cleans_owned_canonical_directory() {
        let root =
            std::env::temp_dir().join(format!("noland-session-alias-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let canonical = std::fs::canonicalize(&root).unwrap();
        let alias = PathBuf::from("/var").join(canonical.strip_prefix("/private/var").unwrap());
        let session = EphemeralRcloneSession {
            operation_id: "operation".into(),
            provider: "local".into(),
            backend_type: "local".into(),
            remote_name: "fixture".into(),
            root: "/local-only".into(),
            config_ini: "[fixture]\ntype = local\n".into(),
            expires_at_unix: 0,
            upload_concurrency: None,
        };
        let (config, guard) = write_guarded_ephemeral_session(&alias, &session).unwrap();
        assert!(config.starts_with(&canonical));
        assert!(config.is_file());
        drop(guard);
        assert!(!config.parent().unwrap().exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bulk_copy_args_are_provider_neutral_immutable_and_copy_only() {
        let profile = TransferProfile::for_provider(ProviderKind::Local, "local").unwrap();
        let builder = RcloneCommandBuilder::new(ProviderKind::Local, "local", profile).unwrap();
        let args = builder
            .upload_copy_args(
                &TransferTuning::default(),
                "/tmp/stage".into(),
                "remote:root".into(),
                true,
            )
            .unwrap();
        assert_eq!(args.first().map(String::as_str), Some("copy"));
        assert!(args.iter().any(|arg| arg == "--immutable"));
        assert!(args.iter().any(|arg| arg == "--no-traverse"));
        assert!(args.windows(2).any(|pair| pair == ["--stats", "500ms"]));
        assert!(args.iter().any(|arg| arg == "--stats-one-line"));
        assert!(args.iter().any(|arg| arg == "--use-json-log"));
        assert!(assert_copy_only(&args).is_ok());
        assert!(!args.iter().any(|arg| arg.starts_with("--drive-")));
    }

    #[test]
    fn download_copy_args_emit_machine_readable_progress() {
        let profile = TransferProfile::for_provider(ProviderKind::Local, "local").unwrap();
        let builder = RcloneCommandBuilder::new(ProviderKind::Local, "local", profile).unwrap();
        let args = builder.download_copyto_args(
            &TransferTuning::throughput(),
            "remote:pack".into(),
            "/tmp/pack".into(),
        );
        assert_eq!(args.first().map(String::as_str), Some("copyto"));
        assert!(args.windows(2).any(|pair| pair == ["--stats", "500ms"]));
        assert!(args.iter().any(|arg| arg == "--stats-one-line"));
        assert!(args.iter().any(|arg| arg == "--use-json-log"));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["--multi-thread-streams", "4"]));
    }

    #[test]
    fn backend_optimizations_apply_to_uploads_and_downloads() {
        let profile = TransferProfile::for_provider(ProviderKind::Dropbox, "dropbox").unwrap();
        let builder = RcloneCommandBuilder::new(ProviderKind::Dropbox, "dropbox", profile).unwrap();
        let upload = builder
            .upload_copy_args(
                &TransferTuning::throughput(),
                "/tmp/stage".into(),
                "remote:root".into(),
                true,
            )
            .unwrap();
        let download = builder.download_copyto_args(
            &TransferTuning::throughput(),
            "remote:pack".into(),
            "/tmp/pack".into(),
        );
        for args in [&upload, &download] {
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--dropbox-chunk-size", "64M"]));
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--dropbox-batch-mode", "sync"]));
        }
    }

    #[test]
    fn drive_upload_args_are_scoped_and_concurrency_is_bounded() {
        let profile = TransferProfile::for_provider(ProviderKind::GoogleDrive, "drive").unwrap();
        let builder =
            RcloneCommandBuilder::new(ProviderKind::GoogleDrive, "drive", profile).unwrap();
        let args = builder
            .upload_copy_args(
                &TransferTuning::throughput(),
                "/tmp/stage".into(),
                "remote:root".into(),
                true,
            )
            .unwrap();
        assert!(args
            .windows(2)
            .any(|pair| pair == ["--drive-chunk-size", "64M"]));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["--drive-upload-cutoff", "8M"]));
        assert!(args.windows(2).any(|pair| pair == ["--transfers", "4"]));
    }

    #[test]
    fn bulk_copy_never_exceeds_the_shared_transfer_budget() {
        let profile = TransferProfile::for_provider(ProviderKind::Local, "local").unwrap();
        let builder = RcloneCommandBuilder::new(ProviderKind::Local, "local", profile).unwrap();
        let args = builder
            .upload_copy_args(
                &TransferTuning::throughput(),
                "/tmp/stage".into(),
                "remote:root".into(),
                true,
            )
            .unwrap();
        assert!(args.windows(2).any(|pair| pair == ["--transfers", "4"]));
        assert!(args.windows(2).any(|pair| pair == ["--checkers", "8"]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_command_is_killed_and_reaped_before_its_owner_returns() {
        let mut command = Command::new("sh");
        command
            .args(["-c", "exec sleep 60"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let child = ReapedChild(command.spawn().unwrap(), None);
        let pid = child.id().unwrap();
        let future = async move {
            let _child = child;
            std::future::pending::<()>().await;
        };
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), future)
                .await
                .is_err()
        );
        let status = std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(
            !status.success(),
            "cancelled child is still running or unreaped"
        );
    }

    #[test]
    fn parses_rclone_one_line_json_stats() {
        assert_eq!(
            parse_rclone_stats_bytes(
                r#"{"bytes":123456,"checks":0,"deletedDirs":0,"elapsedTime":0.5}"#,
            ),
            Some(123_456)
        );
        assert_eq!(parse_rclone_stats_bytes("ordinary rclone error"), None);
        assert_eq!(
            parse_rclone_stats_bytes(r#"{"stats":{"bytes":654321}}"#),
            Some(654_321)
        );
    }

    #[test]
    fn command_builder_rejects_provider_backend_mismatch() {
        let profile = TransferProfile::for_provider(ProviderKind::GoogleDrive, "drive").unwrap();
        assert!(RcloneCommandBuilder::new(ProviderKind::GoogleDrive, "s3", profile).is_err());

        let mut local = TransferProfile::for_provider(ProviderKind::Local, "local").unwrap();
        local.rclone_backend_args.push("--s3-chunk-size".into());
        assert!(RcloneCommandBuilder::new(ProviderKind::Local, "local", local).is_err());
    }

    #[test]
    fn session_rejects_metadata_that_disagrees_with_the_rclone_config() {
        let input = AdapterInput {
            provider: ProviderKind::GoogleDrive,
            remote_name: "noland_drive".into(),
            credentials: AdapterCredential::OAuth2 {
                access_token: "access".into(),
                refresh_token: None,
                expires_at: 1_800_000_000,
            },
            fields: BTreeMap::new(),
            bucket: None,
            prefix: None,
        };
        let mut session = session_from_input(&input, "op-drive", TokenMode::Operation).unwrap();
        assert!(drive_uses_default_root(&session));
        for setting in [
            "root_folder_id = custom",
            "team_drive = custom",
            "[another]",
        ] {
            let mut modified = session.clone();
            modified.config_ini.push_str(&format!("\n{setting}\n"));
            assert!(!drive_uses_default_root(&modified));
        }
        let mut pinned = session.clone();
        pinned
            .pin_drive_destination(&noland_rclone_adapter::VerifiedDriveDestination {
                account_id: "synthetic_account".into(),
                folder_id: "synthetic_folder".into(),
            })
            .unwrap();
        assert!(!drive_uses_default_root(&pinned));
        assert_eq!(pinned.storage_identity().root, "");
        assert!(pinned
            .config_ini
            .contains("root_folder_id = synthetic_folder"));
        pinned.config_ini.push_str("team_drive = unexpected\n");
        assert!(pinned.verified_drive_destination().is_none());
        session.config_ini = session.config_ini.replacen("type = drive", "type = s3", 1);
        assert!(RcloneStorage::try_from_session(
            &session,
            Path::new("/run/noland/storage/op-drive/rclone.conf"),
        )
        .is_err());
    }

    #[test]
    fn drive_legacy_session_cannot_bypass_the_checked_native_sink() {
        let make_session = |concurrency: &str| {
            session_from_input(
                &AdapterInput {
                    provider: ProviderKind::GoogleDrive,
                    remote_name: "noland_drive".into(),
                    credentials: AdapterCredential::OAuth2 {
                        access_token: "access".into(),
                        refresh_token: None,
                        expires_at: 1_800_000_000,
                    },
                    fields: BTreeMap::from([("upload_concurrency".into(), concurrency.into())]),
                    bucket: None,
                    prefix: None,
                },
                "op-drive",
                TokenMode::Operation,
            )
            .unwrap()
        };
        assert!(RcloneStorage::try_from_session(
            &make_session("1"),
            Path::new("/run/noland/storage/op-drive/rclone.conf"),
        )
        .is_err());
        assert_eq!(
            TransferProfile::for_provider(ProviderKind::GoogleDrive, "drive")
                .unwrap()
                .upload_concurrency,
            4
        );
        assert!(RcloneStorage::try_from_session(
            &make_session("not-a-number"),
            Path::new("/run/noland/storage/op-drive/rclone.conf"),
        )
        .is_err());
    }

    #[test]
    fn from_session_uses_config_flag_and_generic_paths() {
        let input = AdapterInput {
            provider: ProviderKind::Local,
            remote_name: "noland_local".into(),
            credentials: AdapterCredential::LocalPath {
                path: "/tmp/cloud".into(),
            },
            fields: BTreeMap::new(),
            bucket: None,
            prefix: Some("Noland Shared Storage".into()),
        };
        let session = session_from_input(&input, "op-42", TokenMode::Ephemeral).unwrap();
        let storage = RcloneStorage::try_from_session(
            &session,
            Path::new("/run/noland/storage/op-42/rclone.conf"),
        )
        .unwrap();
        assert_eq!(storage.provider_label(), "rclone:local");
        assert_eq!(
            storage.remote_path(&RemoteKey::new("packs/ab/id.pack")),
            "noland_local:Noland Shared Storage/packs/ab/id.pack"
        );
        assert!(storage.extra_args.contains(&"--config".to_string()));
        assert_eq!(storage.root_cache_key(), session.root_cache_key());
        assert!(!session.config_ini.contains("sync"));
    }
}
