//! Upload supervision. Byte progress, local observer work, provider finalization
//! and process/pipe exit are separate phases with separate deadlines.
use super::*;
use crate::stream::SlowPeerTracker;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Duration, Instant};

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UploadTransferDiagnostics {
    /// Operation-wide admission samples, not additive per-object/socket counts.
    pub worker_ceiling: usize,
    pub effective_worker_limit: usize,
    pub reserved_transfer_slots: usize,
    pub queued_transfer_requests: usize,
    pub controller_epoch: u64,
    pub attempt: u32,
    pub attempt_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive_chunk_mib: Option<u64>,
    /// Rclone-reported payload bytes, including failed attempts (not protocol overhead).
    pub sent_bytes: u64,
    pub transfer_wait_us: u64,
    pub observer_us: u64,
    pub local_io_wait_us: u64,
    pub finalization_wait_us: u64,
    pub process_exit_wait_us: u64,
    pub limiter_wait_us: u64,
    pub retry_wait_us: u64,
    pub idle_restarts: u32,
    pub slow_restarts: u32,
    pub finalization_restarts: u32,
    pub exit_restarts: u32,
    pub completed_objects: usize,
    pub packs_verified_after_timeout: usize,
    pub last_failure_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rclone_exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_detail: Option<String>,
    pub phase: String,
}

#[derive(Clone, Copy)]
pub(super) struct UploadPolicy {
    pub idle: Duration,
    pub finalization: Duration,
    pub exit: Duration,
    pub slow_window: Duration,
    pub tick: Duration,
    /// Production samples kernel pressure; fixtures must not depend on host load.
    pub io_pressure: fn() -> bool,
    /// Actual weighted backend grant, not the requested group width.
    pub transfer_slots: usize,
}

impl Default for UploadPolicy {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(60),
            finalization: Duration::from_secs(300),
            exit: Duration::from_secs(30),
            slow_window: Duration::from_secs(30),
            tick: Duration::from_millis(500),
            io_pressure: stream::io_pressure,
            transfer_slots: 1,
        }
    }
}

fn copied_object(value: &serde_json::Value) -> Option<&str> {
    // Only rclone's post-verification success messages are receipts. Stats at
    // 100%, arbitrary log text and a failed process are never completion receipts.
    let message = value.get("msg")?.as_str()?;
    (value.get("level")?.as_str()? == "info" && message.starts_with("Copied ("))
        .then(|| value.get("object")?.as_str())
        .flatten()
}

struct FinalizingObject {
    since: Instant,
    observed: bool,
}

#[derive(Default)]
struct UploadFinalization<'a> {
    active: HashMap<&'a str, FinalizingObject>,
    aggregate_since: Option<Instant>,
    // Keep the last stats cutoff for throughput even after receipts clear the watchdogs.
    sample_since: Option<Instant>,
}

impl<'a> UploadFinalization<'a> {
    fn observe(
        &mut self,
        stats: &serde_json::Value,
        all_payload_sent: bool,
        sizes: &'a HashMap<String, u64>,
        completed: &HashSet<String>,
        now: Instant,
    ) {
        if completed.len() == sizes.len() {
            return;
        }
        if let Some(transfers) = stats.get("transferring").and_then(|v| v.as_array()) {
            for transfer in transfers {
                let payload_sent = transfer
                    .get("percentage")
                    .and_then(|v| v.as_f64())
                    .is_some_and(|percent| percent >= 100.0)
                    || transfer
                        .get("size")
                        .and_then(|v| v.as_u64())
                        .is_some_and(|size| {
                            size > 0
                                && transfer
                                    .get("bytes")
                                    .and_then(|v| v.as_u64())
                                    .is_some_and(|bytes| bytes >= size)
                        });
                if !payload_sent {
                    continue;
                }
                let Some(name) = transfer.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !completed.contains(name) {
                    // Borrow keys from the staged set; unrecognized names cannot start timers.
                    if let Some((key, _)) = sizes.get_key_value(name) {
                        self.active
                            .entry(key.as_str())
                            .and_modify(|object| object.observed = true)
                            .or_insert(FinalizingObject {
                                since: now,
                                observed: true,
                            });
                    }
                }
            }
        }
        self.active
            .retain(|_, object| std::mem::take(&mut object.observed));
        if self.active.is_empty() && all_payload_sent {
            self.aggregate_since.get_or_insert(now);
        } else {
            self.aggregate_since = None;
        }
        self.sample_since = self.oldest_since();
    }

    fn completed(&mut self, key: &str) {
        self.active.remove(key);
        // Aggregate-only stats can't say which member was finalizing.
        self.aggregate_since = None;
    }

    fn oldest_since(&self) -> Option<Instant> {
        self.active
            .values()
            .map(|object| object.since)
            .min()
            .or(self.aggregate_since)
    }

    fn may_have_landed(&self, key: &str) -> bool {
        self.aggregate_since.is_some() || self.active.contains_key(key)
    }

    fn pause_for(&mut self, elapsed: Duration) {
        for object in self.active.values_mut() {
            object.since += elapsed;
        }
        if let Some(since) = self.aggregate_since.as_mut() {
            *since += elapsed;
        }
        if let Some(since) = self.sample_since.as_mut() {
            *since += elapsed;
        }
    }
}

const MAX_UPLOAD_ERROR_TAIL: usize = 16 * 1024;

#[derive(Default)]
struct UploadErrors {
    tail: String,
    signal: Option<RemoteErrorClass>,
}

fn error_priority(class: RemoteErrorClass) -> u8 {
    // Match the exact-read path: a definitive rejection wins over transient noise.
    match class {
        RemoteErrorClass::Authentication => 4,
        RemoteErrorClass::ImmutableConflict => 3,
        RemoteErrorClass::RateLimited => 2,
        RemoteErrorClass::Retryable => 1,
        _ => 0,
    }
}

fn tail_boundary(text: &str, max_bytes: usize) -> usize {
    let mut start = text.len().saturating_sub(max_bytes);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    start
}

impl UploadErrors {
    fn record(&mut self, line: &str) {
        if self.signal != Some(RemoteErrorClass::Authentication) {
            let class = classify_remote_error(None, line);
            if error_priority(class) > self.signal.map_or(0, error_priority) {
                self.signal = Some(class);
            }
        }
        let available = MAX_UPLOAD_ERROR_TAIL - 1; // Leave room for the newline.
        let start = tail_boundary(line, available);
        if start > 0 {
            self.tail.clear();
        } else {
            let discard = tail_boundary(&self.tail, available - line.len());
            if discard > 0 {
                self.tail.drain(..discard);
            }
        }
        self.tail.push_str(&line[start..]);
        self.tail.push('\n');
    }

    fn definitive_failure(&self) -> Option<RcloneFailure> {
        let class = self.signal.filter(|class| error_priority(*class) > 1)?;
        Some(RcloneFailure {
            class,
            message: "upload helper reported a classified provider error before its deadline"
                .into(),
        })
    }

    fn into_failure(self, code: Option<i32>) -> RcloneFailure {
        RcloneFailure {
            class: self
                .signal
                .unwrap_or_else(|| classify_remote_error(code, &self.tail)),
            message: self.tail.trim().into(),
        }
    }
}

#[derive(Default, Clone, Copy)]
struct ProviderRejection {
    http_status: Option<u16>,
    code: Option<&'static str>,
    local: Option<&'static str>,
    transport: Option<&'static str>,
    transfer_integrity: Option<&'static str>,
    helper_setup: Option<&'static str>,
}

impl ProviderRejection {
    fn observe(&mut self, provider: ProviderKind, record: Option<&serde_json::Value>, line: &str) {
        if let Some(record) = record {
            if matches!(
                record["level"].as_str(),
                Some("error" | "warning" | "notice" | "critical" | "alert" | "emergency" | "fatal")
            ) {
                if let Some(message) = record["msg"].as_str() {
                    self.observe_message(provider, message);
                }
            }
            if let Some(last_error) = record["stats"]["lastError"]
                .as_str()
                .filter(|s| !s.is_empty())
            {
                self.observe_message(provider, last_error);
            }
        } else if line.starts_with("Error: ") || line.starts_with("Fatal error: ") {
            self.observe_message(provider, line);
        }
    }

    fn observe_message(&mut self, provider: ProviderKind, message: &str) {
        // These fixed labels are evidence from helper diagnostics, not retry signals.
        let message_lower = message.to_ascii_lowercase();
        let lower = message_lower.as_str();
        if lower.contains("source file is being updated")
            || lower.contains("source file has changed")
        {
            self.local = Some("source_changed");
        } else if lower.contains("failed to open source")
            || lower.contains("failed to read source")
            || lower.starts_with("failed to read directory")
            || lower.contains("failed to open local file")
        {
            self.local = Some(if lower.ends_with("no such file or directory") {
                "source_missing"
            } else if lower.ends_with("permission denied") || lower.ends_with("access is denied.") {
                "source_access_denied"
            } else {
                "source_read_failed"
            });
        }
        if lower.contains("unknown flag:")
            || lower.contains("unknown command ")
            || lower.contains("non flag arguments:")
        {
            self.helper_setup = Some("invalid_arguments");
        } else if lower.starts_with("failed to create file system for ")
            || lower.contains("didn't find section in config file")
        {
            self.helper_setup = Some("filesystem_setup_failed");
        }
        if lower.contains("corrupted on transfer:")
            || lower.contains("hashes differ")
            || lower.contains("hash differ")
        {
            self.transfer_integrity = Some("transfer_integrity_check_failed");
        }
        if lower.contains("no such host") || lower.contains("temporary failure in name resolution")
        {
            self.transport = Some("dns_lookup_failed");
        } else if lower.contains("tls handshake") || lower.contains("x509:") {
            self.transport = Some("tls_failed");
        } else if lower.contains("connection reset by peer")
            || lower.contains("connection refused")
            || lower.contains("broken pipe")
        {
            self.transport = Some("connection_failed");
        } else if lower.contains("i/o timeout")
            || lower.contains("client.timeout exceeded")
            || lower.contains("context deadline exceeded")
        {
            self.transport = Some("request_timed_out");
        }
        if provider == ProviderKind::BackblazeB2 {
            // rclone v1.76.0 backend/b2/api.Error renders: message (status code).
            if let Some((status, code)) = message
                .rsplit_once(" (")
                .and_then(|(_, suffix)| suffix.strip_suffix(')'))
                .and_then(|suffix| suffix.split_once(' '))
                .filter(|(_, code)| {
                    !code.is_empty()
                        && code
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
            {
                if let Some(http_status) = error_http_status(status) {
                    let code = [
                        "access_denied",
                        "bad_auth_token",
                        "bad_bucket_id",
                        "bad_digest",
                        "bad_request",
                        "bad_upload_url",
                        "bucket_not_found",
                        "cap_exceeded",
                        "expired_auth_token",
                        "file_not_present",
                        "internal_error",
                        "request_timeout",
                        "service_unavailable",
                        "sha1_mismatch",
                        "storage_cap_exceeded",
                        "too_many_requests",
                        "transaction_cap_exceeded",
                        "unauthorized",
                    ]
                    .into_iter()
                    .find(|allowed| *allowed == code);
                    // Summary errors can repeat a status without its code. Keep
                    // an identified response together, never splice two lines.
                    if self.code.is_none() || code.is_some() {
                        self.http_status = Some(http_status);
                        self.code = code;
                    }
                    return;
                }
            }
        }
        if self.http_status.is_none() {
            self.http_status = [
                "HTTP error ",
                "HTTP Error ",
                "HTTP status ",
                "status code: ",
                "StatusCode: ",
            ]
            .into_iter()
            .find_map(|marker| {
                let (_, suffix) = message.rsplit_once(marker)?;
                let status = suffix
                    .split(|c: char| c.is_ascii_whitespace() || matches!(c, ':' | ',' | ')'))
                    .next()?;
                error_http_status(status)
            });
        }
    }

    fn failure_origin(self, watchdog: Option<&'static str>) -> (&'static str, &'static str) {
        let evidence = [
            self.local.map(|detail| ("local_source", detail)),
            self.transport.map(|detail| ("transport", detail)),
            self.transfer_integrity.map(|detail| ("integrity", detail)),
            self.helper_setup.map(|detail| ("helper_setup", detail)),
            self.http_status
                .map(|_| ("provider_response", self.code.unwrap_or("http_error"))),
        ];
        let mut observed = evidence.into_iter().flatten();
        match (observed.next(), observed.next()) {
            (Some(first), None) => first,
            (Some(_), Some(_)) => ("mixed", "multiple_error_signals"),
            _ => watchdog.map_or(("unknown", "no_recognized_error_signal"), |reason| {
                ("watchdog", reason)
            }),
        }
    }

    fn report_pack_failure(
        self,
        mut output: impl std::io::Write,
        operation: uuid::Uuid,
        provider: ProviderKind,
        exit_code: Option<i32>,
        watchdog: Option<&'static str>,
    ) {
        let (origin, detail) = self.failure_origin(watchdog);
        // Only fixed vocabulary and numeric/UUID values cross this boundary.
        let exit_code = exit_code.map_or_else(|| "unavailable".into(), |code| code.to_string());
        let http_status = self
            .http_status
            .map_or_else(|| "unavailable".into(), |status| status.to_string());
        let _ = writeln!(output,
            "[QuickSave rclone pack failure] operation={operation} provider={} origin={origin} detail={detail} exit_code={exit_code} http_status={http_status} provider_code={}",
            provider.as_str(), self.code.unwrap_or("unavailable"));
    }
}

fn error_http_status(s: &str) -> Option<u16> {
    if s.len() != 3 || !s.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>()
        .ok()
        .filter(|status| (400..=599).contains(status))
}

fn failure_kind(class: RemoteErrorClass) -> &'static str {
    match class {
        RemoteErrorClass::Authentication => "authentication",
        RemoteErrorClass::ImmutableConflict => "immutable_conflict",
        RemoteErrorClass::RateLimited => "rate_limited",
        RemoteErrorClass::Retryable => "retryable_transport",
        RemoteErrorClass::NotFound => "not_found",
        RemoteErrorClass::Permanent => "permanent",
    }
}

const FINALIZATION_TIMEOUT: &str = "provider_finalization_timeout";
const BYTE_PROGRESS_TIMEOUT: &str = "byte_progress_timeout";
pub(super) const DRIVE_PACK_INITIAL_MIB: u64 = 8;

pub(super) fn is_canonical_pack_key(key: &str) -> bool {
    key.starts_with("packs/")
        && key
            .rsplit('/')
            .next()
            .and_then(|leaf| leaf.strip_suffix(".pack"))
            .and_then(|id| uuid::Uuid::parse_str(id).ok())
            .is_some_and(|id| noland_state_core::pack_key(&id.to_string()) == key)
}

/// rclone buffers one Drive chunk per transfer. A large buffered chunk can
/// take longer than the progress watchdog to send, even on a working link.
/// Only the transport request size changes; retries still use the same pack.
struct DrivePackChunks {
    chunk: (usize, u64),
    cutoff: (usize, u64),
}

impl DrivePackChunks {
    fn for_upload(
        provider: ProviderKind,
        args: &[String],
        objects: &[ImmutableUpload],
    ) -> Option<Self> {
        if provider != ProviderKind::GoogleDrive
            || objects.is_empty()
            || !args.iter().any(|arg| arg == "--immutable")
            || !objects
                .iter()
                .all(|object| is_canonical_pack_key(object.key.as_str()))
        {
            return None;
        }
        // The typed backend profile emits these options in whole MiB. Leave
        // unfamiliar/custom flags untouched rather than append conflicting flags.
        let option = |flag: &str| {
            let index = args.iter().position(|arg| arg == flag)? + 1;
            let mib = args.get(index)?.strip_suffix('M')?.parse::<u64>().ok()?;
            (mib > 0).then_some((index, mib))
        };
        let chunk = option("--drive-chunk-size")?;
        let cutoff = option("--drive-upload-cutoff")?;
        chunk.1.is_power_of_two().then_some(Self { chunk, cutoff })
    }

    fn apply(&self, args: &mut [String], limit: &AtomicU64) -> u64 {
        let chunk_mib = self.chunk.1.min(limit.load(Ordering::Relaxed));
        args[self.chunk.0] = format!("{chunk_mib}M");
        // Keep intermediate-size packs resumable when the chunk limit drops.
        args[self.cutoff.0] = format!("{}M", self.cutoff.1.min(chunk_mib));
        chunk_mib
    }

    fn on_retry(
        limit: &AtomicU64,
        diagnostics: &UploadTransferDiagnostics,
        watchdog: Option<&str>,
    ) {
        if watchdog == Some(BYTE_PROGRESS_TIMEOUT) && diagnostics.attempt_bytes > 0 {
            if let Some(chunk_mib) = diagnostics.drive_chunk_mib {
                // Monotonic for this storage session, including concurrent
                // groups. All sizes are power-of-two multiples of 256 KiB.
                limit.fetch_min((chunk_mib / 2).max(1), Ordering::Relaxed);
            }
        }
    }
}

impl RcloneStorage {
    /// One retry owner. Internal rclone retries are disabled so all attempts are
    /// visible, bounded, and reaped before replaying the same sealed ciphertext.
    pub(super) async fn run_upload(
        &self,
        mut args: Vec<String>,
        objects: &[ImmutableUpload],
        observer: Option<&dyn ImmutableUploadObserver>,
        mut release: impl FnMut(&ImmutableUpload, u64) -> Result<()>,
        limiter_wait: Duration,
        policy: UploadPolicy,
    ) -> Result<Duration> {
        forbid_rclone_sync(&args)?;
        if let Some(arg) =
            self.extra_args.iter().chain(args.iter()).find(|arg| {
                !noland_rclone_adapter::provider_arg_is_allowed(self.provider_kind, arg)
            })
        {
            return Err(StateError::Invalid(format!(
                "invalid provider option {arg}"
            )));
        }
        let native_pack_operation = self.native_operation.filter(|_| {
            !objects.is_empty()
                && objects
                    .iter()
                    .all(|object| is_canonical_pack_key(object.key.as_str()))
        });
        let drive_chunks = DrivePackChunks::for_upload(self.provider_kind, &args, objects);
        args.extend([
            "--retries".into(),
            "1".into(),
            "--low-level-retries".into(),
            "1".into(),
            "--log-level".into(),
            "INFO".into(),
            "--stats".into(),
            "500ms".into(),
            "--use-json-log".into(),
        ]);
        let sizes = objects
            .iter()
            .map(|upload| {
                Ok((
                    upload.key.as_str().to_owned(),
                    self.log_pack_stage(
                        native_pack_operation,
                        "inspect_staged_pack",
                        std::fs::metadata(&upload.local).map_err(StateError::from),
                    )?
                    .len(),
                ))
            })
            .collect::<Result<HashMap<_, _>>>()?;
        let mut completed = HashSet::new();
        let transfer_slots = policy.transfer_slots.max(1).min(objects.len().max(1));
        let peer_context = |remaining: usize| {
            PeerContext::new(
                self.upload_limiter.active(),
                transfer_slots.min(remaining.max(1)),
                self.upload_limiter.epoch(),
            )
        };
        let mut diagnostics = UploadTransferDiagnostics {
            worker_ceiling: self.upload_limiter.max(),
            effective_worker_limit: self.upload_limiter.current(),
            reserved_transfer_slots: self.upload_limiter.active(),
            queued_transfer_requests: self.upload_limiter.queued(),
            controller_epoch: self.upload_limiter.epoch(),
            limiter_wait_us: stream::micros(limiter_wait),
            ..Default::default()
        };
        for attempt in 1..=self.tuning.max_attempts.max(1) {
            let wait = Instant::now();
            self.retry_gate.wait_for_turn().await;
            let publication = objects.iter().any(|object| {
                object.key.as_str() == "catalog/LATEST"
                    || object.key.as_str().ends_with("/COMMITTED")
            });
            if publication && objects.len() != 1 {
                return Err(StateError::Invalid(
                    "visibility metadata must remain the final separate batch".into(),
                ));
            }
            let credential_attempt = self.begin_native_attempt_mode(publication).await?;
            diagnostics.retry_wait_us += stream::micros(wait.elapsed());
            diagnostics.attempt = attempt;
            diagnostics.attempt_bytes = 0;
            diagnostics.rclone_exit_code = None;
            diagnostics.provider_http_status = None;
            diagnostics.provider_error_code = None;
            diagnostics.failure_origin = None;
            diagnostics.failure_detail = None;
            diagnostics.drive_chunk_mib = drive_chunks
                .as_ref()
                .map(|chunks| chunks.apply(&mut args, &self.drive_pack_chunk_mib));
            let expected = sizes
                .iter()
                .filter(|(key, _)| !completed.contains(*key))
                .map(|(_, size)| *size)
                .sum::<u64>();
            diagnostics.phase = "starting".into();
            diagnostics.effective_worker_limit = self.upload_limiter.current();
            diagnostics.reserved_transfer_slots = self.upload_limiter.active();
            diagnostics.queued_transfer_requests = self.upload_limiter.queued();
            diagnostics.controller_epoch = self.upload_limiter.epoch();
            let local = Instant::now();
            if let Some(observer) = observer {
                observer.transfer_started()?;
                observer.transfer_diagnostics(&diagnostics)?;
            }
            diagnostics.observer_us += stream::micros(local.elapsed());
            self.metrics
                .rclone_invocations
                .fetch_add(1, Ordering::Relaxed);
            #[cfg(test)]
            let mut command = if let Some(script) = &self.upload_executable {
                let mut command = Command::new("/bin/sh");
                command.arg(script);
                command
            } else {
                self.log_pack_stage(
                    native_pack_operation,
                    "verify_helper",
                    crate::native_runtime::command().map_err(StateError::from),
                )?
            };
            #[cfg(not(test))]
            let mut command = self.log_pack_stage(
                native_pack_operation,
                "verify_helper",
                crate::native_runtime::command().map_err(StateError::from),
            )?;
            command
                .args(&self.extra_args)
                .args(&args)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            let mut child = ReapedChild(
                self.log_pack_stage(
                    native_pack_operation,
                    "spawn_helper",
                    command.spawn().map_err(StateError::from),
                )?,
                credential_attempt
                    .as_ref()
                    .map(|attempt| attempt.config_handoff()),
            );
            let mut lines = BoundedProgressLines::new(child.stderr.take().expect("piped stderr"));
            let started = Instant::now();
            let observer_before = diagnostics.observer_us;
            let mut last_progress = started;
            let mut last_tick = started;
            let initial_context = peer_context(objects.len().saturating_sub(completed.len()));
            let mut sample_stable = true;
            let mut slow_tracker = SlowPeerTracker::new();
            let mut slow_bytes = 0;
            let mut watchdog = None;
            let mut finalization = UploadFinalization::default();
            let mut exit_since = None;
            let mut status = None;
            let mut eof = false;
            let mut errors = UploadErrors::default();
            let mut provider_rejection = ProviderRejection::default();
            let mut attempt_copied = 0u64;
            let mut tick = tokio::time::interval(policy.tick);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let outcome: Result<Option<RcloneFailure>> = async {
                loop {
                    if eof && status.is_some() { break; }
                    tokio::select! {
                        line = lines.next_line(), if !eof => {
                            match line? {
                                None => { eof = true; exit_since.get_or_insert(Instant::now()); }
                                Some(line) => {
                                    if line.len() > 256 * 1024 { return Err(StateError::Storage("oversized rclone progress record".into())); }
                                    let value = serde_json::from_str::<serde_json::Value>(&line).ok();
                                    provider_rejection.observe(self.provider_kind, value.as_ref(), &line);
                                    if let Some((stats, bytes)) = value.as_ref().and_then(|v| v.get("stats")).and_then(|s| Some((s, s.get("bytes")?.as_u64()?))) {
                                        let now = Instant::now();
                                        let delta = bytes.saturating_sub(diagnostics.attempt_bytes);
                                        diagnostics.attempt_bytes = diagnostics.attempt_bytes.max(bytes);
                                        diagnostics.sent_bytes = diagnostics.sent_bytes.saturating_add(delta);
                                        self.metrics.bytes_uploaded.fetch_add(delta, Ordering::Relaxed);
                                        if delta > 0 { last_progress = now; }
                                        finalization.observe(stats, bytes >= expected, &sizes, &completed, now);
                                    } else if let Some(key) = value.as_ref().and_then(copied_object) {
                                        if let Some(upload) = objects.iter().find(|upload| upload.key.as_str() == key) {
                                            if completed.insert(key.to_owned()) {
                                                finalization.completed(key);
                                                attempt_copied = attempt_copied.saturating_add(sizes[key]);
                                                let local = Instant::now();
                                                if let Some(observer) = observer { observer.completed(std::slice::from_ref(upload), ImmutableUploadCompletion::Uploaded)?; }
                                                release(upload, sizes[key])?;
                                                let elapsed = local.elapsed();
                                                diagnostics.observer_us += stream::micros(elapsed);
                                                last_progress = Instant::now();
                                                last_tick += elapsed;
                                                finalization.pause_for(elapsed);
                                                diagnostics.completed_objects = completed.len();
                                                if completed.len() == objects.len() { exit_since.get_or_insert(Instant::now()); }
                                            }
                                        }
                                    } else {
                                        // Only the diagnostic path does error classification.
                                        errors.record(&line);
                                    }
                                }
                            }
                        }
                        result = child.wait(), if status.is_none() => {
                            status = Some(result?); exit_since.get_or_insert(Instant::now());
                        }
                        _ = tick.tick() => {
                            let now = Instant::now();
                            let network_elapsed = now.saturating_duration_since(last_tick);
                            let elapsed = stream::micros(network_elapsed);
                            last_tick = now;
                            let local_io = (policy.io_pressure)();
                            self.upload_limiter.observe_local_pressure(local_io);
                            let context = peer_context(objects.len().saturating_sub(completed.len()));
                            sample_stable &= !local_io && context == initial_context;
                            diagnostics.effective_worker_limit = self.upload_limiter.current();
                            diagnostics.reserved_transfer_slots = self.upload_limiter.active();
                            diagnostics.queued_transfer_requests = self.upload_limiter.queued();
                            diagnostics.controller_epoch = self.upload_limiter.epoch();
                            let finalizing_since = finalization.oldest_since();
                            diagnostics.phase = if exit_since.is_some() {
                                diagnostics.process_exit_wait_us += elapsed; "waiting_exit"
                            } else if finalizing_since.is_some() {
                                diagnostics.finalization_wait_us += elapsed; "provider_finalizing"
                            } else if local_io {
                                diagnostics.local_io_wait_us += elapsed; "local_io_pressure"
                            } else {
                                diagnostics.transfer_wait_us += elapsed; "transferring"
                            }.into();
                            if local_io {
                                // A local disk stall is not network inactivity;
                                // give the transport a fresh idle window afterward.
                                last_progress = now;
                            }
                            let reason = if exit_since.is_some_and(|time| time.elapsed() >= policy.exit) {
                                diagnostics.exit_restarts += 1; Some("process_exit_timeout")
                            } else if exit_since.is_none() && finalizing_since.is_some_and(|time| time.elapsed() >= policy.finalization) {
                                diagnostics.finalization_restarts += 1; Some(FINALIZATION_TIMEOUT)
                            } else if finalizing_since.is_none() && exit_since.is_none() && last_progress.elapsed() >= policy.idle && !local_io {
                                diagnostics.idle_restarts += 1; Some(BYTE_PROGRESS_TIMEOUT)
                            } else { None };
                            let delta = diagnostics.attempt_bytes.saturating_sub(slow_bytes);
                            slow_bytes = diagnostics.attempt_bytes;
                            let slow = if finalizing_since.is_none() && exit_since.is_none()
                                && diagnostics.slow_restarts == 0 && attempt < self.tuning.max_attempts.max(1)
                            {
                                slow_tracker.observe(&self.upload_peers, context, delta,
                                    network_elapsed, Duration::ZERO, policy.slow_window, local_io)
                            } else {
                                slow_tracker.reset();
                                false
                            };
                            let reason = reason.or_else(|| if slow { diagnostics.slow_restarts += 1; Some("slow_peer") } else { None });
                            let local = Instant::now();
                            if let Some(observer) = observer { observer.transfer_diagnostics(&diagnostics)?; }
                            let elapsed = local.elapsed();
                            diagnostics.observer_us += stream::micros(elapsed);
                            last_progress += elapsed; last_tick += elapsed;
                            finalization.pause_for(elapsed);
                            if let Some(time) = exit_since.as_mut() { *time += elapsed; }
                            if let Some(reason) = reason {
                                if let Some(failure) = errors.definitive_failure() {
                                    return Ok(Some(failure));
                                }
                                watchdog = Some(reason);
                                return Ok(Some(RcloneFailure { class: RemoteErrorClass::Retryable, message: reason.into() }));
                            }
                        }
                    }
                }
                let status = status.expect("exit observed");
                Ok((!status.success()).then(|| errors.into_failure(status.code())))
            }.await;
            if !matches!(&outcome, Ok(None)) {
                kill_and_reap_for_retry(&mut child).await?;
            }
            Self::finish_native_attempt(credential_attempt)?;
            if diagnostics.attempt_bytes < attempt_copied {
                let delta = attempt_copied - diagnostics.attempt_bytes;
                self.metrics
                    .bytes_uploaded
                    .fetch_add(delta, Ordering::Relaxed);
                diagnostics.sent_bytes += delta;
                diagnostics.attempt_bytes = attempt_copied;
            }
            let failure = match outcome {
                Ok(failure) => failure,
                Err(error) => return Err(error),
            };
            if let Some(failure) = failure {
                diagnostics.rclone_exit_code = status.and_then(|exit| exit.code());
                diagnostics.provider_http_status = provider_rejection.http_status;
                diagnostics.provider_error_code = provider_rejection.code.map(str::to_owned);
                let (origin, detail) = provider_rejection.failure_origin(watchdog);
                diagnostics.failure_origin = Some(origin.into());
                diagnostics.failure_detail = Some(detail.into());
                diagnostics.last_failure_kind = Some(
                    watchdog
                        .unwrap_or_else(|| failure_kind(failure.class))
                        .into(),
                );
                // The old helper has exited and its credential handoff has been
                // checkpointed. Only Drive packs with ambiguous completion need
                // a readback; do not probe healthy copies or publication markers.
                if watchdog == Some(FINALIZATION_TIMEOUT)
                    && self.provider_kind == ProviderKind::GoogleDrive
                    && args.iter().any(|arg| arg == "--immutable")
                {
                    for upload in objects {
                        let key = upload.key.as_str();
                        if completed.contains(key)
                            || !finalization.may_have_landed(key)
                            || !is_canonical_pack_key(key)
                        {
                            continue;
                        }
                        if diagnostics.phase != "verifying_remote_pack" {
                            diagnostics.phase = "verifying_remote_pack".into();
                            if let Some(observer) = observer {
                                observer.transfer_diagnostics(&diagnostics)?;
                            }
                        }
                        match self
                            .verify_pack_after_ambiguous_upload(upload, sizes[key])
                            .await
                        {
                            Ok(true) => {
                                if let Some(observer) = observer {
                                    // Readback proves presence, not which attempt wrote it.
                                    observer.completed(
                                        std::slice::from_ref(upload),
                                        ImmutableUploadCompletion::ReusedRemote,
                                    )?;
                                }
                                completed.insert(key.to_owned());
                                release(upload, sizes[key])?;
                                diagnostics.completed_objects = completed.len();
                                diagnostics.packs_verified_after_timeout += 1;
                            }
                            Ok(false) => {} // Only authoritative absence permits replay.
                            Err(error) => {
                                diagnostics.phase = "remote_pack_verification_failed".into();
                                if let Some(observer) = observer {
                                    observer.transfer_diagnostics(&diagnostics)?;
                                }
                                return Err(error);
                            }
                        }
                    }
                    if completed.len() == objects.len() {
                        diagnostics.phase = "complete".into();
                        if let Some(observer) = observer {
                            observer.transfer_diagnostics(&diagnostics)?;
                        }
                        return Ok(started.elapsed());
                    }
                }
                let retry =
                    failure.class.is_retryable() && attempt < self.tuning.max_attempts.max(1);
                diagnostics.phase = if retry { "retrying" } else { "failed" }.into();
                if let Some(observer) = observer {
                    observer.transfer_diagnostics(&diagnostics)?;
                }
                // An isolated watchdog/straggler replay is not a provider-wide
                // congestion response. Real child/provider failures still train
                // backpressure, including rate-limit responses.
                if watchdog.is_none() {
                    self.record_remote_error(failure.class);
                }
                if !retry {
                    if let Some(operation) = native_pack_operation {
                        provider_rejection.report_pack_failure(
                            std::io::stderr().lock(),
                            operation,
                            self.provider_kind,
                            diagnostics.rclone_exit_code,
                            watchdog,
                        );
                    }
                    return Err(failure.into_state_error());
                }
                DrivePackChunks::on_retry(&self.drive_pack_chunk_mib, &diagnostics, watchdog);
                // Completed objects stay durable. Remove only our staging links
                // after reaping, so a retry cannot consume released group slots.
                for upload in objects
                    .iter()
                    .filter(|upload| completed.contains(upload.key.as_str()))
                {
                    #[cfg(windows)]
                    {
                        let parent = upload.local.parent().ok_or_else(|| {
                            StateError::UnsafePath("staging retry leaf has no parent".into())
                        })?;
                        let directory = crate::native_fs::directory_handle(parent)?;
                        let leaf = upload
                            .local
                            .file_name()
                            .and_then(|leaf| leaf.to_str())
                            .ok_or_else(|| {
                                StateError::UnsafePath("staging retry leaf is invalid".into())
                            })?;
                        let source = noland_snapshot::SourcePath::child(&directory, leaf.into())?;
                        match source.metadata() {
                            Ok(expected) => crate::native_windows::remove_staged_file(
                                &directory, leaf, &expected,
                            )?,
                            Err(StateError::Io(error))
                                if error.kind() == std::io::ErrorKind::NotFound => {}
                            Err(error) => return Err(error),
                        }
                    }
                    #[cfg(not(windows))]
                    match std::fs::remove_file(&upload.local) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                let wait = Instant::now();
                self.retry_gate.wait_for_retry(attempt, failure.class).await;
                diagnostics.retry_wait_us += stream::micros(wait.elapsed());
                continue;
            }
            // Fast copies may exit before the first stats tick. Successful new
            // copies give a conservative payload lower bound without counting
            // reused immutable remote objects as new traffic.
            diagnostics.phase = "complete".into();
            diagnostics.effective_worker_limit = self.upload_limiter.current();
            diagnostics.reserved_transfer_slots = self.upload_limiter.active();
            diagnostics.queued_transfer_requests = self.upload_limiter.queued();
            diagnostics.controller_epoch = self.upload_limiter.epoch();
            if let Some(observer) = observer {
                let reused = objects
                    .iter()
                    .filter(|upload| !completed.contains(upload.key.as_str()))
                    .cloned()
                    .collect::<Vec<_>>();
                if !reused.is_empty() {
                    observer.completed(&reused, ImmutableUploadCompletion::ReusedRemote)?;
                }
            }
            if let Some(observer) = observer {
                observer.transfer_diagnostics(&diagnostics)?;
            }
            let elapsed = started.elapsed();
            let pressured = (policy.io_pressure)();
            self.upload_limiter.observe_local_pressure(pressured);
            if !pressured {
                let transfer = finalization
                    .sample_since
                    .unwrap_or_else(Instant::now)
                    .saturating_duration_since(started)
                    .saturating_sub(Duration::from_micros(
                        diagnostics.observer_us.saturating_sub(observer_before),
                    ));
                if sample_stable
                    && peer_context(objects.len().saturating_sub(completed.len()))
                        == initial_context
                {
                    self.upload_peers.record_with_context(
                        diagnostics.attempt_bytes,
                        transfer,
                        Duration::ZERO,
                        initial_context,
                    );
                }
                self.upload_limiter
                    .record_success(diagnostics.attempt_bytes / transfer_slots as u64, transfer);
            }
            return Ok(elapsed);
        }
        unreachable!("at least one upload attempt")
    }
}

#[cfg(test)]
mod supervision_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_still_finalizing_members_keep_their_deadlines() {
        let sizes = HashMap::from([("packs/first".into(), 8), ("packs/second".into(), 4)]);
        let mut completed = HashSet::new();
        let mut finalization = UploadFinalization::default();
        let start = Instant::now();
        let both_finalizing = json!({"transferring": [
            {"name": "packs/first", "percentage": 100},
            {"name": "packs/second", "size": 4, "bytes": 4}
        ]});
        finalization.observe(
            &json!({"transferring": [
                {"name": "packs/unknown", "percentage": 100}
            ]}),
            false,
            &sizes,
            &completed,
            start,
        );
        assert_eq!(finalization.oldest_since(), None);
        finalization.observe(
            &json!({"transferring": [
                {"name": "packs/first", "percentage": 100},
                {"name": "packs/second", "percentage": 50}
            ]}),
            false,
            &sizes,
            &completed,
            start,
        );
        let second_started = start + Duration::from_millis(70);
        finalization.observe(&both_finalizing, true, &sizes, &completed, second_started);
        assert_eq!(finalization.oldest_since(), Some(start));
        assert!(finalization.may_have_landed("packs/first"));
        assert!(finalization.may_have_landed("packs/second"));

        completed.insert("packs/first".into());
        finalization.completed("packs/first");
        // The next stats record can still include the completed member.
        finalization.observe(
            &both_finalizing,
            true,
            &sizes,
            &completed,
            start + Duration::from_millis(90),
        );
        assert_eq!(finalization.oldest_since(), Some(second_started));
        assert!(!finalization.may_have_landed("packs/first"));
        assert!(finalization.may_have_landed("packs/second"));
        finalization.pause_for(Duration::from_millis(10));
        assert_eq!(
            finalization.oldest_since(),
            Some(second_started + Duration::from_millis(10))
        );

        finalization.observe(
            &json!({"transferring": [{"name": "packs/second", "percentage": 50}]}),
            false,
            &sizes,
            &completed,
            start + Duration::from_millis(100),
        );
        assert_eq!(finalization.oldest_since(), None);
    }

    #[test]
    fn aggregate_only_finalization_cannot_inherit_a_completed_members_wait() {
        let sizes = HashMap::from([("packs/first".into(), 8), ("packs/second".into(), 4)]);
        let mut completed = HashSet::new();
        let mut finalization = UploadFinalization::default();
        let start = Instant::now();
        let stats = json!({"bytes": 12});
        finalization.observe(&stats, true, &sizes, &completed, start);
        assert_eq!(finalization.oldest_since(), Some(start));

        completed.insert("packs/first".into());
        finalization.completed("packs/first");
        assert_eq!(finalization.oldest_since(), None);
        let next = start + Duration::from_millis(80);
        finalization.observe(&stats, true, &sizes, &completed, next);
        assert_eq!(finalization.oldest_since(), Some(next));

        completed.insert("packs/second".into());
        finalization.completed("packs/second");
        finalization.observe(&stats, true, &sizes, &completed, next);
        assert_eq!(finalization.oldest_since(), None);
        assert_eq!(finalization.sample_since, Some(next));
    }

    #[test]
    fn bounded_upload_error_tail_preserves_actionable_classes() {
        let filler = "☃".repeat(MAX_UPLOAD_ERROR_TAIL / 3 + 1) + "benign suffix";
        for (line, class) in [
            (
                r#"{"level":"error","msg":"connection reset"}"#,
                RemoteErrorClass::Retryable,
            ),
            ("rclone: http error 401", RemoteErrorClass::Authentication),
            ("rclone: http error 429", RemoteErrorClass::RateLimited),
            (
                "rclone: immutable file modified",
                RemoteErrorClass::ImmutableConflict,
            ),
        ] {
            let mut errors = UploadErrors::default();
            errors.record(line);
            errors.record(&filler);
            assert!(errors.tail.len() <= MAX_UPLOAD_ERROR_TAIL);
            assert!(!errors.tail.contains(line));
            let failure = errors.into_failure(Some(1));
            assert_eq!(failure.class, class);
            assert!(failure.message.ends_with("benign suffix"));
        }
    }

    #[test]
    fn timeout_preserves_definitive_provider_errors_without_private_text() {
        for (message, kind) in [
            ("401 Unauthorized", "authentication"),
            ("429 rate limit", "rate_limited"),
            ("immutable file modified", "immutable_conflict"),
        ] {
            let mut errors = UploadErrors::default();
            errors.record(&format!("{message}: private-fixture-value"));
            errors.record("connection reset");
            let failure = errors.definitive_failure().unwrap();
            assert_eq!(failure_kind(failure.class), kind);
            assert!(!failure.message.contains("private-fixture-value"));
        }
        let mut errors = UploadErrors::default();
        errors.record("connection reset");
        assert!(errors.definitive_failure().is_none());
    }

    fn pack() -> ImmutableUpload {
        ImmutableUpload {
            local: PathBuf::from("synthetic.pack"),
            key: RemoteKey::new(noland_state_core::pack_key(
                "01abcdef-0000-4000-8000-000000000000",
            )),
        }
    }

    fn drive_args(immutable: bool) -> Vec<String> {
        let provider = ProviderKind::GoogleDrive;
        let profile = TransferProfile::for_provider(provider, provider.backend_type()).unwrap();
        RcloneCommandBuilder::new(provider, provider.backend_type(), profile)
            .unwrap()
            .upload_copy_args(
                &TransferTuning::default(),
                "stage".into(),
                "remote:".into(),
                immutable,
            )
            .unwrap()
    }

    #[test]
    fn drive_chunks_are_scoped_to_immutable_pack_uploads() {
        let pack = pack();
        let objects = std::slice::from_ref(&pack);
        let mut args = drive_args(true);
        let plan = DrivePackChunks::for_upload(ProviderKind::GoogleDrive, &args, objects).unwrap();
        // The underlying No Land profile still uses 64 MiB; only pack execution changes.
        assert_eq!(args[plan.chunk.0], "64M");
        let limit = AtomicU64::new(DRIVE_PACK_INITIAL_MIB);
        assert_eq!(plan.apply(&mut args, &limit), 8);
        assert_eq!(args[plan.chunk.0], "8M");
        assert_eq!(args[plan.cutoff.0], "8M");
        assert_eq!(
            args.iter()
                .filter(|arg| *arg == "--drive-chunk-size")
                .count(),
            1
        );
        assert!(args.iter().any(|arg| arg == "--immutable"));
        assert!(DrivePackChunks::for_upload(ProviderKind::Local, &args, objects).is_none());
        assert!(DrivePackChunks::for_upload(
            ProviderKind::GoogleDrive,
            &drive_args(false),
            objects
        )
        .is_none());
        for key in [
            "catalog/LATEST",
            "bundles/test/COMMITTED",
            "packs/wrong.pack",
        ] {
            let metadata = ImmutableUpload {
                key: RemoteKey::new(key),
                local: pack.local.clone(),
            };
            assert!(DrivePackChunks::for_upload(
                ProviderKind::GoogleDrive,
                &args,
                &[pack.clone(), metadata]
            )
            .is_none());
        }
    }

    #[test]
    fn drive_idle_retries_reduce_chunk_and_share_the_cap_with_later_groups() {
        let pack = pack();
        let objects = std::slice::from_ref(&pack);
        let mut args = drive_args(true);
        let plan = DrivePackChunks::for_upload(ProviderKind::GoogleDrive, &args, objects).unwrap();
        let limit = AtomicU64::new(DRIVE_PACK_INITIAL_MIB);
        for (current, next) in [(8, 4), (4, 2), (2, 1), (1, 1)] {
            assert_eq!(plan.apply(&mut args, &limit), current);
            let mut sample = UploadTransferDiagnostics {
                drive_chunk_mib: Some(current),
                ..Default::default()
            };
            DrivePackChunks::on_retry(&limit, &sample, Some(BYTE_PROGRESS_TIMEOUT));
            assert_eq!(
                limit.load(Ordering::Relaxed),
                current,
                "no progress does not train chunk size"
            );
            sample.attempt_bytes = current * 1024 * 1024;
            for other_cause in [None, Some(FINALIZATION_TIMEOUT), Some("slow_peer")] {
                DrivePackChunks::on_retry(&limit, &sample, other_cause);
                assert_eq!(limit.load(Ordering::Relaxed), current);
            }
            DrivePackChunks::on_retry(&limit, &sample, Some(BYTE_PROGRESS_TIMEOUT));
            assert_eq!(limit.load(Ordering::Relaxed), next);
        }
        let stale_sample = UploadTransferDiagnostics {
            drive_chunk_mib: Some(8),
            attempt_bytes: 8 * 1024 * 1024,
            ..Default::default()
        };
        DrivePackChunks::on_retry(&limit, &stale_sample, Some(BYTE_PROGRESS_TIMEOUT));
        let mut later = drive_args(true);
        let later_plan =
            DrivePackChunks::for_upload(ProviderKind::GoogleDrive, &later, objects).unwrap();
        assert_eq!(later_plan.apply(&mut later, &limit), 1);
        assert_eq!(later[later_plan.chunk.0], "1M");
        assert_eq!(later[later_plan.cutoff.0], "1M");
    }

    #[test]
    fn only_canonical_pack_objects_are_eligible_for_timeout_readback() {
        let id = "01abcdef-0000-4000-8000-000000000000";
        assert!(is_canonical_pack_key(&noland_state_core::pack_key(id)));
        for key in [
            "catalog/LATEST".to_owned(),
            format!("packs/02/{id}.pack"),
            format!("bundles/01/{id}.pack"),
            "packs/te/test.pack".to_owned(),
        ] {
            assert!(!is_canonical_pack_key(&key), "{key}");
        }
    }

    #[test]
    fn definitive_upload_errors_outrank_retries_and_exit_code_is_a_fallback() {
        let mut errors = UploadErrors::default();
        for (line, class) in [
            ("connection reset", RemoteErrorClass::Retryable),
            ("rate limit", RemoteErrorClass::RateLimited),
            (
                "immutable file modified",
                RemoteErrorClass::ImmutableConflict,
            ),
            ("rate limit", RemoteErrorClass::ImmutableConflict),
            ("unauthorized", RemoteErrorClass::Authentication),
            ("connection reset", RemoteErrorClass::Authentication),
        ] {
            errors.record(line);
            assert_eq!(errors.signal, Some(class));
        }
        assert_eq!(
            errors.into_failure(Some(5)).class,
            RemoteErrorClass::Authentication
        );
        let mut errors = UploadErrors::default();
        errors.record("unclassified helper failure");
        assert_eq!(
            errors.into_failure(Some(5)).class,
            RemoteErrorClass::Retryable
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Observer {
        snapshots: Mutex<Vec<UploadTransferDiagnostics>>,
        completed: Mutex<Vec<String>>,
        local_delay: Duration,
    }
    impl ImmutableUploadObserver for Observer {
        fn transfer_diagnostics(&self, value: &UploadTransferDiagnostics) -> Result<()> {
            self.snapshots.lock().unwrap().push(value.clone());
            std::thread::sleep(self.local_delay);
            Ok(())
        }
        fn completed(
            &self,
            uploads: &[ImmutableUpload],
            _: ImmutableUploadCompletion,
        ) -> Result<()> {
            self.completed
                .lock()
                .unwrap()
                .extend(uploads.iter().map(|u| u.key.0.clone()));
            Ok(())
        }
    }
    fn fixture(script: &str, attempts: u32) -> (PathBuf, RcloneStorage, Vec<ImmutableUpload>) {
        let root = std::env::temp_dir().join(format!("upload-watchdog-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let executable = root.join("fake.sh");
        std::fs::write(
            &executable,
            format!("#!/bin/sh\ncd '{}'\n{script}\n", root.display()),
        )
        .unwrap();
        let mut storage =
            RcloneStorage::new("fixture", "root").with_transfer_tuning(TransferTuning {
                max_attempts: attempts,
                initial_backoff_ms: 1,
                max_backoff_ms: 1,
                ..Default::default()
            });
        storage.upload_executable = Some(executable);
        // Fixture transfers must not train admission from the host's disk load.
        // Explicit pressure tests still pass their own UploadPolicy below.
        storage.stream_policy.io_pressure = || false;
        let file = root.join("pack");
        std::fs::write(&file, b"12345678").unwrap();
        (
            root,
            storage,
            vec![ImmutableUpload::new(
                file,
                RemoteKey::new("packs/test.pack"),
            )],
        )
    }
    fn policy() -> UploadPolicy {
        UploadPolicy {
            idle: Duration::from_millis(80),
            finalization: Duration::from_millis(400),
            exit: Duration::from_millis(80),
            slow_window: Duration::from_millis(50),
            tick: Duration::from_millis(10),
            io_pressure: || false,
            transfer_slots: 1,
        }
    }
    async fn run(
        storage: &RcloneStorage,
        objects: &[ImmutableUpload],
        observer: &Observer,
        policy: UploadPolicy,
    ) -> Result<Duration> {
        tokio::time::timeout(
            Duration::from_secs(5),
            storage.run_upload(
                vec!["copy".into()],
                objects,
                Some(observer),
                |_, _| Ok(()),
                Duration::ZERO,
                policy,
            ),
        )
        .await
        .expect("bounded upload")
    }

    #[tokio::test]
    async fn terminal_pack_failure_exposes_only_safe_exit_status_and_b2_code() {
        let (root, mut storage, mut objects) = fixture(
            r#"
printf '%s\n' '{"level":"error","object":"private-bucket/file","msg":"upload rejected at https://signed.example/private?token=PRIVATE (403 cap_exceeded)"}' >&2
printf '%s\n' '{"level":"error","msg":"summary: HTTP error 400"}' >&2
exit 7
"#,
            3,
        );
        storage.provider_kind = ProviderKind::BackblazeB2;
        storage.native_operation = Some(uuid::Uuid::new_v4());
        objects[0].key = RemoteKey::new(noland_state_core::pack_key(
            &uuid::Uuid::new_v4().to_string(),
        ));
        let observer = Observer::default();
        let result = run(&storage, &objects, &observer, policy()).await;
        std::fs::remove_dir_all(root).unwrap();
        assert!(result.is_err());
        assert!(observer.completed.lock().unwrap().is_empty());
        let snapshots = observer.snapshots.lock().unwrap();
        let terminal = snapshots.last().unwrap();
        assert_eq!(terminal.phase, "failed");
        assert_eq!(terminal.attempt, 1);
        assert_eq!(terminal.rclone_exit_code, Some(7));
        assert_eq!(terminal.provider_http_status, Some(403));
        assert_eq!(
            terminal.failure_origin.as_deref(),
            Some("provider_response")
        );
        assert_eq!(
            terminal.provider_error_code.as_deref(),
            Some("cap_exceeded")
        );
        let json = serde_json::to_string(terminal).unwrap();
        assert!(
            !json.contains("private-bucket")
                && !json.contains("signed.example")
                && !json.contains("PRIVATE")
        );
    }

    #[test]
    fn pack_failure_projection_does_not_echo_unknown_provider_codes() {
        let mut rejection = ProviderRejection::default();
        rejection.observe(
            ProviderKind::BackblazeB2,
            Some(&serde_json::json!({
                "level": "error", "msg": "private rejection (400 private_code)"
            })),
            "",
        );
        let mut out = Vec::new();
        rejection.report_pack_failure(
            &mut out,
            uuid::Uuid::nil(),
            ProviderKind::BackblazeB2,
            Some(2),
            None,
        );
        let line = String::from_utf8(out).unwrap();
        assert!(line.ends_with("exit_code=2 http_status=400 provider_code=unavailable\n"));
        assert!(!line.contains("private"));
    }

    #[test]
    fn local_staging_failure_logs_a_reason_without_the_error_payload() {
        let mut log = Vec::new();
        let error = StateError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "private/path?token=unsafe",
        ));
        write_pack_stage_failure(
            &mut log,
            uuid::Uuid::nil(),
            ProviderKind::BackblazeB2,
            "stage_pack",
            &error,
        )
        .unwrap();
        let log = String::from_utf8(log).unwrap();
        assert!(log.ends_with("stage=stage_pack reason=local_access_denied\n"));
        assert!(!log.contains("private") && !log.contains("token"));
    }

    #[test]
    fn helper_failure_origin_distinguishes_local_transport_setup_and_unknown() {
        let inspect = |record: serde_json::Value, text: &str| {
            let mut evidence = ProviderRejection::default();
            evidence.observe(
                ProviderKind::BackblazeB2,
                (!record.is_null()).then_some(&record),
                text,
            );
            evidence.failure_origin(None)
        };
        assert_eq!(
            inspect(
                serde_json::json!({"level":"notice","msg":"Failed to copy: failed to open source object: open /private/pack: no such file or directory"}),
                ""
            ),
            ("local_source", "source_missing")
        );
        assert_eq!(
            inspect(
                serde_json::json!({"level":"info","stats":{"lastError":"Post https://secret.example: dial tcp: connection reset by peer"}}),
                ""
            ),
            ("transport", "connection_failed")
        );
        assert_eq!(
            inspect(
                serde_json::Value::Null,
                "Error: unknown flag: --private-synthetic"
            ),
            ("helper_setup", "invalid_arguments")
        );
        assert_eq!(
            inspect(
                serde_json::json!({"level":"error","object":"private source file is being updated","msg":"Failed to copy"}),
                ""
            ),
            ("unknown", "no_recognized_error_signal")
        );
    }

    #[tokio::test]
    async fn staged_groups_launch_with_the_free_width_without_waiting_for_a_busy_peer() {
        let (root, storage, _) = fixture(
            r#"
printf '%s\n' "$@" > arguments
for id in 0 1 2 3 4; do
  printf '{"level":"info","object":"packs/%s.pack","msg":"Copied (new)"}\n' "$id" >&2
done
"#,
            1,
        );
        let storage = storage.with_transfer_tuning(TransferTuning {
            max_parallel_uploads: 5,
            rclone_transfers: 5,
            rclone_checkers: 5,
            max_attempts: 1,
            ..Default::default()
        });
        let busy = tokio::time::timeout(
            Duration::from_secs(5),
            storage.upload_limiter.acquire_slots(3),
        )
        .await
        .expect("the initial reservation must fit the known five-slot ceiling")
        .unwrap();
        assert_eq!(busy.slots(), 3);
        let mut stage = StagingTree::create_under(&root, "partial-width").unwrap();
        for id in 0..5 {
            stage
                .write(&RemoteKey::new(format!("packs/{id}.pack")), b"payload")
                .unwrap();
        }
        let observer = Observer::default();
        tokio::time::timeout(
            Duration::from_secs(5),
            storage.copy_staged(&stage, true, Some(&observer)),
        )
        .await
        .expect("free provider slots must not wait for the unrelated busy peer")
        .unwrap();
        let arguments = std::fs::read_to_string(root.join("arguments")).unwrap();
        let arguments: Vec<_> = arguments.lines().collect();
        for flag in ["--transfers", "--checkers"] {
            let index = arguments.iter().position(|arg| *arg == flag).unwrap();
            assert_eq!(
                arguments[index + 1],
                "2",
                "{flag} must use the actual permit"
            );
        }
        assert_eq!(observer.completed.lock().unwrap().len(), 5);
        assert_eq!(storage.operation_metrics().rclone_invocations, 1);
        let replacement = tokio::time::timeout(
            Duration::from_secs(5),
            storage.upload_limiter.acquire_slots(5),
        )
        .await
        .expect("the completed group must release its two slots before the busy peer exits")
        .unwrap();
        assert_eq!(
            replacement.slots(),
            2,
            "the group's permits were released while the original peer is still busy"
        );
        drop(replacement);
        drop(busy);
        let all_slots = tokio::time::timeout(
            Duration::from_secs(5),
            storage.upload_limiter.acquire_slots(5),
        )
        .await
        .expect("all five slots must be available after both owners exit")
        .unwrap();
        assert_eq!(all_slots.slots(), 5);
        drop(all_slots);
        drop(stage);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn idle_retry_reaps_old_process_and_counts_failed_attempt_payload() {
        let (root, storage, objects) = fixture(
            r#"
if [ ! -f previous ]; then
  echo $$ > previous
  echo '{"stats":{"bytes":3}}' >&2
  exec sleep 10
fi
if kill -0 "$(cat previous)" 2>/dev/null; then echo 'old process still alive' >&2; exit 9; fi
echo '{"stats":{"bytes":8}}' >&2
echo '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' >&2
"#,
            2,
        );
        let observer = Observer::default();
        run(&storage, &objects, &observer, policy()).await.unwrap();
        let snapshots = observer.snapshots.lock().unwrap();
        let last = snapshots.last().unwrap();
        assert_eq!(
            (last.attempt, last.sent_bytes, last.idle_restarts),
            (2, 11, 1)
        );
        assert_eq!(storage.operation_metrics().bytes_uploaded, 11);
        assert_eq!(std::fs::read(&objects[0].local).unwrap(), b"12345678");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn provider_finalization_and_local_observer_wait_are_not_network_stalls() {
        for delay in [Duration::ZERO, Duration::from_millis(100)] {
            let (root, storage, objects) = fixture(
                r#"
echo '{"stats":{"bytes":8}}' >&2
sleep 0.16
echo '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' >&2
"#,
                1,
            );
            let observer = Observer {
                local_delay: delay,
                ..Default::default()
            };
            run(&storage, &objects, &observer, policy()).await.unwrap();
            let snapshots = observer.snapshots.lock().unwrap();
            if delay.is_zero() {
                assert!(snapshots.iter().any(|d| d.phase == "provider_finalizing"));
            }
            assert_eq!(snapshots.last().unwrap().idle_restarts, 0);
            assert!(snapshots.last().unwrap().observer_us > 0);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test]
    async fn local_io_pressure_suppresses_idle_and_slow_peer_restarts() {
        let (root, storage, objects) = fixture(
            r#"
echo '{"stats":{"bytes":1}}' >&2
sleep 0.16
echo '{"stats":{"bytes":8}}' >&2
echo '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' >&2
"#,
            1,
        );
        for _ in 0..3 {
            storage
                .upload_peers
                .record(8 * 1024 * 1024, Duration::from_secs(1), Duration::ZERO);
        }
        let observer = Observer::default();
        let pressured = UploadPolicy {
            io_pressure: || true,
            ..policy()
        };
        run(&storage, &objects, &observer, pressured).await.unwrap();
        let snapshots = observer.snapshots.lock().unwrap();
        assert!(snapshots.iter().any(|d| d.local_io_wait_us > 0));
        let last = snapshots.last().unwrap();
        assert_eq!((last.idle_restarts, last.slow_restarts), (0, 0));
        assert_eq!(last.sent_bytes, 8);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn finalization_and_inherited_stderr_have_separate_bounded_deadlines() {
        for (script, field) in [
            (
                "echo '{\"stats\":{\"bytes\":8}}' >&2\nexec sleep 10",
                "finalization",
            ),
            ("sleep 0.3 &\nexit 0", "exit"),
        ] {
            let (root, storage, objects) = fixture(script, 1);
            let observer = Observer::default();
            let error = run(&storage, &objects, &observer, policy())
                .await
                .unwrap_err();
            assert!(error.to_string().contains(field), "{error}");
            assert!(observer.completed.lock().unwrap().is_empty());
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test]
    async fn drive_finalization_timeout_checks_the_exact_pack_before_replaying() {
        let key = noland_state_core::pack_key("01abcdef-0000-4000-8000-000000000000");
        for (remote, result, invocations) in [
            ("printf 12345678", Some(true), 2),
            ("exit 9", Some(false), 3),
            ("printf 87654321", None, 2),
        ] {
            let (root, mut storage, mut objects) = fixture(
                &format!(
                    r#"
if [ ! -f previous ]; then
  echo $$ > previous
  echo '{{"stats":{{"bytes":8}}}}' >&2
  exec sleep 10
fi
[ "$(cat checked-key)" = '{key}' ] || exit 7
printf '%s\n' '{{"level":"info","object":"{key}","msg":"Copied (new)"}}' >&2
"#
                ),
                2,
            );
            // All subprocesses are fixtures; only select the Drive recovery branch.
            storage.provider_kind = ProviderKind::GoogleDrive;
            objects[0].key = RemoteKey::new(key.clone());
            let read = root.join("read.sh");
            std::fs::write(&read, format!(
                "cd '{}'\nif kill -0 \"$(cat previous)\" 2>/dev/null; then exit 7; fi\ncat > checked-key\n{remote}\n",
                root.display()
            )).unwrap();
            storage.control_executable = Some(read);
            let observer = Observer::default();
            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                storage.run_upload(
                    vec!["copy".into(), "--immutable".into()],
                    &objects,
                    Some(&observer),
                    |_, _| Ok(()),
                    Duration::ZERO,
                    policy(),
                ),
            )
            .await
            .unwrap();
            let snapshots = observer.snapshots.lock().unwrap();
            let last = snapshots.last().unwrap();
            match result {
                Some(recovered) => {
                    outcome.unwrap();
                    assert_eq!(
                        observer.completed.lock().unwrap().as_slice(),
                        &[key.clone()]
                    );
                    assert_eq!(last.packs_verified_after_timeout, usize::from(recovered));
                    assert_eq!(last.attempt, if recovered { 1 } else { 2 });
                }
                None => {
                    assert!(matches!(outcome, Err(StateError::Integrity(_))));
                    assert!(observer.completed.lock().unwrap().is_empty());
                }
            }
            assert_eq!(
                last.last_failure_kind.as_deref(),
                Some(FINALIZATION_TIMEOUT)
            );
            assert_eq!(storage.operation_metrics().rclone_invocations, invocations);
            assert_eq!(storage.operation_metrics().remote_download_calls, 1);
            assert_eq!(
                std::fs::read_to_string(root.join("checked-key"))
                    .unwrap()
                    .trim_end(),
                key
            );
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test]
    async fn immutable_conflicts_do_not_retry_or_publish_stats_as_completions() {
        let (root, storage, objects) = fixture(
            r#"
echo '{"stats":{"bytes":8}}' >&2
echo 'immutable file modified' >&2
printf '%20000s\n' 'benign follow-up' >&2
exit 5
"#,
            4,
        );
        let observer = Observer::default();
        let error = run(&storage, &objects, &observer, policy())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("ImmutableConflict"), "{error}");
        assert_eq!(storage.operation_metrics().rclone_invocations, 1);
        assert!(observer.completed.lock().unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn pack_sessions_use_targeted_immutable_checks_without_a_repository_inventory() {
        let (root, storage, objects) = fixture(
            r#"
case " $* " in *" --no-traverse "*) ;; *) exit 9 ;; esac
case " $* " in *" --immutable "*) ;; *) exit 9 ;; esac
case " $* " in *" --retries 1 "*) ;; *) exit 9 ;; esac
echo '{"level":"info","object":"packs/te/test.pack","msg":"Copied (new)"}' >&2
"#,
            1,
        );
        storage.root_ready.set(()).unwrap();
        crate::PackUploadSession::new(&storage, None, None)
            .upload(&[("test".into(), objects[0].local.clone())])
            .await
            .unwrap();
        let metrics = storage.operation_metrics();
        assert_eq!(metrics.remote_list_calls, 0);
        assert_eq!(metrics.remote_stat_calls, 0);
        assert_eq!(metrics.rclone_invocations, 1);
        assert_eq!(metrics.bytes_uploaded, 8);
        assert_eq!(std::fs::read(&objects[0].local).unwrap(), b"12345678");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn finalizing_one_object_does_not_require_the_whole_group_to_reach_100_percent() {
        let (root, storage, mut objects) = fixture(
            r#"
echo '{"stats":{"bytes":8,"transferring":[{"name":"packs/test.pack","bytes":8,"size":8,"percentage":100}]}}' >&2
sleep 0.16
echo '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' >&2
echo '{"stats":{"bytes":12}}' >&2
echo '{"level":"info","object":"packs/second.pack","msg":"Copied (new)"}' >&2
"#,
            1,
        );
        std::fs::write(root.join("second"), b"more").unwrap();
        objects.push(ImmutableUpload::new(
            root.join("second"),
            RemoteKey::new("packs/second.pack"),
        ));
        let observer = Observer::default();
        run(&storage, &objects, &observer, policy()).await.unwrap();
        assert_eq!(observer.completed.lock().unwrap().len(), 2);
        assert_eq!(
            observer
                .snapshots
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .idle_restarts,
            0
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn consecutive_group_members_get_independent_finalization_deadlines() {
        let (root, storage, mut objects) = fixture(
            r#"
echo '{"stats":{"bytes":8,"transferring":[{"name":"packs/test.pack","percentage":100}]}}' >&2
sleep 0.35
printf '%s\n' '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' '{"stats":{"bytes":12,"transferring":[{"name":"packs/second.pack","size":4,"bytes":4}]}}' >&2
sleep 0.35
echo '{"level":"info","object":"packs/second.pack","msg":"Copied (new)"}' >&2
"#,
            1,
        );
        std::fs::write(root.join("second"), b"more").unwrap();
        objects.push(ImmutableUpload::new(
            root.join("second"),
            RemoteKey::new("packs/second.pack"),
        ));
        let observer = Observer::default();
        let test_policy = UploadPolicy {
            idle: Duration::from_secs(2),
            finalization: Duration::from_millis(500),
            ..policy()
        };
        run(&storage, &objects, &observer, test_policy)
            .await
            .unwrap();
        assert_eq!(
            observer.completed.lock().unwrap().as_slice(),
            ["packs/test.pack", "packs/second.pack"]
        );
        let snapshots = observer.snapshots.lock().unwrap();
        assert!(snapshots
            .iter()
            .any(|item| item.phase == "provider_finalizing"));
        assert_eq!(snapshots.last().unwrap().finalization_restarts, 0);
        assert_eq!(storage.operation_metrics().rclone_invocations, 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_group_releases_only_confirmed_objects_and_retry_omits_their_staging_links() {
        let (root, storage, mut objects) = fixture(
            r#"
if [ ! -f retried ]; then
  touch retried
  echo '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' >&2
  echo 'connection reset' >&2
  printf '%20000s\n' 'benign follow-up' >&2
  exit 1
fi
test ! -f pack || exit 9
test -f second || exit 9
echo '{"level":"info","object":"packs/second.pack","msg":"Copied (new)"}' >&2
"#,
            2,
        );
        std::fs::write(root.join("second"), b"more").unwrap();
        objects.push(ImmutableUpload::new(
            root.join("second"),
            RemoteKey::new("packs/second.pack"),
        ));
        let observer = Observer::default();
        let mut released = Vec::new();
        storage
            .run_upload(
                vec!["copy".into()],
                &objects,
                Some(&observer),
                |u, bytes| {
                    released.push((u.key.clone(), bytes));
                    Ok(())
                },
                Duration::ZERO,
                policy(),
            )
            .await
            .unwrap();
        assert_eq!(released.len(), 2);
        assert_eq!(storage.operation_metrics().bytes_uploaded, 12);
        assert_eq!(observer.completed.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn slow_peer_restart_is_allowed_only_once() {
        let (root, storage, objects) =
            fixture("echo '{\"stats\":{\"bytes\":1}}' >&2\nexec sleep 10", 2);
        let storage = storage.with_transfer_tuning(TransferTuning {
            max_parallel_uploads: 4,
            max_attempts: 2,
            initial_backoff_ms: 1,
            max_backoff_ms: 1,
            ..Default::default()
        });
        // Three independent concurrent peers are required. A lone progressing
        // upload must never be compared with historical full-link rates.
        let peers = storage.upload_limiter.acquire_slots(4).await.unwrap();
        let context = PeerContext::new(4, 1, storage.upload_limiter.epoch());
        for _ in 0..3 {
            storage.upload_peers.record_with_context(
                8 * 1024 * 1024,
                Duration::from_secs(1),
                Duration::ZERO,
                context,
            );
        }
        let observer = Observer::default();
        let test_policy = UploadPolicy {
            idle: Duration::from_millis(250),
            ..policy()
        };
        assert!(run(&storage, &objects, &observer, test_policy)
            .await
            .is_err());
        let snapshots = observer.snapshots.lock().unwrap();
        let last = snapshots.last().unwrap();
        assert_eq!(last.slow_restarts, 1);
        assert_eq!(last.idle_restarts, 1);
        assert_eq!(last.sent_bytes, 2);
        assert_eq!(
            storage.upload_limiter.current(),
            4,
            "isolated supervision retries must not collapse the global network limit"
        );
        drop(peers);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn solo_upload_keeps_making_progress_without_speculative_restarts() {
        let (root, storage, objects) = fixture(
            r#"
for n in 1 2 3 4 5 6 7; do
  printf '{"stats":{"bytes":%s}}\n' "$n" >&2
  sleep 0.04
done
echo '{"stats":{"bytes":8}}' >&2
echo '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' >&2
"#,
            2,
        );
        let context = PeerContext::new(1, 1, storage.upload_limiter.epoch());
        for _ in 0..3 {
            storage.upload_peers.record_with_context(
                8 * 1024 * 1024,
                Duration::from_secs(1),
                Duration::ZERO,
                context,
            );
        }
        let observer = Observer::default();
        run(
            &storage,
            &objects,
            &observer,
            UploadPolicy {
                idle: Duration::from_millis(300),
                ..policy()
            },
        )
        .await
        .unwrap();
        let snapshots = observer.snapshots.lock().unwrap();
        let last = snapshots.last().unwrap();
        assert_eq!(
            (last.attempt, last.slow_restarts, last.idle_restarts),
            (1, 0, 0)
        );
        assert_eq!(last.sent_bytes, 8);
        assert_eq!(storage.operation_metrics().rclone_invocations, 1);
        assert_eq!(observer.completed.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn actual_provider_rate_limit_still_reduces_network_admission() {
        let (root, storage, objects) = fixture(
            r#"
echo '429 rate limit exceeded' >&2
printf '%20000s\n' 'benign follow-up' >&2
exit 1
"#,
            1,
        );
        let storage = storage.with_transfer_tuning(TransferTuning {
            max_parallel_uploads: 4,
            max_attempts: 1,
            ..Default::default()
        });
        let observer = Observer::default();
        assert!(run(&storage, &objects, &observer, policy()).await.is_err());
        assert_eq!(storage.upload_limiter.current(), 2);
        assert_eq!(storage.operation_metrics().rclone_invocations, 1);
        assert!(observer.completed.lock().unwrap().is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }
}
