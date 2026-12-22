// SPDX-License-Identifier: GPL-3.0-only
//! Source: No Land cc405b1b8cb5b40e6bc18337f446015ba2d02624,
//! state-agent/crates/noland-storage/src/rclone/upload.rs.
//! Native adaptations: pinned executable, credential lifetime, Windows
//! handle-relative staging cleanup. Transfer supervision is the source algorithm.
use super::*;
use crate::stream::SlowPeerTracker;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{Duration, Instant};

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UploadTransferDiagnostics {
    pub worker_ceiling: usize,
    pub effective_worker_limit: usize,
    pub reserved_transfer_slots: usize,
    pub queued_transfer_requests: usize,
    pub controller_epoch: u64,
    pub attempt: u32,
    pub attempt_bytes: u64,
    /// Upper bound from process startup to first nonzero stats tick, not RTT.
    pub first_progress_us: Option<u64>,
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
    pub phase: String,
}

#[derive(Clone, Copy)]
pub(super) struct UploadPolicy {
    pub idle: Duration,
    pub finalization: Duration,
    pub exit: Duration,
    pub slow_window: Duration,
    pub tick: Duration,
    pub io_pressure: fn() -> bool,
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

pub(super) fn copied_object(value: &serde_json::Value) -> Option<&str> {
    // Only rclone's post-verification success messages are receipts.
    let message = value.get("msg")?.as_str()?;
    (value.get("level")?.as_str()? == "info" && message.starts_with("Copied ("))
        .then(|| value.get("object")?.as_str())
        .flatten()
}

impl RcloneStorage {
    pub(super) fn spawn_upload_command(&self, args: &[String]) -> Result<ReapedChild> {
        #[cfg(test)]
        let mut command = if let Some(script) = &self.upload_executable {
            let mut command = Command::new("/bin/sh");
            command.arg(script);
            command
        } else {
            crate::native_runtime::command()?
        };
        #[cfg(not(test))]
        let mut command = crate::native_runtime::command()?;
        command
            .args(&self.extra_args)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Ok(ReapedChild(
            spawn_checked(&mut command, self.credential_handoff.as_deref())?,
            self.credential_handoff.clone(),
        ))
    }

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
        if self
            .extra_args
            .iter()
            .chain(args.iter())
            .any(|arg| !noland_rclone_adapter::provider_arg_is_allowed(self.provider_kind, arg))
        {
            return Err(StateError::Invalid("invalid provider option".into()));
        }
        // Let the backend retry individual parts inside the live session.
        // Outer retries still own object reconciliation and deadline handling.
        let packs =
            !objects.is_empty() && objects.iter().all(|o| o.key.as_str().starts_with("packs/"));
        let part_retries = if packs
            && args.iter().any(|s| {
                matches!(
                    s.as_str(),
                    "--s3-chunk-size"
                        | "--drive-chunk-size"
                        | "--b2-chunk-size"
                        | "--azureblob-chunk-size"
                        | "--onedrive-chunk-size"
                )
            }) {
            self.tuning.max_attempts.clamp(1, 3)
        } else {
            1
        };
        args.extend([
            "--retries".into(),
            "1".into(),
            "--low-level-retries".into(),
            part_retries.to_string(),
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
                    std::fs::metadata(&upload.local)?.len(),
                ))
            })
            .collect::<Result<HashMap<_, _>>>()?;
        let mut completed = HashSet::new();
        // A single multipart object owns all its part slots. Its sibling
        // parts must not be classified as independent faster peers.
        let transfer_slots = policy.transfer_slots.max(1);
        let initial_active = self.upload_limiter.active();
        let peer_context = |remaining: usize| {
            PeerContext::new(
                self.upload_limiter.active(),
                if objects.len() == 1 {
                    transfer_slots
                } else {
                    transfer_slots.min(remaining.max(1))
                },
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
            let credential_attempt = self.begin_native_attempt().await?;
            diagnostics.retry_wait_us += stream::micros(wait.elapsed());
            diagnostics.attempt = attempt;
            if packs && attempt > 1 {
                self.upload_limiter.upload_progress(0, true);
            }
            diagnostics.attempt_bytes = 0;
            diagnostics.first_progress_us = None;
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
            use super::upload_attempt::{Attempt, Event};
            let mut transport = Attempt::start(self, &args, &sizes, &completed).await?;
            let started = Instant::now();
            let observer_before = diagnostics.observer_us;
            let mut last_progress = started;
            let mut last_tick = started;
            let initial_context = peer_context(objects.len().saturating_sub(completed.len()));
            let mut sample_stable = true;
            let mut slow_tracker = SlowPeerTracker::new();
            let mut slow_bytes = 0;
            let mut supervised_restart = false;
            let mut finalizing_since = None;
            let mut exit_since = None;
            let mut error_output = String::new();
            let mut attempt_copied = 0u64;
            let mut tick = tokio::time::interval(policy.tick);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let outcome: Result<Option<RcloneFailure>> = async {
                loop {
                    tokio::select! {
                        event = transport.next(&error_output) => match event? {
                            Event::Finished(failure) => return Ok(failure),
                            Event::Draining => { exit_since.get_or_insert(Instant::now()); }
                            Event::Stats(stats) => {
                                let bytes = stats["bytes"].as_u64().expect("validated progress bytes");
                                if bytes > 0 && diagnostics.first_progress_us.is_none() {
                                    diagnostics.first_progress_us = Some(stream::micros(started.elapsed()));
                                }
                                let delta = bytes.saturating_sub(diagnostics.attempt_bytes);
                                diagnostics.attempt_bytes = diagnostics.attempt_bytes.max(bytes);
                                diagnostics.sent_bytes = diagnostics.sent_bytes.saturating_add(delta);
                                self.metrics.bytes_uploaded.fetch_add(delta, Ordering::Relaxed);
                                if packs && delta > 0 { self.upload_limiter.upload_progress(delta, false); }
                                if delta > 0 { last_progress = Instant::now(); }
                                let object_finalizing = stats.get("transferring").and_then(|v| v.as_array()).is_some_and(|transfers| transfers.iter().any(|transfer| {
                                    transfer.get("percentage").and_then(|v| v.as_f64()).is_some_and(|percent| percent >= 100.0)
                                        || transfer.get("size").and_then(|v| v.as_u64()).is_some_and(|size| size > 0 && transfer.get("bytes").and_then(|v| v.as_u64()).is_some_and(|bytes| bytes >= size))
                                }));
                                if bytes >= expected || object_finalizing {
                                    finalizing_since.get_or_insert(Instant::now());
                                } else {
                                    finalizing_since = None;
                                }
                            }
                            Event::Copied(key) => {
                                let key = key.as_str();
                                if let Some(upload) = objects.iter().find(|upload| upload.key.as_str() == key) {
                                    if completed.insert(key.to_owned()) {
                                        attempt_copied = attempt_copied.saturating_add(sizes[key]);
                                        let local = Instant::now();
                                        if let Some(observer) = observer { observer.completed(std::slice::from_ref(upload), ImmutableUploadCompletion::Uploaded)?; }
                                        release(upload, sizes[key])?;
                                        let elapsed = local.elapsed();
                                        diagnostics.observer_us += stream::micros(elapsed);
                                        last_progress = Instant::now();
                                        last_tick += elapsed;
                                        diagnostics.completed_objects = completed.len();
                                        if completed.len() == objects.len() { exit_since.get_or_insert(Instant::now()); }
                                    }
                                }
                            }
                            Event::Diagnostic(line) => {
                                error_output.push_str(&line);
                                error_output.push('\n');
                                if error_output.len() > 16 * 1024 {
                                    let mut boundary = error_output.len() - 16 * 1024;
                                    while !error_output.is_char_boundary(boundary) { boundary += 1; }
                                    error_output.drain(..boundary);
                                }
                            }
                        },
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
                            diagnostics.phase = if exit_since.is_some() {
                                diagnostics.process_exit_wait_us += elapsed; "waiting_exit"
                            } else if finalizing_since.is_some() {
                                diagnostics.finalization_wait_us += elapsed; "provider_finalizing"
                            } else if local_io {
                                diagnostics.local_io_wait_us += elapsed; "local_io_pressure"
                            } else {
                                diagnostics.transfer_wait_us += elapsed; "transferring"
                            }.into();
                            if local_io { last_progress = now; }
                            let reason = if exit_since.is_some_and(|time| time.elapsed() >= policy.exit) {
                                diagnostics.exit_restarts += 1; Some("upload process or stderr exit timeout")
                            } else if finalizing_since.is_some_and(|time| time.elapsed() >= policy.finalization) {
                                diagnostics.finalization_restarts += 1; Some("upload provider finalization timeout")
                            } else if finalizing_since.is_none() && exit_since.is_none() && last_progress.elapsed() >= policy.idle && !local_io {
                                diagnostics.idle_restarts += 1; Some("upload byte-progress idle timeout")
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
                            let reason = reason.or_else(|| if slow { diagnostics.slow_restarts += 1; Some("upload slower than healthy peers") } else { None });
                            let local = Instant::now();
                            if let Some(observer) = observer { observer.transfer_diagnostics(&diagnostics)?; }
                            let elapsed = local.elapsed();
                            diagnostics.observer_us += stream::micros(elapsed);
                            last_progress += elapsed; last_tick += elapsed;
                            if let Some(time) = finalizing_since.as_mut() { *time += elapsed; }
                            if let Some(time) = exit_since.as_mut() { *time += elapsed; }
                            if let Some(reason) = reason {
                                supervised_restart = true;
                                return Ok(Some(RcloneFailure { class: RemoteErrorClass::Retryable, message: reason.into() }));
                            }
                        }
                    }
                }
            }.await;
            if !matches!(&outcome, Ok(None)) {
                transport.stop().await?;
            }
            Self::finish_native_attempt(credential_attempt)?;
            if diagnostics.attempt_bytes < attempt_copied {
                let delta = attempt_copied - diagnostics.attempt_bytes;
                self.metrics
                    .bytes_uploaded
                    .fetch_add(delta, Ordering::Relaxed);
                diagnostics.sent_bytes += delta;
                if packs {
                    self.upload_limiter.upload_progress(delta, false);
                }
                diagnostics.attempt_bytes = attempt_copied;
            }
            let failure = outcome?;
            if let Some(failure) = failure {
                diagnostics.phase = "retrying".into();
                if let Some(observer) = observer {
                    observer.transfer_diagnostics(&diagnostics)?;
                }
                if !supervised_restart {
                    self.record_remote_error(failure.class);
                }
                if !failure.class.is_retryable() || attempt == self.tuning.max_attempts.max(1) {
                    return Err(failure.into_state_error());
                }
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
                observer.transfer_diagnostics(&diagnostics)?;
            }
            let elapsed = started.elapsed();
            let pressured = (policy.io_pressure)();
            self.upload_limiter.observe_local_pressure(pressured);
            if !pressured {
                let transfer = finalizing_since
                    .unwrap_or_else(Instant::now)
                    .saturating_duration_since(started)
                    .saturating_sub(Duration::from_micros(
                        diagnostics.observer_us.saturating_sub(observer_before),
                    ));
                // Reused objects, retries and observer stalls are not throughput.
                if packs
                    && attempt == 1
                    && attempt_copied == expected
                    && expected > 0
                    && diagnostics.attempt_bytes == expected
                    && diagnostics.local_io_wait_us == 0
                {
                    // One member finalizing does not imply the entire group
                    // has sent its payload. Use end-to-end confirmed time.
                    let confirmed = elapsed.saturating_sub(Duration::from_micros(
                        diagnostics.observer_us.saturating_sub(observer_before),
                    ));
                    crate::link::observe(
                        self.provider_kind,
                        true,
                        expected,
                        confirmed,
                        diagnostics
                            .first_progress_us
                            .map(|us| us.saturating_sub(250_000)),
                        initial_active.div_ceil(transfer_slots),
                    );
                }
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
                if !packs {
                    self.upload_limiter.record_success(
                        diagnostics.attempt_bytes / transfer_slots as u64,
                        transfer,
                    );
                }
            }
            return Ok(elapsed);
        }
        unreachable!("at least one upload attempt")
    }
}

#[cfg(all(test, unix))]
mod tests;
