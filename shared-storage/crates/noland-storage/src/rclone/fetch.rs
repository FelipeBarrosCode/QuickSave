// SPDX-License-Identifier: GPL-3.0-only
//! Source: No Land cc405b1b8cb5b40e6bc18337f446015ba2d02624,
//! rclone/fetch.rs. Native adaptations retain executable/credential lifetimes.
//! Exact small-object reads with bounded pipes and one retry owner.
use super::*;
use crate::fetch::{absent, validate_small_read, SmallReadBuffer};
use std::future::Future;
use std::time::Instant;

#[derive(Default)]
pub(super) struct MetadataReadCounters {
    read_calls: AtomicU64,
    attempts: AtomicU64,
    bytes_received: AtomicU64,
    process_wait_us: AtomicU64,
    local_buffer_us: AtomicU64,
    admission_wait_us: AtomicU64,
    retry_wait_us: AtomicU64,
}
impl MetadataReadCounters {
    pub(super) fn snapshot(&self) -> crate::MetadataReadMetrics {
        crate::MetadataReadMetrics {
            read_calls: self.read_calls.load(Ordering::Relaxed),
            attempts: self.attempts.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            process_wait_us: self.process_wait_us.load(Ordering::Relaxed),
            local_buffer_us: self.local_buffer_us.load(Ordering::Relaxed),
            admission_wait_us: self.admission_wait_us.load(Ordering::Relaxed),
            retry_wait_us: self.retry_wait_us.load(Ordering::Relaxed),
        }
    }
}
struct WaitTimer<'a> {
    counter: &'a AtomicU64,
    started: Instant,
}
impl Drop for WaitTimer<'_> {
    fn drop(&mut self) {
        self.counter
            .fetch_add(stream::micros(self.started.elapsed()), Ordering::Relaxed);
    }
}
async fn measured<T>(counter: &AtomicU64, future: impl Future<Output = T>) -> T {
    let _timer = WaitTimer {
        counter,
        started: Instant::now(),
    };
    future.await
}
struct ProcessTimer<'a> {
    metrics: &'a MetadataReadCounters,
    local_us: &'a AtomicU64,
    started: Instant,
}
impl Drop for ProcessTimer<'_> {
    fn drop(&mut self) {
        self.metrics.process_wait_us.fetch_add(
            stream::micros(self.started.elapsed())
                .saturating_sub(self.local_us.load(Ordering::Relaxed)),
            Ordering::Relaxed,
        );
    }
}
enum ReadFailure {
    Local(StateError),
    Remote(RemoteErrorClass),
}
struct ReadErrors {
    tail: Vec<u8>,
    signal: Option<RemoteErrorClass>,
}
fn priority(class: RemoteErrorClass) -> u8 {
    match class {
        RemoteErrorClass::Authentication => 4,
        RemoteErrorClass::ImmutableConflict => 3,
        RemoteErrorClass::RateLimited => 2,
        RemoteErrorClass::Retryable => 1,
        _ => 0,
    }
}
async fn read_errors(mut stderr: impl tokio::io::AsyncRead + Unpin) -> std::io::Result<ReadErrors> {
    let mut errors = ReadErrors {
        tail: Vec::new(),
        signal: None,
    };
    let mut buffer = [0; 4096];
    loop {
        let count = stderr.read(&mut buffer).await?;
        if count == 0 {
            return Ok(errors);
        }
        errors.tail.extend_from_slice(&buffer[..count]);
        let class = classify_remote_error(None, &String::from_utf8_lossy(&errors.tail));
        if priority(class) > errors.signal.map(priority).unwrap_or(0) {
            errors.signal = Some(class);
        }
        if errors.tail.len() > 16 * 1024 {
            errors.tail.drain(..errors.tail.len() - 16 * 1024);
        }
    }
}
async fn read_stdout(
    mut stdout: impl tokio::io::AsyncRead + Unpin,
    bound: usize,
    counters: &StorageCounters,
    local_us: &AtomicU64,
) -> Result<Vec<u8>> {
    let mut bytes = SmallReadBuffer::new(bound);
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = bytes.next_read_len(buffer.len());
        let count = stdout.read(&mut buffer[..count]).await?;
        if count == 0 {
            return Ok(bytes.finish());
        }
        counters
            .bytes_downloaded
            .fetch_add(count as u64, Ordering::Relaxed);
        counters
            .metadata_reads
            .bytes_received
            .fetch_add(count as u64, Ordering::Relaxed);
        let local = Instant::now();
        let result = bytes.push(&buffer[..count]);
        let elapsed = stream::micros(local.elapsed());
        local_us.fetch_add(elapsed, Ordering::Relaxed);
        counters
            .metadata_reads
            .local_buffer_us
            .fetch_add(elapsed, Ordering::Relaxed);
        result?;
    }
}

impl RcloneStorage {
    async fn small_read_attempt(
        &self,
        args: &[String],
        key: &RemoteKey,
        bound: usize,
    ) -> std::result::Result<Vec<u8>, ReadFailure> {
        let credential_attempt = self
            .begin_native_attempt()
            .await
            .map_err(ReadFailure::Local)?;
        let local_us = AtomicU64::new(0);
        let _timer = ProcessTimer {
            metrics: &self.metrics.metadata_reads,
            local_us: &local_us,
            started: Instant::now(),
        };
        self.metrics
            .metadata_reads
            .attempts
            .fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        if let Some(pool) = self.upload_pool() {
            let result = pool.read(self, key, bound).await;
            Self::finish_native_attempt(credential_attempt).map_err(ReadFailure::Local)?;
            let data = result.map_err(|e| ReadFailure::Remote(e.class))?;
            self.metrics
                .bytes_downloaded
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            self.metrics
                .metadata_reads
                .bytes_received
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            if data.len() > bound {
                return Err(ReadFailure::Local(crate::fetch::limit_exceeded()));
            }
            return Ok(data);
        }
        self.metrics
            .rclone_invocations
            .fetch_add(1, Ordering::Relaxed);
        let mut command = self
            .command(true)
            .map_err(|error| ReadFailure::Local(error.into()))?;
        command
            .args(&self.extra_args)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = ReapedChild(
            spawn_checked(&mut command, self.credential_handoff.as_deref()).map_err(|error| {
                ReadFailure::Remote(classify_remote_error(None, &error.to_string()))
            })?,
            credential_attempt
                .as_ref()
                .map(|attempt| attempt.config_handoff()),
        );
        let stdin = child.stdin.take().expect("piped metadata stdin");
        let stdout = child.stdout.take().expect("piped metadata stdout");
        let stderr = child.stderr.take().expect("piped metadata stderr");
        let input = send_exact_read_key(stdin, key);
        let result = tokio::time::timeout(self.control_timeout, async {
            let (bytes, (errors, status, input)) = tokio::try_join!(
                read_stdout(stdout, bound, &self.metrics, &local_us),
                async {
                    let (errors, status, input) =
                        tokio::join!(read_errors(stderr), child.wait(), input);
                    Ok::<_, StateError>((errors?, status?, input))
                },
            )?;
            Ok::<_, StateError>((bytes, errors, status, input))
        })
        .await;
        let (bytes, errors, status, input) = match result {
            Ok(Ok(result)) => result,
            failed => {
                kill_and_reap_for_retry(&mut child)
                    .await
                    .map_err(ReadFailure::Local)?;
                Self::finish_native_attempt(credential_attempt).map_err(ReadFailure::Local)?;
                return Err(match failed {
                    Ok(Err(StateError::Io(_))) | Err(_) => {
                        ReadFailure::Remote(RemoteErrorClass::Retryable)
                    }
                    Ok(Err(error)) => ReadFailure::Local(error),
                    Ok(Ok(_)) => unreachable!(),
                });
            }
        };
        Self::finish_native_attempt(credential_attempt).map_err(ReadFailure::Local)?;
        if status.success() {
            if input.is_err() {
                return Err(ReadFailure::Remote(RemoteErrorClass::Retryable));
            }
            return Ok(bytes);
        }
        let mut class = errors.signal.unwrap_or_else(|| {
            classify_remote_error(status.code(), &String::from_utf8_lossy(&errors.tail))
        });
        if status.code() == Some(9) && bytes.is_empty() && errors.tail.is_empty() && input.is_ok() {
            class = RemoteErrorClass::NotFound;
        }
        if class == RemoteErrorClass::NotFound && (!bytes.is_empty() || input.is_err()) {
            class = RemoteErrorClass::Permanent;
        }
        Err(ReadFailure::Remote(class))
    }

    pub(super) async fn read_small_bounded(&self, key: &RemoteKey, limit: u64) -> Result<Vec<u8>> {
        let bound = validate_small_read(key, limit)?;
        let args = self.command_builder.read_small_args(self.root_remote());
        forbid_rclone_sync(&args)?;
        if self
            .extra_args
            .iter()
            .chain(&args)
            .any(|arg| !noland_rclone_adapter::provider_arg_is_allowed(self.provider_kind, arg))
        {
            return Err(StateError::Invalid(
                "unsupported provider metadata option".into(),
            ));
        }
        let counters = &self.metrics.metadata_reads;
        counters.read_calls.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .remote_download_calls
            .fetch_add(1, Ordering::Relaxed);
        self.download_limiter
            .observe_local_pressure((self.stream_policy.io_pressure)());
        let _permit =
            measured(&counters.admission_wait_us, self.download_limiter.acquire()).await?;
        for attempt in 1..=self.tuning.max_attempts.max(1) {
            measured(&counters.retry_wait_us, self.retry_gate.wait_for_turn()).await;
            match self.small_read_attempt(&args, key, bound).await {
                Ok(bytes) => {
                    self.download_limiter
                        .observe_local_pressure((self.stream_policy.io_pressure)());
                    return Ok(bytes);
                }
                Err(ReadFailure::Local(error)) => return Err(error),
                Err(ReadFailure::Remote(class)) => {
                    self.record_remote_error(class);
                    if class.is_retryable() && attempt < self.tuning.max_attempts.max(1) {
                        measured(
                            &counters.retry_wait_us,
                            self.retry_gate.wait_for_retry(attempt, class),
                        )
                        .await;
                        continue;
                    }
                    if class == RemoteErrorClass::NotFound {
                        return Err(absent());
                    }
                    return Err(StateError::Storage(format!(
                        "rclone metadata read failed ({class:?}); provider diagnostics withheld"
                    )));
                }
            }
        }
        unreachable!("metadata reads always make at least one attempt")
    }
}

#[cfg(all(test, unix))]
mod tests;
