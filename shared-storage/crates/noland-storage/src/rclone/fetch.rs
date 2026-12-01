//! Exact reads with bounded pipes: retryable metadata reads and single-attempt
//! pack verification. Never expose private provider output.

use super::*;
use crate::fetch::{absent, validate_small_read, SmallReadBuffer};
use noland_snapshot::{open_regular_nofollow, same_file_identity, SourceMetadata};
use noland_state_core::constants::PACK_MAX;
use std::borrow::Cow;
use std::future::Future;
use std::time::Instant;
use tokio::io::AsyncWriteExt;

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

/// Scan *all* stderr while retaining only a bounded tail. An early auth/network
/// failure must not disappear behind a long suffix containing "not found".
#[derive(Default)]
struct ReadErrors {
    tail: Vec<u8>,
    signal: Option<RemoteErrorClass>,
    truncated: bool,
}

impl ReadErrors {
    fn classify_failure(
        &self,
        exit_code: Option<i32>,
        stdout_empty: bool,
        input_delivered: bool,
    ) -> RemoteErrorClass {
        let mut class = self.signal.unwrap_or_else(|| {
            classify_remote_error(exit_code, &String::from_utf8_lossy(&self.tail))
        });
        // --files-from skips missing objects. Only this exact command treats
        // --error-on-no-transfer (9) as absence; even an empty file exits 0.
        if exit_code == Some(9)
            && class == RemoteErrorClass::Permanent
            && stdout_empty
            && input_delivered
            && !self.truncated
            && (self.tail.is_empty()
                || self.tail.strip_suffix(b"\n").is_some_and(|records| {
                    records.split(|byte| *byte == b'\n').all(benign_log_record)
                }))
        {
            class = RemoteErrorClass::NotFound;
        }
        if class == RemoteErrorClass::NotFound && (!stdout_empty || !input_delivered) {
            // Never turn partial output or an undelivered exact key into absence.
            class = RemoteErrorClass::Permanent;
        }
        class
    }
}

fn benign_log_record(line: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Stats {
        errors: u64,
        #[serde(default)]
        fatal_error: bool,
        #[serde(default)]
        retry_error: bool,
    }

    #[derive(serde::Deserialize)]
    struct LogRecord<'a> {
        level: &'a str,
        time: &'a str,
        #[serde(borrow)]
        msg: Cow<'a, str>,
        stats: Option<Stats>,
    }

    // rclone may include fields such as source and object. Only complete
    // UTF-8 JSON objects are eligible, not arrays or unstructured stderr.
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    if !line.starts_with('{') {
        return false;
    }
    let Ok(record) = serde_json::from_str::<LogRecord<'_>>(line) else {
        return false;
    };
    if !matches!(record.level, "debug" | "info" | "notice")
        || chrono::DateTime::parse_from_rfc3339(record.time).is_err()
        || record.msg.trim().is_empty()
        || priority(classify_remote_error(None, &record.msg)) != 0
        || record
            .stats
            .is_some_and(|stats| stats.errors != 0 || stats.fatal_error || stats.retry_error)
    {
        return false;
    }
    // Also reject ambiguous failure notices that need not be tagged as errors.
    let message = record.msg.to_ascii_lowercase();
    !message.trim_start().starts_with("failed to ")
        && !(message.contains("config file") && message.contains("not found"))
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
    const MAX_TAIL: usize = 16 * 1024;
    let mut errors = ReadErrors::default();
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
        if errors.tail.len() > MAX_TAIL {
            errors.truncated = true;
            errors.tail.drain(..errors.tail.len() - MAX_TAIL);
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

async fn hash_pack(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    expected_size: u64,
    mut account: impl FnMut(u64),
) -> Result<(u64, blake3::Hash)> {
    let mut hasher = blake3::Hasher::new();
    let mut size = 0;
    let mut buffer = [0; 16 * 1024];
    loop {
        // Read at most one probe byte past the expected size, including at PACK_MAX.
        let limit = (expected_size - size + 1).min(buffer.len() as u64) as usize;
        let count = reader.read(&mut buffer[..limit]).await?;
        if count == 0 {
            return Ok((size, hasher.finalize()));
        }
        size += count as u64;
        account(count as u64);
        if size > expected_size {
            return Err(StateError::Integrity(
                "pack verification input exceeds expected size".into(),
            ));
        }
        hasher.update(&buffer[..count]);
    }
}

async fn confirm_local_pack(
    path: &Path,
    expected_size: u64,
    remote_hash: blake3::Hash,
) -> Result<()> {
    let file = open_regular_nofollow(path)?;
    let before = SourceMetadata::from_file(&file)?;
    if before.len() != expected_size {
        return Err(StateError::Integrity(
            "local sealed pack has unexpected size".into(),
        ));
    }
    let mut file = tokio::fs::File::from_std(file);
    let (size, local_hash) = hash_pack(&mut file, expected_size, |_| {}).await?;
    let after = SourceMetadata::from_file(&file.into_std().await)?;
    if size != expected_size || !same_file_identity(&before, &after) {
        return Err(StateError::Integrity(
            "local sealed pack changed during verification".into(),
        ));
    }
    if local_hash != remote_hash {
        return Err(StateError::Integrity(
            "remote pack does not match local sealed ciphertext".into(),
        ));
    }
    Ok(())
}

struct ExactRead<T> {
    output: T,
    errors: ReadErrors,
    exit_code: Option<i32>,
    input_delivered: bool,
}

impl<T> ExactRead<T> {
    fn into_output(self, is_empty: impl FnOnce(&T) -> bool) -> std::result::Result<T, ReadFailure> {
        if self.exit_code == Some(0) {
            if !self.input_delivered {
                return Err(ReadFailure::Remote(RemoteErrorClass::Retryable));
            }
            return Ok(self.output);
        }
        Err(ReadFailure::Remote(self.errors.classify_failure(
            self.exit_code,
            is_empty(&self.output),
            self.input_delivered,
        )))
    }
}

impl ExactRead<(u64, blake3::Hash)> {
    fn pack_hash(
        self,
        expected_size: u64,
    ) -> std::result::Result<Option<blake3::Hash>, ReadFailure> {
        if self.exit_code == Some(0) {
            if let Some(class) = self.errors.signal {
                return Err(ReadFailure::Remote(class));
            }
        }
        // A truncated diagnostic could hide a non-object failure behind exit 3 or 4.
        let complete_diagnostics = !self.errors.truncated;
        match self.into_output(|(size, _)| *size == 0) {
            Ok((size, hash)) if size == expected_size => Ok(Some(hash)),
            Ok(_) => Err(ReadFailure::Local(StateError::Integrity(
                "remote pack has unexpected size".into(),
            ))),
            Err(ReadFailure::Remote(RemoteErrorClass::NotFound)) if complete_diagnostics => {
                Ok(None)
            }
            Err(ReadFailure::Remote(RemoteErrorClass::NotFound)) => {
                Err(ReadFailure::Remote(RemoteErrorClass::Permanent))
            }
            Err(error) => Err(error),
        }
    }
}

impl RcloneStorage {
    async fn exact_read_attempt<T, F>(
        &self,
        args: &[String],
        key: &RemoteKey,
        metadata_local_us: Option<&AtomicU64>,
        read: impl FnOnce(tokio::process::ChildStdout) -> F,
    ) -> std::result::Result<ExactRead<T>, ReadFailure>
    where
        F: Future<Output = Result<T>>,
    {
        let credential_attempt = self
            .begin_native_attempt()
            .await
            .map_err(ReadFailure::Local)?;
        let _timer = metadata_local_us.map(|local_us| ProcessTimer {
            metrics: &self.metrics.metadata_reads,
            local_us,
            started: Instant::now(),
        });
        self.metrics
            .rclone_invocations
            .fetch_add(1, Ordering::Relaxed);
        if metadata_local_us.is_some() {
            self.metrics
                .metadata_reads
                .attempts
                .fetch_add(1, Ordering::Relaxed);
        }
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
            command.spawn().map_err(|error| {
                ReadFailure::Remote(classify_remote_error(None, &error.to_string()))
            })?,
            credential_attempt
                .as_ref()
                .map(|attempt| attempt.config_handoff()),
        );
        let mut stdin = child.stdin.take().expect("piped exact-read stdin");
        let stdout = child.stdout.take().expect("piped exact-read stdout");
        let stderr = child.stderr.take().expect("piped exact-read stderr");
        let input = async move {
            stdin.write_all(key.as_str().as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.shutdown().await?;
            drop(stdin); // files-from must see EOF before rclone opens the object
            Ok::<_, std::io::Error>(())
        };
        let result = tokio::time::timeout(self.control_timeout, async {
            // A limit violation aborts immediately, not after draining an
            // unbounded stdout or waiting for the child to finish producing it.
            let (output, (errors, status, input)) = tokio::try_join!(read(stdout), async {
                let (errors, status, input) =
                    tokio::join!(read_errors(stderr), child.wait(), input);
                Ok::<_, StateError>((errors?, status?, input))
            })?;
            Ok::<_, StateError>(ExactRead {
                output,
                errors,
                exit_code: status.code(),
                input_delivered: input.is_ok(),
            })
        })
        .await;
        let read = match result {
            Ok(Ok(result)) => result,
            failed => {
                // No retry may overlap a still-live child using this session.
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
        Ok(read)
    }

    async fn small_read_attempt(
        &self,
        args: &[String],
        key: &RemoteKey,
        bound: usize,
    ) -> std::result::Result<Vec<u8>, ReadFailure> {
        let local_us = AtomicU64::new(0);
        self.exact_read_attempt(args, key, Some(&local_us), |stdout| {
            read_stdout(stdout, bound, &self.metrics, &local_us)
        })
        .await?
        .into_output(Vec::is_empty)
    }

    fn exact_read_args(&self, unsupported: &'static str) -> Result<Vec<String>> {
        let args = self.command_builder.read_small_args(self.root_remote());
        forbid_rclone_sync(&args)?;
        if self
            .extra_args
            .iter()
            .chain(&args)
            .any(|arg| !noland_rclone_adapter::provider_arg_is_allowed(self.provider_kind, arg))
        {
            return Err(StateError::Invalid(unsupported.into()));
        }
        Ok(args)
    }

    /// Read back a frozen pack once, only after an ambiguous Drive finalization.
    /// Absence permits the caller to consider retrying; any inconclusive read fails closed.
    pub(super) async fn verify_pack_after_ambiguous_upload(
        &self,
        upload: &ImmutableUpload,
        expected_size: u64,
    ) -> Result<bool> {
        if !(1..=PACK_MAX).contains(&expected_size) {
            return Err(StateError::Invalid(
                "pack verification size is outside the format bound".into(),
            ));
        }
        // Reuse the literal-key validation, not the metadata size limit.
        validate_small_read(&upload.key, 0)
            .map_err(|_| StateError::UnsafePath("noncanonical pack verification key".into()))?;
        let args = self.exact_read_args("unsupported provider pack verification option")?;
        self.download_limiter
            .observe_local_pressure((self.stream_policy.io_pressure)());
        let _permit = self.download_limiter.acquire().await?;
        self.retry_gate.wait_for_turn().await;
        self.metrics
            .remote_download_calls
            .fetch_add(1, Ordering::Relaxed);
        let outcome = self
            .exact_read_attempt(&args, &upload.key, None, |stdout| {
                hash_pack(stdout, expected_size, |count| {
                    self.metrics
                        .bytes_downloaded
                        .fetch_add(count, Ordering::Relaxed);
                })
            })
            .await
            .and_then(|read| read.pack_hash(expected_size));
        match outcome {
            Ok(None) => Ok(false),
            Ok(Some(hash)) => {
                confirm_local_pack(&upload.local, expected_size, hash).await?;
                Ok(true)
            }
            Err(ReadFailure::Local(error)) => Err(error),
            Err(ReadFailure::Remote(class)) => {
                self.record_remote_error(class);
                Err(StateError::Storage(format!(
                    "rclone pack verification failed ({class:?}); provider diagnostics withheld"
                )))
            }
        }
    }

    pub(super) async fn read_small_bounded(&self, key: &RemoteKey, limit: u64) -> Result<Vec<u8>> {
        let bound = validate_small_read(key, limit)?;
        let args = self.exact_read_args("unsupported provider metadata option")?;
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
                    // Control traffic does not train pack throughput/admission.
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
                    // Never expose backend stderr (tokens, signed URLs, config).
                    return Err(StateError::Storage(format!(
                        "rclone metadata read failed ({class:?}); provider diagnostics withheld"
                    )));
                }
            }
        }
        unreachable!("metadata reads always make at least one attempt")
    }
}

#[cfg(test)]
mod exact_read_classification {
    use super::*;
    use RemoteErrorClass::*;

    const INFO: &str = r#"{"time":"2026-01-01T00:00:00.123Z","level":"info","msg":"No files transferred","source":"cmd/cmd.go:298"}"#;
    const DEBUG: &str = r#"{"time":"2026-01-01T00:00:00-04:00","level":"debug","msg":"Using config file from \"fixture.conf\""}"#;
    const NOTICE: &str = r#"{"time":"2026-01-01T00:00:00Z","level":"notice","msg":"No matching objects","object":"fixture","objectType":"string"}"#;

    #[tokio::test]
    async fn exit_nine_requires_benign_logs_empty_stdout_and_delivered_input() {
        for stderr in [String::new(), format!("{INFO}\n{DEBUG}\r\n{NOTICE}\n")] {
            let errors = read_errors(stderr.as_bytes()).await.unwrap();
            assert_eq!(errors.classify_failure(Some(9), true, true), NotFound);
            assert_eq!(errors.classify_failure(Some(9), false, true), Permanent);
            assert_eq!(errors.classify_failure(Some(9), true, false), Permanent);
            assert_eq!(errors.classify_failure(Some(1), true, true), Permanent);
        }
    }

    #[tokio::test]
    async fn exit_nine_rejects_unrecognized_or_failure_diagnostics() {
        for stderr in [
            INFO.replace("\"info\"", "\"warning\"") + "\n",
            INFO.replace("\"info\"", "\"error\"") + "\n",
            INFO.replace("\"info\"", "\"unknown\"") + "\n",
            INFO.replace("No files transferred", "Failed to open backend") + "\n",
            NOTICE.replace(
                "No matching objects",
                "Config file not found - using defaults",
            ) + "\n",
            INFO.replace("No files transferred", r"\u0066orbidden") + "\n",
            format!("raw notice\n{INFO}\n"),
            format!("{{\"level\":\"notice\"}}\n{INFO}\n"),
            "[\"info\",\"2026-01-01T00:00:00Z\",\"No files transferred\",null]\n".into(),
            INFO.replace("2026-01-01T00:00:00.123Z", "invalid time") + "\n",
            format!("{INFO}\n{{\"level\":\n"),
            format!(
                "{},\"stats\":{{\"errors\":1}}}}\n",
                INFO.trim_end_matches('}')
            ),
            format!(
                "{},\"stats\":{{\"errors\":0,\"retryError\":true}}}}\n",
                INFO.trim_end_matches('}')
            ),
            format!("{INFO}\n\n"),
            INFO.to_owned(), // a cut-off final record does not establish absence
            format!("{INFO}\n").repeat(1000), // its beginning no longer fits in the tail
        ] {
            let errors = read_errors(stderr.as_bytes()).await.unwrap();
            assert_eq!(errors.classify_failure(Some(9), true, true), Permanent);
        }
        let errors = read_errors(&b"\xff\n"[..]).await.unwrap();
        assert_eq!(errors.classify_failure(Some(9), true, true), Permanent);
    }

    #[tokio::test]
    async fn early_authentication_and_network_signals_survive_the_bounded_tail() {
        for (message, class) in [
            ("403 Forbidden", Authentication),
            ("connection reset", Retryable),
            ("status code: 429", RateLimited),
        ] {
            let stderr = format!(
                "{}\n{}",
                NOTICE.replace("No matching objects", message),
                format!("{INFO}\n").repeat(1000)
            );
            let errors = read_errors(stderr.as_bytes()).await.unwrap();
            assert!(errors.truncated);
            assert_eq!(errors.classify_failure(Some(9), true, true), class);
            assert_eq!(errors.classify_failure(Some(4), true, true), class);
        }
    }
}

#[cfg(test)]
mod pack_verification {
    use super::*;

    #[tokio::test]
    async fn streamed_hash_matches_only_the_exact_local_ciphertext() {
        let mut stage = StagingTree::new("pack-verification").unwrap();
        let key = RemoteKey::new("packs/test.pack");
        let bytes = [0, 255, 1, 42].repeat(10_000);
        stage.write(&key, &bytes).unwrap();
        let local = stage.path_for(&key).unwrap();
        let expected_size = bytes.len() as u64;
        let mut received = 0;
        let (size, hash) = hash_pack(bytes.as_slice(), expected_size, |count| received += count)
            .await
            .unwrap();
        assert_eq!(size, expected_size);
        assert_eq!(received, expected_size);
        assert_eq!(hash, blake3::hash(&bytes));
        let read = ExactRead {
            output: (size, hash),
            errors: ReadErrors::default(),
            exit_code: Some(0),
            input_delivered: true,
        };
        assert!(matches!(read.pack_hash(expected_size), Ok(Some(actual)) if actual == hash));
        confirm_local_pack(&local, expected_size, hash)
            .await
            .unwrap();

        let mut other = bytes;
        other[0] ^= 1;
        assert!(matches!(
            confirm_local_pack(&local, expected_size, blake3::hash(&other)).await,
            Err(StateError::Integrity(_))
        ));
        assert!(matches!(
            confirm_local_pack(&local, expected_size + 1, hash).await,
            Err(StateError::Integrity(_))
        ));
    }

    #[tokio::test]
    async fn oversize_stream_reads_at_most_one_probe_byte() {
        let mut received = 0;
        assert!(matches!(
            hash_pack(&b"abcdef"[..], 3, |count| received += count).await,
            Err(StateError::Integrity(_))
        ));
        assert_eq!(received, 4);
    }

    #[tokio::test]
    async fn absence_requires_an_authoritative_exit_with_no_payload() {
        for (exit_code, bytes, input_delivered, stderr, absent) in [
            (9, &b""[..], true, "", true),
            (4, &b""[..], true, "object not found", true),
            (0, &b""[..], true, "", false),
            (0, &b"a"[..], true, "", false),
            (9, &b""[..], false, "", false),
            (9, &b"a"[..], true, "", false),
            (4, &b""[..], true, "403 Forbidden", false),
            (5, &b""[..], true, "connection reset", false),
            (0, &b"ab"[..], true, "403 Forbidden", false),
        ] {
            let read = ExactRead {
                output: hash_pack(bytes, 2, |_| {}).await.unwrap(),
                errors: read_errors(stderr.as_bytes()).await.unwrap(),
                exit_code: Some(exit_code),
                input_delivered,
            };
            if absent {
                assert!(matches!(read.pack_hash(2), Ok(None)));
            } else {
                assert!(read.pack_hash(2).is_err());
            }
        }
        let read = ExactRead {
            output: (0, blake3::hash(b"")),
            errors: ReadErrors {
                truncated: true,
                ..Default::default()
            },
            exit_code: Some(4),
            input_delivered: true,
        };
        assert!(read.pack_hash(2).is_err());
    }

    #[tokio::test]
    async fn invalid_bounds_and_nonliteral_keys_are_rejected_without_a_process() {
        let storage = RcloneStorage::new("unused", "unused");
        let mut upload = ImmutableUpload::new("unused", RemoteKey::new("packs/test.pack"));
        for size in [0, PACK_MAX + 1] {
            assert!(matches!(
                storage
                    .verify_pack_after_ambiguous_upload(&upload, size)
                    .await,
                Err(StateError::Invalid(_))
            ));
        }
        upload.key = RemoteKey::new("packs/test.pack\npacks/other.pack");
        assert!(matches!(
            storage
                .verify_pack_after_ambiguous_upload(&upload, PACK_MAX)
                .await,
            Err(StateError::UnsafePath(_))
        ));
        assert_eq!(storage.operation_metrics().rclone_invocations, 0);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;

    struct Fixture {
        root: PathBuf,
        storage: RcloneStorage,
    }

    impl Fixture {
        fn new(body: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("noland-small-process-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let script = root.join("fixture");
            std::fs::write(&script, format!(
                "set -eu\nprintf '%s\\n' \"$$\" >> {pids:?}\nprintf '%s\\n' \"$@\" > {args:?}\nIFS= read -r key\nif IFS= read -r extra; then exit 77; fi\nprintf '%s' \"$key\" > {key:?}\n{body}\n",
                pids = root.join("pids"), args = root.join("args"), key = root.join("key"),
            )).unwrap();
            let mut storage = RcloneStorage::new("fixture", "approved-root").with_transfer_tuning(
                TransferTuning {
                    max_attempts: 2,
                    initial_backoff_ms: 1,
                    max_backoff_ms: 1,
                    rate_limit_cooldown_ms: 1,
                    ..Default::default()
                },
            );
            storage.control_executable = Some(script);
            storage.control_timeout = Duration::from_secs(2);
            storage.stream_policy.io_pressure = || false;
            Self { root, storage }
        }

        fn assert_reaped(&self, count: usize) {
            let pids = std::fs::read_to_string(self.root.join("pids")).unwrap();
            assert_eq!(pids.lines().count(), count);
            for pid in pids.lines() {
                let status = std::process::Command::new("kill")
                    .args(["-0", pid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap();
                assert!(
                    !status.success(),
                    "metadata child {pid} is still live or unreaped"
                );
            }
            assert_eq!(self.storage.download_limiter.active(), 0);
            assert_eq!(self.storage.download_limiter.queued(), 0);
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[tokio::test]
    async fn pack_verification_is_single_read_and_absence_needs_no_local_file() {
        for (body, expected, received) in [
            ("printf abc", Some(true), 3),
            ("exit 9", Some(false), 0),
            ("echo 'connection reset' >&2; exit 5", None, 0),
        ] {
            let fixture = Fixture::new(body);
            let upload = ImmutableUpload::new(
                fixture.root.join("local.pack"),
                RemoteKey::new("packs/literal[?];key.pack"),
            );
            if expected == Some(true) {
                std::fs::write(&upload.local, b"abc").unwrap();
            }
            let result = fixture
                .storage
                .verify_pack_after_ambiguous_upload(&upload, 3)
                .await;
            match expected {
                Some(value) => assert_eq!(result.unwrap(), value),
                None => assert!(matches!(result, Err(StateError::Storage(_)))),
            }
            assert_eq!(
                std::fs::read_to_string(fixture.root.join("key")).unwrap(),
                upload.key.as_str()
            );
            let operations = fixture.storage.operation_metrics();
            assert_eq!(operations.remote_download_calls, 1);
            assert_eq!(operations.bytes_downloaded, received);
            assert_eq!(operations.remote_upload_calls, 0);
            assert_eq!(fixture.storage.metadata_read_metrics(), Default::default());
            fixture.assert_reaped(1);
        }
    }

    #[tokio::test]
    async fn direct_read_is_binary_exact_single_process_and_has_no_stat_or_temp_download() {
        let fixture = Fixture::new("printf '\\000\\377abc'");
        let key = RemoteKey::new("catalog/ literal[?];key");
        assert_eq!(
            fixture.storage.read_small(&key, 5).await.unwrap(),
            b"\0\xffabc"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("key")).unwrap(),
            key.as_str()
        );
        let args = std::fs::read_to_string(fixture.root.join("args")).unwrap();
        assert!(args.starts_with("cat\n--files-from-raw\n-\n"));
        assert!(args.contains("--error-on-no-transfer\n"));
        assert!(args.contains("--use-json-log\n"));
        assert!(args.ends_with("fixture:approved-root\n"));
        let operations = fixture.storage.operation_metrics();
        assert_eq!(
            (
                operations.rclone_invocations,
                operations.remote_stat_calls,
                operations.remote_download_calls
            ),
            (1, 0, 1)
        );
        assert_eq!(operations.bytes_downloaded, 5);
        let metadata = fixture.storage.metadata_read_metrics();
        assert_eq!(
            (
                metadata.read_calls,
                metadata.attempts,
                metadata.bytes_received
            ),
            (1, 1, 5)
        );
        assert!(metadata.process_wait_us > 0);
        fixture.assert_reaped(1);
    }

    #[tokio::test]
    async fn oversize_reads_stop_at_one_probe_byte_and_do_not_retry_or_train_network_limits() {
        for limit in [0, 5] {
            let fixture = Fixture::new("printf abcdef; exec sleep 30");
            assert!(matches!(
                fixture
                    .storage
                    .read_small(&RemoteKey::new("catalog/test"), limit)
                    .await,
                Err(StateError::Integrity(_))
            ));
            assert_eq!(
                fixture.storage.metadata_read_metrics().bytes_received,
                limit + 1
            );
            assert_eq!(fixture.storage.metadata_read_metrics().attempts, 1);
            assert_eq!(fixture.storage.download_limiter.current(), 4);
            fixture.assert_reaped(1);
        }
    }

    #[tokio::test]
    async fn authoritative_notfound_is_distinct_from_empty_objects_auth_and_partial_failures() {
        for body in ["exit 9", "echo 'object not found' >&2; exit 4", "exit 3"] {
            let fixture = Fixture::new(body);
            assert!(matches!(
                fixture
                    .storage
                    .read_small(&RemoteKey::new("catalog/test"), 16)
                    .await,
                Err(StateError::NotFound(_))
            ));
            fixture.assert_reaped(1);
        }
        let empty = Fixture::new("exit 0");
        assert!(empty
            .storage
            .read_small(&RemoteKey::new("catalog/test"), 0)
            .await
            .unwrap()
            .is_empty());
        empty.assert_reaped(1);
        for body in [
            "echo 'object not found: 403 Forbidden signed-url=secret' >&2; exit 4",
            "echo 'permission denied token=secret' >&2; exit 9",
            "echo 'config file not found secret' >&2; exit 1",
            "printf abc; echo 'object not found secret' >&2; exit 4",
        ] {
            let fixture = Fixture::new(body);
            let error = fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), 16)
                .await
                .unwrap_err();
            assert!(matches!(error, StateError::Storage(_)));
            assert!(!error.to_string().contains("secret"));
            fixture.assert_reaped(1);
        }
    }

    #[tokio::test]
    async fn early_auth_signals_survive_bounded_stderr_tail_and_never_leak_credentials() {
        let fixture = Fixture::new(
            "printf '403 Forbidden access_token=do-not-leak\\n' >&2\nn=0\nwhile [ \"$n\" -lt 3000 ]; do printf 'object not found padded diagnostic line....................\\n' >&2; n=$((n + 1)); done\nexit 4"
        );
        let error = fixture
            .storage
            .read_small(&RemoteKey::new("catalog/test"), 16)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Authentication"));
        assert!(!error.to_string().contains("do-not-leak"));
        fixture.assert_reaped(1);
    }

    #[tokio::test]
    async fn an_undelivered_exact_key_is_never_an_authoritative_absence() {
        let fixture = Fixture::new("exit 0");
        let script = fixture.storage.control_executable.as_ref().unwrap();
        std::fs::write(
            script,
            format!(
                "printf '%s\\n' \"$$\" >> {:?}\nexit 9\n",
                fixture.root.join("pids"),
            ),
        )
        .unwrap();
        // Larger than the pipe capacity, so early exit cannot accept the whole
        // request. No raw command/key contents may escape in the error.
        let key = RemoteKey::new(format!("catalog/{}", "x".repeat(1024 * 1024)));
        assert!(matches!(
            fixture.storage.read_small(&key, 0).await,
            Err(StateError::Storage(_))
        ));
        fixture.assert_reaped(1);
    }

    #[tokio::test]
    async fn retry_discards_partial_output_and_accounts_all_received_bytes() {
        let mut fixture = Fixture::new("exit 0");
        let body = format!(
            "if [ ! -f {once:?} ]; then\n : > {once:?}\n printf '%s' \"$$\" > {first:?}\n printf abc\n echo '429 rate limit token=secret' >&2\n exit 5\nfi\nif kill -0 \"$(cat {first:?})\" 2>/dev/null; then exit 77; fi\nprintf defghi",
            once=fixture.root.join("once"), first=fixture.root.join("first"),
        );
        // Preserve the standard fixture's exact-key/EOF checks.
        let script = fixture.storage.control_executable.as_ref().unwrap();
        let original = std::fs::read_to_string(script).unwrap();
        std::fs::write(
            script,
            original.strip_suffix("exit 0\n").unwrap().to_owned() + &body,
        )
        .unwrap();
        let before = fixture.storage.metadata_read_metrics();
        assert_eq!(
            fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), 6)
                .await
                .unwrap(),
            b"defghi"
        );
        let metrics = fixture
            .storage
            .metadata_read_metrics()
            .saturating_sub(before);
        assert_eq!(
            (metrics.read_calls, metrics.attempts, metrics.bytes_received),
            (1, 2, 9)
        );
        assert!(metrics.retry_wait_us > 0);
        assert_eq!(fixture.storage.operation_metrics().bytes_downloaded, 9);
        assert_eq!(
            fixture.storage.download_limiter.current(),
            2,
            "real rate limits still reduce shared admission"
        );
        fixture.assert_reaped(2);
        // Invalid bounds fail before admission or process launch.
        assert!(matches!(
            fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), u64::MAX)
                .await,
            Err(StateError::Invalid(_))
        ));
        assert_eq!(fixture.storage.metadata_read_metrics().attempts, 2);
        fixture.storage.extra_args.push("--drive-chunk-size".into());
        assert!(matches!(
            fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), 16)
                .await,
            Err(StateError::Invalid(_))
        ));
        fixture.assert_reaped(2);
    }

    #[tokio::test]
    async fn read_timeout_kills_and_reaps_before_replaying_with_a_fresh_buffer() {
        let fixture = Fixture::new("exit 0");
        let body = format!(
            "if [ ! -f {once:?} ]; then\n : > {once:?}\n printf '%s' \"$$\" > {first:?}\n printf abc\n exec sleep 30\nfi\nif kill -0 \"$(cat {first:?})\" 2>/dev/null; then exit 77; fi\nprintf defghi",
            once=fixture.root.join("once"), first=fixture.root.join("first"),
        );
        let script = fixture.storage.control_executable.as_ref().unwrap();
        let original = std::fs::read_to_string(script).unwrap();
        std::fs::write(
            script,
            original.strip_suffix("exit 0\n").unwrap().to_owned() + &body,
        )
        .unwrap();
        assert_eq!(
            fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), 6)
                .await
                .unwrap(),
            b"defghi"
        );
        assert_eq!(fixture.storage.metadata_read_metrics().bytes_received, 9);
        fixture.assert_reaped(2);
    }

    #[tokio::test]
    async fn cancellation_reaps_the_active_child_and_releases_admission() {
        let mut fixture = Fixture::new("printf abc; exec sleep 30");
        fixture.storage.control_timeout = Duration::from_secs(30);
        assert!(tokio::time::timeout(
            Duration::from_secs(2),
            fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), 16),
        )
        .await
        .is_err());
        assert_eq!(fixture.storage.metadata_read_metrics().bytes_received, 3);
        assert!(fixture.storage.metadata_read_metrics().process_wait_us > 0);
        fixture.assert_reaped(1);
    }

    #[tokio::test]
    async fn metadata_uses_one_shared_slot_and_cancelled_queued_reads_never_spawn() {
        let fixture = Fixture::new("printf abc");
        let busy = fixture
            .storage
            .download_limiter
            .acquire_slots(3)
            .await
            .unwrap();
        assert_eq!(
            fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), 3)
                .await
                .unwrap(),
            b"abc"
        );
        assert_eq!(fixture.storage.download_limiter.active(), 3);
        drop(busy);
        let all = fixture
            .storage
            .download_limiter
            .acquire_slots(4)
            .await
            .unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            fixture
                .storage
                .read_small(&RemoteKey::new("catalog/test"), 3),
        )
        .await
        .is_err());
        assert_eq!(fixture.storage.metadata_read_metrics().attempts, 1);
        assert_eq!(fixture.storage.download_limiter.active(), 4);
        assert_eq!(fixture.storage.download_limiter.queued(), 0);
        drop(all);
        fixture.assert_reaped(1);
    }

    #[test]
    fn exact_metadata_command_is_provider_neutral_including_s3_compatible_fallbacks() {
        for provider in [
            ProviderKind::Local,
            ProviderKind::GoogleDrive,
            ProviderKind::MicrosoftOneDrive,
            ProviderKind::AmazonS3,
            ProviderKind::GenericS3,
            ProviderKind::CloudflareR2,
            ProviderKind::Wasabi,
            ProviderKind::DigitalOceanSpaces,
            ProviderKind::Sftp,
            ProviderKind::Webdav,
            ProviderKind::BackblazeB2,
        ] {
            let builder = RcloneCommandBuilder::new(
                provider,
                provider.backend_type(),
                TransferProfile::for_provider(provider, provider.backend_type()).unwrap(),
            )
            .unwrap();
            let args = builder.read_small_args("fixture:root".into());
            assert_eq!(args[0], "cat");
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--files-from-raw", "-"]));
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--low-level-retries", "1"]));
            assert!(args
                .iter()
                .all(|arg| noland_rclone_adapter::provider_arg_is_allowed(provider, arg)));
            assert!(!args
                .iter()
                .any(|arg| arg == "sync" || arg == "--head" || arg == "--count"));
            if provider != ProviderKind::GoogleDrive {
                assert!(!args.iter().any(|arg| arg.starts_with("--drive-")));
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires rclone on PATH; fresh local fixture only, no cloud credentials"]
    async fn real_rclone_exact_metadata_handles_absence_empty_directory_and_literal_names() {
        let root = std::env::temp_dir().join(format!("noland-small-real-{}", uuid::Uuid::new_v4()));
        let remote = root.join("cloud");
        std::fs::create_dir_all(remote.join("catalog/dir")).unwrap();
        let config = root.join("local.conf");
        std::fs::write(&config, "[fixture]\ntype = local\n").unwrap();
        let mut storage = RcloneStorage::new("fixture", remote.to_string_lossy());
        storage.extra_args = vec!["--config".into(), config.to_string_lossy().into()];
        for (name, bytes) in [
            ("literal[?];key", b"abc".as_slice()),
            ("empty", b"".as_slice()),
            ("dir/child", b"do not concatenate".as_slice()),
        ] {
            std::fs::write(remote.join("catalog").join(name), bytes).unwrap();
        }
        assert_eq!(
            storage
                .read_small(&RemoteKey::new("catalog/literal[?];key"), 3)
                .await
                .unwrap(),
            b"abc"
        );
        assert!(storage
            .read_small(&RemoteKey::new("catalog/empty"), 0)
            .await
            .unwrap()
            .is_empty());
        assert!(matches!(
            storage
                .read_small(&RemoteKey::new("catalog/missing"), 3)
                .await,
            Err(StateError::NotFound(_))
        ));
        assert!(storage
            .read_small(&RemoteKey::new("catalog/dir"), 64)
            .await
            .is_err());
        assert!(matches!(
            storage
                .read_small(&RemoteKey::new("catalog/literal[?];key"), 2)
                .await,
            Err(StateError::Integrity(_))
        ));
        assert_eq!(storage.operation_metrics().remote_stat_calls, 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires rclone on PATH; fresh local fixture only, no cloud credentials"]
    async fn real_rclone_healthy_catalog_retains_publication_recovery_and_authentication_checks() {
        let root =
            std::env::temp_dir().join(format!("noland-catalog-real-{}", uuid::Uuid::new_v4()));
        let remote = root.join("cloud");
        std::fs::create_dir_all(&remote).unwrap();
        let config = root.join("local.conf");
        std::fs::write(&config, "[fixture]\ntype = local\n").unwrap();
        let mut storage = RcloneStorage::new("fixture", remote.to_string_lossy());
        storage.extra_args = vec!["--config".into(), config.to_string_lossy().into()];
        let master = noland_crypto::MasterKey::generate();
        assert!(crate::load_catalog(&storage, &master)
            .await
            .unwrap()
            .apps
            .is_empty());
        let catalog = noland_state_core::CatalogDocument::empty();
        crate::commit::write_catalog(&storage, &master, &catalog)
            .await
            .unwrap();
        let before = storage.operation_metrics();
        let read_before = storage.metadata_read_metrics();
        let loaded = crate::load_catalog(&storage, &master).await.unwrap();
        assert_eq!(loaded.catalog_commit_id, catalog.catalog_commit_id);
        let operations = storage.operation_metrics().saturating_sub(before);
        assert_eq!(operations.rclone_invocations, 4);
        assert_eq!(operations.remote_stat_calls, 1);
        assert_eq!(operations.remote_list_calls, 1);
        assert_eq!(operations.remote_download_calls, 2);
        let reads = storage.metadata_read_metrics().saturating_sub(read_before);
        assert_eq!((reads.read_calls, reads.attempts), (2, 2));
        assert_eq!(reads.bytes_received, operations.bytes_downloaded);
        assert!(reads.bytes_received > 36);
        assert!(
            crate::load_catalog(&storage, &noland_crypto::MasterKey::generate())
                .await
                .is_err()
        );
        // A broken pointer recovers committed history but never rewrites it.
        let latest = remote.join(noland_state_core::catalog_latest_key());
        std::fs::write(&latest, b"../not-a-commit").unwrap();
        assert_eq!(
            crate::load_catalog(&storage, &master)
                .await
                .unwrap()
                .catalog_commit_id,
            catalog.catalog_commit_id
        );
        assert_eq!(std::fs::read(&latest).unwrap(), b"../not-a-commit");
        std::fs::remove_file(&latest).unwrap();
        assert_eq!(
            crate::load_catalog(&storage, &master)
                .await
                .unwrap()
                .catalog_commit_id,
            catalog.catalog_commit_id
        );
        assert!(!latest.exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
