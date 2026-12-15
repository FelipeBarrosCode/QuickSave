// SPDX-License-Identifier: GPL-3.0-only
// Source: No Land cc405b1b8cb5b40e6bc18337f446015ba2d02624,
// rclone/fetch.rs bounded exact-read regressions.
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
            pids=root.join("pids"), args=root.join("args"), key=root.join("key"),
        )).unwrap();
        let mut storage =
            RcloneStorage::new("fixture", "approved-root").with_transfer_tuning(TransferTuning {
                max_attempts: 2,
                initial_backoff_ms: 1,
                max_backoff_ms: 1,
                rate_limit_cooldown_ms: 1,
                ..Default::default()
            });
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
    std::fs::write(
        fixture.storage.control_executable.as_ref().unwrap(),
        format!(
            "printf '%s\\n' \"$$\" >> {:?}\nexit 9\n",
            fixture.root.join("pids")
        ),
    )
    .unwrap();
    let key = RemoteKey::new(format!("catalog/{}", "x".repeat(1024 * 1024)));
    assert!(matches!(
        fixture.storage.read_small(&key, 0).await,
        Err(StateError::Storage(_))
    ));
    fixture.assert_reaped(1);
}

#[tokio::test]
async fn retry_discards_partial_output_and_accounts_all_received_bytes() {
    let fixture = Fixture::new("exit 0");
    let body = format!(
        "if [ ! -f {once:?} ]; then\n : > {once:?}\n printf '%s' \"$$\" > {first:?}\n printf abc\n echo '429 rate limit token=secret' >&2\n exit 5\nfi\nif kill -0 \"$(cat {first:?})\" 2>/dev/null; then exit 77; fi\nprintf defghi",
        once=fixture.root.join("once"), first=fixture.root.join("first"),
    );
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
    assert_eq!(fixture.storage.download_limiter.current(), 2);
    fixture.assert_reaped(2);
}
