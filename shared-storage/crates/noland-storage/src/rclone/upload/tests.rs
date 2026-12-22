// SPDX-License-Identifier: GPL-3.0-only
// Source: No Land cc405b1b8cb5b40e6bc18337f446015ba2d02624,
// rclone/upload.rs source supervision regressions.
use super::*;
use std::sync::Mutex;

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
    fn completed(&self, uploads: &[ImmutableUpload], _: ImmutableUploadCompletion) -> Result<()> {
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
    let mut storage = RcloneStorage::new("fixture", "root").with_transfer_tuning(TransferTuning {
        max_attempts: attempts,
        initial_backoff_ms: 1,
        max_backoff_ms: 1,
        ..Default::default()
    });
    storage.upload_executable = Some(executable);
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
    assert!(last.first_progress_us.is_some());
    assert!(snapshots
        .iter()
        .any(|s| s.attempt == 2 && s.phase == "starting" && s.first_progress_us.is_none()));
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
    run(
        &storage,
        &objects,
        &observer,
        UploadPolicy {
            io_pressure: || true,
            ..policy()
        },
    )
    .await
    .unwrap();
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
async fn immutable_conflicts_do_not_retry_or_publish_stats_as_completions() {
    let (root, storage, objects) = fixture(
        "echo '{\"stats\":{\"bytes\":8}}' >&2\necho 'immutable file modified' >&2\nexit 3",
        4,
    );
    let observer = Observer::default();
    assert!(run(&storage, &objects, &observer, policy()).await.is_err());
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
async fn a_group_releases_only_confirmed_objects_and_retry_omits_their_staging_links() {
    let (root, storage, mut objects) = fixture(
        r#"
if [ ! -f retried ]; then
  touch retried
  echo '{"level":"info","object":"packs/test.pack","msg":"Copied (new)"}' >&2
  echo 'connection reset' >&2
  exit 5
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
    assert!(run(
        &storage,
        &objects,
        &observer,
        UploadPolicy {
            idle: Duration::from_millis(250),
            ..policy()
        }
    )
    .await
    .is_err());
    let snapshots = observer.snapshots.lock().unwrap();
    let last = snapshots.last().unwrap();
    assert_eq!(last.slow_restarts, 1);
    assert_eq!(last.idle_restarts, 1);
    assert_eq!(last.sent_bytes, 2);
    assert_eq!(storage.upload_limiter.current(), 4);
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
    let (root, storage, objects) = fixture("echo '429 rate limit exceeded' >&2\nexit 5", 1);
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
