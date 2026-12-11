// SPDX-License-Identifier: GPL-3.0-only
//! Derived from No Land 6054cdf4d6223488f19a9a07ad10557b0b102b9f,
//! state-agent/crates/noland-restore/src/pipeline/durability_tests.rs.
//! Synthetic files only; no provider, vault, application state or network access.
use super::*;
use crate::tests::{test_dir, test_file, test_manifest, test_plan};
use noland_state_core::{PersistenceClass, SemanticRole};
use std::sync::{mpsc, Condvar};

#[derive(Default)]
struct Gate {
    released: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }

    fn wait(&self, stopped: &AtomicBool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut released = self.released.lock().unwrap();
        while !*released && !stopped.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                return Err(StateError::Storage("durability fixture timed out".into()));
            }
            released = self
                .changed
                .wait_timeout(released, Duration::from_millis(10))
                .unwrap()
                .0;
        }
        if stopped.load(Ordering::Acquire) {
            return Err(StateError::Storage("durability cancelled".into()));
        }
        Ok(())
    }
}

#[test]
fn one_hash_worker_feeds_multiple_sync_workers_without_publishing_early() {
    for cancel in [false, true] {
        let root = test_dir("staged-durability");
        let payloads: Vec<_> = (0..12).map(|i| format!("save-{i}").into_bytes()).collect();
        let plan = test_plan(
            &root,
            test_manifest(
                payloads
                    .iter()
                    .enumerate()
                    .map(|(i, bytes)| {
                        test_file(
                            &format!("game/{i}"),
                            PersistenceClass::PersistentState,
                            SemanticRole::UserState,
                            bytes,
                        )
                    })
                    .collect(),
            ),
        );
        let roots = LogicalRootMap::from_home(root.join("home"));
        let game = root.join("home/.local/share/game");
        fs::create_dir_all(&game).unwrap();
        for i in 0..payloads.len() {
            fs::write(game.join(i.to_string()), b"original").unwrap();
        }
        let gate = Arc::new(Gate::default());
        let sync_gate = Arc::clone(&gate);
        let (entered, started) = mpsc::channel();
        let mut transaction = RestoreTransaction::new(&plan, &roots, None);
        let mut pipeline = Pipeline::with_verification_factory(
            &mut transaction,
            1,
            PipelineIoMetrics {
                overlap_file_syncs: true,
                ..Default::default()
            },
            move |_, _| {
                VerificationPool::start_staged(1, 3, move |task, prepared, stats, stopped| {
                    entered.send(task.pending.planned.manifest_index).unwrap();
                    sync_gate.wait(stopped)?;
                    verification::sync_file(task, prepared, stats, stopped)
                })
            },
            |_| Ok(()),
        )
        .unwrap();
        pipeline.publication_delay = Duration::MAX;
        for bytes in &payloads {
            pipeline
                .consume(&noland_cas::blake3_hex(bytes), bytes)
                .unwrap();
        }
        pipeline.dispatch_assembled().unwrap();
        // All three syncs must start while the only hashing worker remains free.
        let started: BTreeSet<_> = (0..3)
            .map(|_| started.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        assert_eq!(started.len(), 3);
        pipeline.collect_verified(Duration::ZERO).unwrap();
        pipeline.emit_progress(true).unwrap();
        assert!(pipeline.ready.is_empty());
        assert_eq!(pipeline.progress.io.file_syncs, 0);
        assert_eq!(pipeline.progress.io.peak_verification_workers, 1);
        assert_eq!(pipeline.progress.io.peak_durability_workers, 3);
        assert_eq!(pipeline.progress.completed_entries, 0);
        if cancel {
            // Both queues and all open descriptors must drain/join without the
            // caller releasing the sync gate; rollback follows worker shutdown.
            drop(pipeline);
            drop(transaction);
            for i in 0..payloads.len() {
                assert_eq!(fs::read(game.join(i.to_string())).unwrap(), b"original");
            }
        } else {
            gate.release();
            let report = pipeline.finish().unwrap();
            transaction.commit().unwrap();
            assert_eq!(report.io.file_syncs, payloads.len() as u64);
            assert_eq!(report.io.durability_pool_workers, 3);
            assert_eq!(report.io.readback_bytes, 0);
            assert_eq!(
                report.io.file_sync_latency_buckets.iter().sum::<u64>(),
                report.io.file_syncs
            );
            assert!(report.io.peak_unpublished_files <= MAX_UNPUBLISHED_FILES as u64);
            for (i, bytes) in payloads.iter().enumerate() {
                assert_eq!(fs::read(game.join(i.to_string())).unwrap(), *bytes);
            }
        }
        assert!(!plan.staging.exists());
        fs::remove_dir_all(root).unwrap();
    }
}

struct TestAuthority;
impl crate::NativeRecoveryAuthority for TestAuthority {
    fn mac(&self, bytes: &[u8]) -> Result<[u8; 32]> {
        Ok(*blake3::keyed_hash(&[73; 32], bytes).as_bytes())
    }
}

#[test]
fn native_staged_durability_keeps_authenticated_completion_and_cancellation_rollback() {
    use crate::{NativeConflictMode, NativeRestoreControl, NativeRestorePreview};
    use std::os::unix::fs::MetadataExt;

    for cancel in [false, true] {
        let root = test_dir("native-staged-durability");
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let paths = noland_state_core::AgentPaths::from_roots(root.join("state"), root.join("run"));
        paths.ensure_dirs().unwrap();
        let destination = root.join("destination");
        let data = destination.join("application-data");
        fs::create_dir_all(&data).unwrap();
        let mut roots = LogicalRootMap::default();
        roots.xdg_data_home = Some(data.clone());
        let payloads: Vec<_> = (0..6).map(|i| format!("save-{i}").into_bytes()).collect();
        let plan = crate::tests::crash_test_plan(
            &paths,
            test_manifest(
                payloads
                    .iter()
                    .enumerate()
                    .map(|(i, bytes)| {
                        test_file(
                            &i.to_string(),
                            PersistenceClass::PersistentState,
                            SemanticRole::UserState,
                            bytes,
                        )
                    })
                    .collect(),
            ),
        );
        for i in 0..payloads.len() {
            fs::write(data.join(i.to_string()), b"original").unwrap();
        }
        let metadata = fs::metadata(&destination).unwrap();
        let preview = NativeRestorePreview::prepare(
            uuid::Uuid::new_v4(),
            &plan.manifest,
            &roots,
            &destination,
            (metadata.dev(), metadata.ino()),
            NativeConflictMode::Overwrite,
        )
        .unwrap();
        let control = Arc::new(
            NativeRestoreControl::approve(
                preview,
                Arc::new(TestAuthority),
                Arc::new(|| Ok(())),
            )
            .unwrap(),
        );
        let mut transaction =
            RestoreTransaction::new_native(&plan, &roots, Arc::clone(&control)).unwrap();
        let gate = Arc::new(Gate::default());
        let sync_gate = Arc::clone(&gate);
        let (entered, started) = mpsc::channel();
        let mut pipeline = Pipeline::with_verification_factory(
            &mut transaction,
            1,
            PipelineIoMetrics {
                overlap_file_syncs: true,
                ..Default::default()
            },
            move |_, _| {
                VerificationPool::start_staged(1, 3, move |task, prepared, stats, stopped| {
                    entered.send(task.pending.planned.manifest_index).unwrap();
                    sync_gate.wait(stopped)?;
                    verification::sync_file(task, prepared, stats, stopped)
                })
            },
            |_| Ok(()),
        )
        .unwrap();
        pipeline.publication_delay = Duration::MAX;
        for bytes in &payloads {
            pipeline
                .consume(&noland_cas::blake3_hex(bytes), bytes)
                .unwrap();
        }
        pipeline.dispatch_assembled().unwrap();
        for _ in 0..3 {
            started.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        pipeline.collect_verified(Duration::ZERO).unwrap();
        pipeline.emit_progress(true).unwrap();
        assert!(pipeline.ready.is_empty());
        assert_eq!(pipeline.progress.completed_entries, 0);
        assert_eq!(pipeline.progress.io.file_syncs, 0);
        assert!(!pipeline.progress.ready_to_launch);
        if cancel {
            drop(pipeline);
            drop(transaction);
            for i in 0..payloads.len() {
                assert_eq!(fs::read(data.join(i.to_string())).unwrap(), b"original");
            }
        } else {
            gate.release();
            let report = pipeline.finish().unwrap();
            let commit = transaction.commit_with_metrics().unwrap();
            assert!(commit.native_completion.unwrap().is_clean_committed());
            assert_eq!(report.io.file_syncs, payloads.len() as u64);
            assert_eq!(report.io.readback_bytes, 0);
            assert_eq!(report.io.peak_durability_workers, 3);
            assert!(report.io.native_intent_flushes > 0);
            let shared = plan.clone().into_shared().with_native_control(control);
            assert!(shared
                .verify_native_completion()
                .unwrap()
                .is_clean_committed());
            for (i, bytes) in payloads.iter().enumerate() {
                assert_eq!(fs::read(data.join(i.to_string())).unwrap(), *bytes);
            }
        }
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn handoff_tampering_sync_failure_and_panic_roll_back_originals() {
    for failure in ["tamper", "io", "panic"] {
        let root = test_dir("staged-sync-failure");
        let plan = test_plan(
            &root,
            test_manifest(vec![test_file(
                "game/save",
                PersistenceClass::PersistentState,
                SemanticRole::UserState,
                b"save",
            )]),
        );
        let roots = LogicalRootMap::from_home(root.join("home"));
        let path = root.join("home/.local/share/game/save");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"original").unwrap();
        let mut transaction = RestoreTransaction::new(&plan, &roots, None);
        let mut pipeline = Pipeline::with_verification_factory(
            &mut transaction,
            1,
            PipelineIoMetrics {
                overlap_file_syncs: true,
                ..Default::default()
            },
            move |_, _| {
                VerificationPool::start_staged(1, 1, move |task, prepared, stats, stopped| {
                    match failure {
                        "tamper" => {
                            fs::write(&task.pending.partial, b"changed")?;
                            verification::sync_file(task, prepared, stats, stopped)
                        }
                        "io" => Err(std::io::Error::from_raw_os_error(libc::EIO).into()),
                        _ => panic!("injected durability panic"),
                    }
                })
            },
            |_| Ok(()),
        )
        .unwrap();
        pipeline
            .consume(&noland_cas::blake3_hex(b"save"), b"save")
            .unwrap();
        let error = pipeline.finish().unwrap_err().to_string();
        match failure {
            "tamper" => assert!(
                error.contains("partial changed during verification"),
                "{error}"
            ),
            "panic" => assert!(error.contains("durability worker panicked"), "{error}"),
            _ => assert!(!error.is_empty()),
        }
        drop(transaction);
        assert_eq!(fs::read(&path).unwrap(), b"original");
        assert!(!plan.staging.exists());
        assert!(!destination_partial_path(&path, plan.restore_id)
            .unwrap()
            .exists());
        fs::remove_dir_all(root).unwrap();
    }
}
