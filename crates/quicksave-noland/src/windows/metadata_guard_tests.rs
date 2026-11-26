// SPDX-License-Identifier: GPL-3.0-only
//! Bounded in-memory race tests of the production bridge callback. Synthetic
//! mutexes protect real fixture mutations, not a successful no-op lease.
use super::*;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

struct RacingOwner {
    owner: Arc<SignedOwner>,
    entered: SyncSender<()>,
    attempted: Mutex<Receiver<()>>,
    finished: Mutex<Receiver<()>>,
}
impl NativeIndexOwner for RacingOwner {
    fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value> {
        self.owner.root_authority(scope)
    }
    fn verify_current(&self, scope: &NativeIndexScope) -> Result<()> {
        self.owner.verify_current(scope)
    }
    fn protected_file_ids(&self) -> Result<Vec<NativeId>> {
        self.owner.protected_file_ids()
    }
    fn node_page(
        &self,
        scope: &NativeIndexScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FrozenCaptureNode>> {
        self.owner.node_page(scope, offset, limit)
    }
    fn with_commit_admission(
        &self,
        scope: &NativeIndexScope,
        commit: &mut dyn FnMut(&Value, &dyn NativeIndexCommitAuthority) -> Result<Value>,
    ) -> Result<Value> {
        self.owner
            .with_commit_admission(scope, &mut |authority, view| {
                self.entered.send(())?;
                self.attempted
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))?;
                ensure!(
                    self.finished.lock().unwrap().try_recv().is_err(),
                    "mutation crossed admission"
                );
                let ack = commit(authority, view)?;
                // The bridge callback has committed AND retained the owner before
                // returning this ack, while the mutation remains blocked.
                ensure!(
                    ack["sourceIndexMaterialized"] == true,
                    "missing real bridge acknowledgment"
                );
                ensure!(
                    self.finished.lock().unwrap().try_recv().is_err(),
                    "mutation crossed bookkeeping"
                );
                Ok(ack)
            })
    }
}
#[test]
fn commit_guard_blocks_revision_and_revocation_through_real_db_and_bookkeeping() {
    for revision in [false, true] {
        let f = AdmissionFixture::new();
        let (record, owner) = f.signed(true, vec![], 0);
        let (enter, entered) = sync_channel(1);
        let (attempt, attempted) = sync_channel(1);
        let (finish, finished) = sync_channel(1);
        let (join_tx, join_rx) = sync_channel(1);
        let contender = owner.clone();
        let worker = std::thread::spawn(move || {
            entered.recv_timeout(Duration::from_secs(5)).unwrap();
            if revision {
                assert!(matches!(
                    contender.revision.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                attempt.send(()).unwrap();
                let _guard = contender.revision.lock().unwrap();
                contender.revision_changed.store(true, Ordering::SeqCst);
            } else {
                assert!(matches!(
                    contender.store.operation.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                attempt.send(()).unwrap();
                contender
                    .store
                    .revoke_grant("tracking", &contender.authority["scope"])
                    .unwrap();
            }
            finish.send(()).unwrap();
            join_tx.send(()).unwrap();
        });
        let racing = Arc::new(RacingOwner {
            owner: owner.clone(),
            entered: enter,
            attempted: Mutex::new(attempted),
            finished: Mutex::new(finished),
        });
        f.admission().register_materialized(&record).unwrap();
        f.admission()
            .native_materialize_index(record.clone(), racing)
            .unwrap();
        join_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        worker.join().unwrap();
        assert!(f.stamp().is_some());
        assert!(f.state.lock().unwrap().admitted.contains_key("synthetic"));
        let error = f
            .admission()
            .native_materialize_index(record, owner)
            .unwrap_err();
        assert_eq!(
            error
                .chain()
                .any(|e| e.is::<quicksave_tracking::MetadataIndexRevisionChanged>()),
            revision
        );
    }
}

struct Unguarded(Arc<SignedOwner>);
impl NativeIndexOwner for Unguarded {
    fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value> {
        self.0.root_authority(scope)
    }
    fn verify_current(&self, scope: &NativeIndexScope) -> Result<()> {
        self.0.verify_current(scope)
    }
    fn protected_file_ids(&self) -> Result<Vec<NativeId>> {
        self.0.protected_file_ids()
    }
    fn node_page(
        &self,
        scope: &NativeIndexScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FrozenCaptureNode>> {
        self.0.node_page(scope, offset, limit)
    }
}
#[test]
fn missing_commit_guard_fails_closed_without_db_or_owner_publication() {
    let f = AdmissionFixture::new();
    let (record, owner) = f.signed(true, vec![], 0);
    f.admission().register_materialized(&record).unwrap();
    let error = f
        .admission()
        .native_materialize_index(record, Arc::new(Unguarded(owner)))
        .unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<NativeIndexImportFailure>()
            .unwrap()
            .stage(),
        "source_import_commit_admission"
    );
    assert!(f.stamp().is_none());
    assert!(f.state.lock().unwrap().admitted.is_empty());
}
