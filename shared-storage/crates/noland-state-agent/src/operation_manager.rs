use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::watch;
use uuid::Uuid;

#[path = "operation_manager/execution.rs"]
mod execution;

const MAX_RETRY_DESCRIPTORS: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    Requested,
    AlreadyRequested,
    NotRunning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationLane {
    Control,
    Transfer,
}

#[derive(Debug, Clone)]
pub struct ManagedOperationSnapshot {
    pub operation_id: Uuid,
    pub cancel_requested: bool,
    pub queued_for_ms: u64,
    pub running_for_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct RetryDescriptor {
    pub method: String,
    pub params: Value,
}

#[derive(Clone)]
pub struct OperationManager {
    state: Arc<Mutex<ManagerState>>,
    idle: Arc<tokio::sync::Notify>,
    control_gate: Arc<tokio::sync::Mutex<()>>,
    transfer_gate: Arc<tokio::sync::Mutex<()>>,
    cancellation_callbacks: Arc<tokio::sync::Semaphore>,
}

#[derive(Default)]
struct ManagerState {
    running: HashMap<Uuid, RunningOperation>,
    parents: HashMap<Uuid, Uuid>,
    retry_descriptors: HashMap<Uuid, RetryDescriptor>,
    retry_order: VecDeque<Uuid>,
}

struct RunningOperation {
    execution_id: Uuid,
    cancel: watch::Sender<bool>,
    cancel_requested: bool,
    queued_at: Instant,
    started_at: Option<Instant>,
    finalizers: usize,
    #[cfg(test)]
    supervisor_abort: Option<tokio::task::AbortHandle>,
}

impl Default for OperationManager {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(ManagerState::default())),
            idle: Arc::new(tokio::sync::Notify::new()),
            control_gate: Arc::new(tokio::sync::Mutex::new(())),
            transfer_gate: Arc::new(tokio::sync::Mutex::new(())),
            cancellation_callbacks: Arc::new(tokio::sync::Semaphore::new(2)),
        }
    }
}

impl OperationManager {
    pub fn spawn<F, C>(&self, operation_id: Uuid, future: F, on_terminated: C) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
        C: FnOnce(String) + Send + 'static,
    {
        self.spawn_cancellable(operation_id, future, || {}, on_terminated)
    }

    pub fn spawn_cancellable<F, K, C>(
        &self,
        operation_id: Uuid,
        future: F,
        on_cancelled: K,
        on_terminated: C,
    ) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
        K: FnOnce() + Send + 'static,
        C: FnOnce(String) + Send + 'static,
    {
        self.spawn_cancellable_on_lane(
            operation_id,
            OperationLane::Control,
            future,
            on_cancelled,
            on_terminated,
        )
    }

    pub fn spawn_cancellable_on_lane<F, K, C>(
        &self,
        operation_id: Uuid,
        lane: OperationLane,
        future: F,
        on_cancelled: K,
        on_terminated: C,
    ) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
        K: FnOnce() + Send + 'static,
        C: FnOnce(String) + Send + 'static,
    {
        let (cancel, mut cancellation) = watch::channel(false);
        let execution_id = Uuid::new_v4();
        {
            let mut state = self.state.lock();
            if state.running.contains_key(&operation_id) {
                return false;
            }
            state.running.insert(
                operation_id,
                RunningOperation {
                    execution_id,
                    cancel,
                    cancel_requested: false,
                    queued_at: Instant::now(),
                    started_at: None,
                    finalizers: 0,
                    #[cfg(test)]
                    supervisor_abort: None,
                },
            );
        }

        let state = Arc::clone(&self.state);
        let execution_gate = match lane {
            OperationLane::Control => Arc::clone(&self.control_gate),
            OperationLane::Transfer => Arc::clone(&self.transfer_gate),
        };
        let cancellation_callbacks = Arc::clone(&self.cancellation_callbacks);
        // Construct ownership before spawning: an abort before the first poll
        // must still clean up this registration.
        let running = Arc::new(RunningGuard {
            operation_id,
            execution_id,
            state: Arc::clone(&state),
            idle: Arc::clone(&self.idle),
        });
        let supervision =
            execution::Supervision::new(operation_id, execution_id, Arc::clone(&state));
        let supervisor = tokio::spawn(async move {
            // The blocking worker also owns this lease. Aborting the async
            // supervisor must not advertise idle while synchronous work drains.
            let mut supervision = supervision;

            let permit = tokio::select! {
                biased;
                _ = wait_for_cancellation(&mut cancellation) => {
                    execution::cancel_queued(
                        Arc::clone(&running),
                        cancellation_callbacks,
                        future,
                        on_cancelled,
                        on_terminated,
                    ).await;
                    supervision.disarm();
                    return;
                }
                permit = Arc::clone(&execution_gate).lock_owned() => permit,
            };
            if let Some(operation) = state
                .lock()
                .running
                .get_mut(&operation_id)
                .filter(|operation| operation.execution_id == execution_id)
            {
                operation.started_at = Some(Instant::now());
            }

            execution::run(
                Arc::clone(&running),
                permit,
                cancellation,
                future,
                on_cancelled,
                on_terminated,
            )
            .await;
            supervision.disarm();
        });
        #[cfg(test)]
        if let Some(operation) = self
            .state
            .lock()
            .running
            .get_mut(&operation_id)
            .filter(|operation| operation.execution_id == execution_id)
        {
            operation.supervisor_abort = Some(supervisor.abort_handle());
        }
        // Accepted work is owned by its running lease, not an RPC connection.
        drop(supervisor);
        true
    }

    pub fn cancel(&self, operation_id: Uuid) -> CancelOutcome {
        let mut state = self.state.lock();
        let Some(operation) = state.running.get_mut(&operation_id) else {
            return CancelOutcome::NotRunning;
        };
        if operation.cancel_requested {
            return CancelOutcome::AlreadyRequested;
        }
        if operation.cancel.send(true).is_err() {
            return CancelOutcome::NotRunning;
        }
        operation.cancel_requested = true;
        CancelOutcome::Requested
    }

    pub fn is_running(&self, operation_id: Uuid) -> bool {
        self.worker_started(operation_id).is_some()
    }

    pub(crate) fn worker_started(&self, operation_id: Uuid) -> Option<bool> {
        self.state
            .lock()
            .running
            .get(&operation_id)
            .map(|op| op.started_at.is_some())
    }

    pub(crate) fn worker_timings_ms(&self, id: Uuid) -> Option<(u64, u64)> {
        let state = self.state.lock();
        let op = state.running.get(&id)?;
        let started = op.started_at?;
        Some((
            elapsed_ms(op.queued_at, started),
            elapsed_ms(started, Instant::now()),
        ))
    }

    pub fn cancel_requested(&self, operation_id: Uuid) -> bool {
        let state = self.state.lock();
        let mut id = operation_id;
        for _ in 0..8 {
            if state
                .running
                .get(&id)
                .is_some_and(|operation| operation.cancel_requested)
            {
                return true;
            }
            let Some(parent) = state.parents.get(&id) else {
                return false;
            };
            id = *parent;
        }
        true // Fail closed for a corrupt/cyclic relationship.
    }

    pub fn child_scope(&self, parent: Uuid, child: Uuid) -> ChildScope {
        self.state.lock().parents.insert(child, parent);
        ChildScope {
            state: self.state.clone(),
            child,
        }
    }

    pub fn parent_of(&self, child: Uuid) -> Option<Uuid> {
        self.state.lock().parents.get(&child).copied()
    }

    // A native group registers its next approved child between transfers.
    // Only that child's own control owner may be live during registration.
    pub(crate) fn registration_busy(&self, child: Option<Uuid>) -> bool {
        let state = self.state.lock();
        let parent = child.and_then(|id| state.parents.get(&id));
        state.running.keys().any(|id| Some(id) != parent)
    }

    /// Once publication is durable, cancellation must not drop claim release.
    /// Child transfers protect their managed parent only through finalization;
    /// a group still observes cancellation before starting its next child.
    /// Native handle adapters also use this while signalling cooperative stop:
    /// their asynchronous claim/credential cleanup must run even on cancellation.
    pub fn finalization_scope(&self, operation_id: Uuid) -> FinalizationScope {
        let mut state = self.state.lock();
        let mut id = operation_id;
        let mut root = None;
        for _ in 0..8 {
            if let Some(operation) = state.running.get_mut(&id) {
                operation.finalizers = operation.finalizers.saturating_add(1);
                root = Some(id);
                break;
            }
            let Some(parent) = state.parents.get(&id) else {
                break;
            };
            id = *parent;
        }
        FinalizationScope {
            state: self.state.clone(),
            operation_id: root,
        }
    }

    pub fn running_snapshots(&self) -> Vec<ManagedOperationSnapshot> {
        let now = Instant::now();
        self.state
            .lock()
            .running
            .iter()
            .map(|(operation_id, operation)| ManagedOperationSnapshot {
                operation_id: *operation_id,
                cancel_requested: operation.cancel_requested,
                queued_for_ms: elapsed_ms(operation.queued_at, now),
                running_for_ms: operation.started_at.map(|started| elapsed_ms(started, now)),
            })
            .collect()
    }

    /// Native hosts close admission before waiting for their owned runtime to
    /// drain. The source running lease is released after terminal callbacks and
    /// joined blocking work, so no separate host active-worker registry is needed.
    pub async fn wait_idle(&self) {
        self.wait_until(|state| state.running.is_empty()).await;
    }

    /// Wait for one exact source owner without waiting for unrelated operations.
    pub async fn wait_stopped(&self, operation_id: Uuid) {
        self.wait_until(|state| !state.running.contains_key(&operation_id))
            .await;
    }

    async fn wait_until(&self, stopped: impl Fn(&ManagerState) -> bool) {
        loop {
            let idle = self.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if stopped(&self.state.lock()) {
                return;
            }
            idle.await;
        }
    }

    /// Native handle adapters can signal their synchronous readers while a
    /// finalization scope keeps asynchronous credential/claim cleanup alive.
    /// This observes the same source cancellation channel as the supervisor.
    pub fn cancellation_receiver(&self, operation_id: Uuid) -> Option<watch::Receiver<bool>> {
        self.state
            .lock()
            .running
            .get(&operation_id)
            .map(|operation| operation.cancel.subscribe())
    }

    pub async fn cancelled(&self, operation_id: Uuid) {
        if let Some(mut cancellation) = self.cancellation_receiver(operation_id) {
            wait_for_cancellation(&mut cancellation).await;
        }
    }

    pub fn remember_retry(&self, operation_id: Uuid, method: &str, params: &Value) {
        let mut state = self.state.lock();
        if !state.retry_descriptors.contains_key(&operation_id) {
            state.retry_order.push_back(operation_id);
        }
        state.retry_descriptors.insert(
            operation_id,
            RetryDescriptor {
                method: method.to_string(),
                params: params.clone(),
            },
        );
        while state.retry_order.len() > MAX_RETRY_DESCRIPTORS {
            if let Some(expired) = state.retry_order.pop_front() {
                state.retry_descriptors.remove(&expired);
            }
        }
    }

    pub fn retry_descriptor(&self, operation_id: Uuid) -> Option<RetryDescriptor> {
        self.state
            .lock()
            .retry_descriptors
            .get(&operation_id)
            .cloned()
    }

    pub async fn run_exclusive<F, T>(&self, future: F) -> T
    where
        F: Future<Output = T>,
    {
        let _permit = self.control_gate.lock().await;
        future.await
    }

    pub(crate) fn try_transfer_guard(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        self.transfer_gate.clone().try_lock_owned().ok()
    }
}

pub struct ChildScope {
    state: Arc<Mutex<ManagerState>>,
    child: Uuid,
}

pub struct FinalizationScope {
    state: Arc<Mutex<ManagerState>>,
    operation_id: Option<Uuid>,
}

impl Drop for FinalizationScope {
    fn drop(&mut self) {
        if let Some(id) = self.operation_id {
            if let Some(operation) = self.state.lock().running.get_mut(&id) {
                operation.finalizers = operation.finalizers.saturating_sub(1);
            }
        }
    }
}

impl Drop for ChildScope {
    fn drop(&mut self) {
        self.state.lock().parents.remove(&self.child);
    }
}

async fn wait_for_cancellation(cancellation: &mut watch::Receiver<bool>) {
    if *cancellation.borrow() {
        return;
    }
    while cancellation.changed().await.is_ok() {
        if *cancellation.borrow() {
            return;
        }
    }
}

fn elapsed_ms(started: Instant, now: Instant) -> u64 {
    now.duration_since(started)
        .as_millis()
        .min(u64::MAX as u128) as u64
}

enum WorkerOutcome {
    Completed,
    Cancelled,
}

struct RunningGuard {
    operation_id: Uuid,
    execution_id: Uuid,
    state: Arc<Mutex<ManagerState>>,
    idle: Arc<tokio::sync::Notify>,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        let mut state = self.state.lock();
        if state
            .running
            .get(&self.operation_id)
            .is_some_and(|operation| operation.execution_id == self.execution_id)
        {
            state.running.remove(&self.operation_id);
            self.idle.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::oneshot;

    use super::*;

    #[tokio::test]
    async fn native_exact_drain_does_not_wait_for_unrelated_lane() {
        let manager = OperationManager::default();
        let (release, hold) = oneshot::channel();
        let unrelated = Uuid::new_v4();
        assert!(manager.spawn(
            unrelated,
            async move {
                hold.await.unwrap();
            },
            |_| {}
        ));
        let transfer = Uuid::new_v4();
        let (finish, finishing) = oneshot::channel();
        assert!(manager.spawn_cancellable_on_lane(
            transfer,
            OperationLane::Transfer,
            async move {
                finishing.await.unwrap();
            },
            || {},
            |_| {},
        ));
        finish.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), manager.wait_stopped(transfer))
            .await
            .unwrap();
        assert!(manager.is_running(unrelated));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), manager.wait_idle())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn native_cancel_signal_keeps_shutdown_waiting_for_handle_cleanup() {
        let manager = OperationManager::default();
        let id = Uuid::new_v4();
        let native = manager.clone();
        let (started, ready) = oneshot::channel();
        let (observed, cancelled) = oneshot::channel();
        let (release, cleanup) = oneshot::channel();
        assert!(manager.spawn_cancellable_on_lane(
            id,
            OperationLane::Transfer,
            async move {
                let _drain = native.finalization_scope(id);
                started.send(()).unwrap();
                native.cancelled(id).await;
                observed.send(()).unwrap();
                cleanup.await.unwrap();
            },
            || panic!("running native handle cleanup must not be dropped"),
            |_| panic!("native operation unexpectedly terminated"),
        ));
        ready.await.unwrap();
        assert_eq!(manager.cancel(id), CancelOutcome::Requested);
        cancelled.await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), manager.wait_idle())
                .await
                .is_err()
        );
        assert!(manager.is_running(id));
        let first = manager.wait_idle();
        let second = manager.wait_idle();
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(first, second);
        })
        .await
        .unwrap();
        assert!(!manager.is_running(id));
    }

    #[tokio::test]
    async fn native_shutdown_waits_for_cancelled_queue_terminal_callback() {
        let manager = OperationManager::default();
        let (release, hold) = oneshot::channel();
        let (started, ready) = oneshot::channel();
        assert!(manager.spawn(
            Uuid::new_v4(),
            async move {
                started.send(()).unwrap();
                hold.await.unwrap();
            },
            |_| {}
        ));
        ready.await.unwrap();
        let queued = Uuid::new_v4();
        let runtime = tokio::runtime::Handle::current();
        let (entered, entering) = oneshot::channel();
        let (finish, finishing) = oneshot::channel();
        assert!(manager.spawn_cancellable(
            queued,
            async {
                panic!("cancelled queued operation must not execute");
            },
            move || {
                entered.send(()).unwrap();
                runtime.block_on(finishing).unwrap();
            },
            |_| panic!("queued terminal callback unexpectedly terminated"),
        ));
        assert_eq!(manager.cancel(queued), CancelOutcome::Requested);
        entering.await.unwrap();
        release.send(()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(30), manager.wait_idle())
                .await
                .is_err()
        );
        assert!(manager.is_running(queued));
        finish.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), manager.wait_idle())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn nested_child_work_observes_parent_cancellation_until_joined() {
        let manager = OperationManager::default();
        let parent = Uuid::new_v4();
        let child = Uuid::new_v4();
        assert!(manager.spawn_cancellable(parent, std::future::pending::<()>(), || {}, |_| {}));
        let scope = manager.child_scope(parent, child);
        assert!(manager.registration_busy(None));
        assert!(manager.registration_busy(Some(Uuid::new_v4())));
        assert!(!manager.registration_busy(Some(child)));
        assert!(!manager.cancel_requested(child));
        assert_eq!(manager.cancel(parent), CancelOutcome::Requested);
        assert!(manager.cancel_requested(child));
        drop(scope);
        assert!(!manager.cancel_requested(child));
    }

    #[tokio::test]
    async fn serializes_catalog_mutating_operations() {
        let manager = OperationManager::default();
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        let (release_first_tx, release_first_rx) = oneshot::channel();
        let (second_started_tx, mut second_started_rx) = oneshot::channel();

        assert!(manager.spawn(
            first_id,
            async move {
                let _ = release_first_rx.await;
            },
            |_| {},
        ));
        assert!(manager.spawn(
            second_id,
            async move {
                let _ = second_started_tx.send(());
            },
            |_| {},
        ));

        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second_started_rx)
                .await
                .is_err()
        );
        release_first_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), second_started_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn transfer_lane_runs_while_control_lane_is_busy() {
        let manager = OperationManager::default();
        let control_id = Uuid::new_v4();
        let transfer_id = Uuid::new_v4();
        let (release_tx, release_rx) = oneshot::channel();
        let (transfer_started_tx, transfer_started_rx) = oneshot::channel();

        assert!(manager.spawn(
            control_id,
            async move {
                let _ = release_rx.await;
            },
            |_| {},
        ));
        assert!(manager.spawn_cancellable_on_lane(
            transfer_id,
            OperationLane::Transfer,
            async move {
                let _ = transfer_started_tx.send(());
            },
            || {},
            |_| {},
        ));

        tokio::time::timeout(Duration::from_secs(1), transfer_started_rx)
            .await
            .unwrap()
            .unwrap();
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while manager.is_running(control_id) || manager.is_running(transfer_id) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reports_panicked_background_jobs() {
        let manager = OperationManager::default();
        let operation_id = Uuid::new_v4();
        let (terminated_tx, terminated_rx) = oneshot::channel();

        assert!(manager.spawn(
            operation_id,
            async move { panic!("worker panic") },
            move |error| {
                let _ = terminated_tx.send(error);
            },
        ));

        let error = tokio::time::timeout(Duration::from_secs(1), terminated_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(error.contains("terminated unexpectedly"));
        while manager.is_running(operation_id) {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn cancellation_is_acknowledged_only_for_managed_jobs() {
        let manager = OperationManager::default();
        let operation_id = Uuid::new_v4();
        let (started_tx, started_rx) = oneshot::channel();
        let (cancelled_tx, cancelled_rx) = oneshot::channel();

        assert_eq!(manager.cancel(operation_id), CancelOutcome::NotRunning);
        assert!(manager.spawn_cancellable(
            operation_id,
            async move {
                let _ = started_tx.send(());
                std::future::pending::<()>().await;
            },
            move || {
                let _ = cancelled_tx.send(());
            },
            |_| {},
        ));
        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(manager.cancel(operation_id), CancelOutcome::Requested);
        assert_eq!(
            manager.cancel(operation_id),
            CancelOutcome::AlreadyRequested
        );
        tokio::time::timeout(Duration::from_secs(1), cancelled_rx)
            .await
            .unwrap()
            .unwrap();
        while manager.is_running(operation_id) {
            tokio::task::yield_now().await;
        }
        assert_eq!(manager.cancel(operation_id), CancelOutcome::NotRunning);
    }

    #[test]
    fn retains_opaque_retry_context_without_exposing_it_as_runtime_state() {
        let manager = OperationManager::default();
        let operation_id = Uuid::new_v4();
        let params = serde_json::json!({"provider_specific": {"token": "memory-only"}});

        manager.remember_retry(operation_id, "StartBackup", &params);
        let descriptor = manager.retry_descriptor(operation_id).unwrap();

        assert_eq!(descriptor.method, "StartBackup");
        assert_eq!(descriptor.params, params);
        assert!(manager.running_snapshots().is_empty());
    }

    #[tokio::test]
    async fn tracks_operation_until_background_job_finishes() {
        let manager = OperationManager::default();
        let operation_id = Uuid::new_v4();
        let (release_tx, release_rx) = oneshot::channel();

        assert!(manager.spawn(
            operation_id,
            async move {
                let _ = release_rx.await;
            },
            |_| {},
        ));
        assert!(manager.is_running(operation_id));
        assert!(!manager.spawn(operation_id, async {}, |_| {}));

        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while manager.is_running(operation_id) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
