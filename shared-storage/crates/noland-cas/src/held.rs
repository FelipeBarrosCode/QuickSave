// SPDX-License-Identifier: GPL-3.0-only
//! One operation-owned producer and a shared, bounded, ID-tagged held-file queue.
//! Range affinity preserves authenticated receipt IDs and small-file grouping;
//! workers request only the next unreceipted file, never reopen it themselves.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use noland_state_core::{Result, StateError};

pub const PRODUCER_STACK_BYTES: usize = 256 * 1024;
/// Conservative queue/control allocation charge per outstanding file.
pub const QUEUE_SLOT_BYTES: u64 = 4096;
/// Charged by native CPU/memory admission per preparation worker. Charging the
/// one producer stack per worker is conservative, including at the one-reader floor.
pub const MEMORY_OVERHEAD_PER_WORKER: u64 = PRODUCER_STACK_BYTES as u64 + QUEUE_SLOT_BYTES;
/// Payload descriptors only; roots, ancestors, CAS and provider handles are separate.
pub const DESCRIPTOR_LIMIT: usize = 256;
pub const MAX_READERS: usize = (DESCRIPTOR_LIMIT - 1) / 2;
const WAIT: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug)]
pub struct Admission {
    pub readers: usize,
    pub queue_slots: usize,
    pub descriptor_limit: usize,
    pub reserved_bytes: u64,
}
impl Admission {
    /// All allocation arithmetic is checked before creating queues or threads.
    pub fn new(
        readers: usize,
        reader_workspace: u64,
        memory_budget: u64,
        descriptors: usize,
    ) -> Result<Self> {
        if readers == 0 || readers > MAX_READERS {
            return Err(invalid("invalid held-file reader admission"));
        }
        let descriptor_limit = readers
            .checked_mul(2)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| invalid("held-file descriptor overflow"))?;
        let reserved_bytes = (readers as u64)
            .checked_mul(
                reader_workspace
                    .checked_add(QUEUE_SLOT_BYTES)
                    .ok_or_else(|| invalid("held-file memory overflow"))?,
            )
            .and_then(|n| n.checked_add(PRODUCER_STACK_BYTES as u64))
            .ok_or_else(|| invalid("held-file memory overflow"))?;
        if descriptor_limit > descriptors || reserved_bytes > memory_budget {
            return Err(invalid("held-file pool exceeds resource admission"));
        }
        Ok(Self {
            readers,
            queue_slots: readers,
            descriptor_limit,
            reserved_bytes,
        })
    }
}

struct State<T> {
    requested: VecDeque<usize>,
    outstanding: BTreeSet<usize>,
    ready: BTreeMap<usize, Result<T>>,
    stopped: bool,
    panicked: bool,
}
struct Shared<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
    slots: usize,
}
/// Cloneable worker endpoint. All endpoints use the same request/held-work queues.
pub struct HeldQueue<T>(Arc<Shared<T>>);
impl<T> Clone for HeldQueue<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<T> HeldQueue<T> {
    pub fn cancel(&self) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        state.stopped = true;
        state.requested.clear();
        state.ready.clear();
        self.0.changed.notify_all();
    }
    /// The immutable operation file ID is also the routing tag. A range worker
    /// consumes its next tagged job in original order, independent of open order.
    pub fn take(&self, id: usize, cancelled: &dyn Fn() -> bool) -> Result<T> {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        loop {
            if state.stopped || cancelled() {
                state.stopped = true;
                state.ready.clear();
                state.requested.clear();
                self.0.changed.notify_all();
                return Err(stopped(state.panicked));
            }
            if state.outstanding.contains(&id) {
                return Err(invalid("duplicate outstanding held-file ID"));
            }
            if state.outstanding.len() < self.0.slots {
                break;
            }
            state = self
                .0
                .changed
                .wait_timeout(state, WAIT)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
        }
        state.outstanding.insert(id);
        state.requested.push_back(id);
        self.0.changed.notify_all();
        loop {
            if let Some(result) = state.ready.remove(&id) {
                state.outstanding.remove(&id);
                self.0.changed.notify_all();
                return result;
            }
            if state.stopped || cancelled() {
                // Cancellation is operation-wide; discard queued descriptors and
                // wake both the producer and other workers before returning.
                state.stopped = true;
                state.ready.clear();
                state.requested.clear();
                self.0.changed.notify_all();
                return Err(stopped(state.panicked));
            }
            state = self
                .0
                .changed
                .wait_timeout(state, WAIT)
                .unwrap_or_else(|poison| poison.into_inner())
                .0;
        }
    }
}

/// Sole owner of the producer thread. Drop cancels and joins, including when a
/// consumer fails or panics. No range creates a thread or a private held queue.
pub struct HeldProducer<T> {
    queue: HeldQueue<T>,
    thread: Option<JoinHandle<()>>,
}
impl<T: Send + 'static> HeldProducer<T> {
    pub fn start(
        admission: Admission,
        mut open: impl FnMut(usize) -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        // Reject forged public admission fields, not merely constructor callers.
        if admission.readers == 0
            || admission.readers > MAX_READERS
            || admission.queue_slots != admission.readers
            || admission.descriptor_limit != admission.readers * 2 + 1
            || admission.reserved_bytes
                < PRODUCER_STACK_BYTES as u64 + admission.readers as u64 * QUEUE_SLOT_BYTES
        {
            return Err(invalid("invalid held-file pool admission"));
        }
        if std::mem::size_of::<Result<T>>() as u64 > QUEUE_SLOT_BYTES / 16 {
            return Err(invalid("held-file queue item exceeds slot reservation"));
        }
        let queue = HeldQueue(Arc::new(Shared {
            state: Mutex::new(State {
                requested: VecDeque::new(),
                outstanding: BTreeSet::new(),
                ready: BTreeMap::new(),
                stopped: false,
                panicked: false,
            }),
            changed: Condvar::new(),
            slots: admission.queue_slots,
        }));
        let producer = queue.clone();
        let thread = std::thread::Builder::new()
            .name("native-held-files".into())
            .stack_size(PRODUCER_STACK_BYTES)
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| loop {
                    let id = {
                        let mut state = producer
                            .0
                            .state
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner());
                        while state.requested.is_empty() && !state.stopped {
                            state = producer
                                .0
                                .changed
                                .wait(state)
                                .unwrap_or_else(|poison| poison.into_inner());
                        }
                        if state.stopped {
                            return;
                        }
                        state.requested.pop_front().unwrap()
                    };
                    let item = open(id);
                    let mut state = producer
                        .0
                        .state
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    if state.stopped {
                        return;
                    }
                    state.ready.insert(id, item);
                    producer.0.changed.notify_all();
                }));
                if result.is_err() {
                    let mut state = producer
                        .0
                        .state
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    state.panicked = true;
                    state.stopped = true;
                    state.requested.clear();
                    state.ready.clear();
                    producer.0.changed.notify_all();
                }
            })?;
        Ok(Self {
            queue,
            thread: Some(thread),
        })
    }
    pub fn queue(&self) -> HeldQueue<T> {
        self.queue.clone()
    }
}
impl<T> Drop for HeldProducer<T> {
    fn drop(&mut self) {
        self.queue.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
fn invalid(message: &str) -> StateError {
    StateError::Integrity(message.into())
}
fn stopped(panicked: bool) -> StateError {
    StateError::Conflict(
        if panicked {
            "held-file producer panicked"
        } else {
            "held-file capture stopped"
        }
        .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    fn admission(readers: usize) -> Admission {
        Admission::new(
            readers,
            1 << 20,
            readers as u64 * ((1 << 20) + MEMORY_OVERHEAD_PER_WORKER),
            DESCRIPTOR_LIMIT,
        )
        .unwrap()
    }
    #[test]
    fn admission_accounts_for_stack_queue_descriptors_and_overflow() {
        let a = admission(4);
        assert_eq!(
            a.reserved_bytes,
            4 * ((1 << 20) + QUEUE_SLOT_BYTES) + PRODUCER_STACK_BYTES as u64
        );
        assert_eq!(a.queue_slots, 4);
        assert_eq!(a.descriptor_limit, 9);
        assert!(Admission::new(4, 1 << 20, a.reserved_bytes - 1, 9).is_err());
        assert!(Admission::new(4, 1 << 20, a.reserved_bytes, 8).is_err());
        assert!(Admission::new(0, 1, u64::MAX, usize::MAX).is_err());
        assert!(Admission::new(usize::MAX, 1, u64::MAX, usize::MAX).is_err());
        assert!(Admission::new(1, u64::MAX, u64::MAX, usize::MAX).is_err());
    }
    #[test]
    fn multiworker_tags_order_one_producer_and_bounded_live_work() {
        struct Held {
            id: usize,
            live: Arc<AtomicUsize>,
        }
        impl Drop for Held {
            fn drop(&mut self) {
                self.live.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let live = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let opens = Arc::new(Mutex::new(BTreeSet::new()));
        let thread_ids = Arc::new(Mutex::new(Vec::new()));
        let (l, p, o, t) = (
            live.clone(),
            peak.clone(),
            opens.clone(),
            thread_ids.clone(),
        );
        let producer = HeldProducer::start(admission(4), move |id| {
            assert!(o
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .insert(id));
            t.lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .push(std::thread::current().id());
            p.fetch_max(l.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            Ok(Held {
                id,
                live: l.clone(),
            })
        })
        .unwrap();
        std::thread::scope(|scope| {
            for range in 0..4 {
                let q = producer.queue();
                scope.spawn(move || {
                    for index in 0..100 {
                        let id = range * 100 + index;
                        let item = q.take(id, &|| false).unwrap();
                        assert_eq!(item.id, id);
                        std::thread::yield_now();
                    }
                });
            }
        });
        drop(producer);
        assert_eq!(
            opens
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .len(),
            400
        );
        let ids = thread_ids
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        assert!(ids.iter().all(|id| *id == ids[0]));
        assert_eq!(live.load(Ordering::SeqCst), 0);
        assert!(peak.load(Ordering::SeqCst) <= admission(4).descriptor_limit);
    }
    #[test]
    fn open_error_and_panic_wake_workers_and_join() {
        let producer = HeldProducer::<()>::start(admission(2), |id| {
            if id == 0 {
                Err(invalid("fixture error"))
            } else {
                panic!("fixture panic")
            }
        })
        .unwrap();
        assert!(producer
            .queue()
            .take(0, &|| false)
            .unwrap_err()
            .to_string()
            .contains("fixture error"));
        assert!(producer
            .queue()
            .take(1, &|| false)
            .unwrap_err()
            .to_string()
            .contains("panicked"));
        assert!(producer.queue().take(2, &|| false).is_err());
        drop(producer);
    }
    #[test]
    fn worker_error_and_unwind_join_the_operation_producer() {
        struct Exit(Arc<AtomicUsize>);
        impl Drop for Exit {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        for panic in [false, true] {
            let exited = Arc::new(AtomicUsize::new(0));
            let exit = Exit(exited.clone());
            let result = std::panic::catch_unwind(|| -> Result<()> {
                let producer = HeldProducer::start(admission(2), move |id| {
                    let _keep_until_producer_exit = &exit;
                    Ok(id)
                })?;
                let queue = producer.queue();
                assert_eq!(queue.take(0, &|| false)?, 0);
                if panic {
                    panic!("consumer fixture panic");
                }
                Err(invalid("consumer fixture error"))
            });
            if panic {
                assert!(result.is_err());
            } else {
                assert!(result.unwrap().is_err());
            }
            assert_eq!(
                exited.load(Ordering::SeqCst),
                1,
                "producer must join on both exits"
            );
        }
    }
    #[test]
    fn panicking_cancellation_callback_cannot_poison_shutdown() {
        let producer = HeldProducer::start(admission(1), Ok).unwrap();
        let queue = producer.queue();
        let result = std::panic::catch_unwind(|| {
            let _: Result<usize> = queue.take(0, &|| panic!("cancel fixture"));
        });
        assert!(result.is_err());
        drop(producer);
        assert!(queue.take(1, &|| false).is_err());
    }
    #[test]
    fn cancellation_wakes_full_queue_and_drops_unconsumed_work() {
        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let (e, r) = (entered.clone(), release.clone());
        let producer = HeldProducer::start(admission(1), move |id| {
            e.store(true, Ordering::Release);
            while !r.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            Ok(id)
        })
        .unwrap();
        std::thread::scope(|scope| {
            let q = producer.queue();
            let first = scope.spawn(move || q.take(0, &|| false));
            while !entered.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            let q = producer.queue();
            let second = scope.spawn(move || q.take(1, &|| false));
            producer.queue().cancel();
            release.store(true, Ordering::Release);
            assert!(first.join().unwrap().is_err());
            assert!(second.join().unwrap().is_err());
        });
        drop(producer);
    }
}
