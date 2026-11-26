//! Process-local counters only: no user paths, SQL text, payloads or durable rows.
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::native_metadata::NativeImportTimings;

#[derive(Default)]
pub(super) struct DbLockTimings {
    writer_acquisitions: AtomicU64,
    writer_wait_ns: AtomicU64,
    monitoring_acquisitions: AtomicU64,
    monitoring_wait_ns: AtomicU64,
    native_import_transactions: AtomicU64,
    native_global_invalidations: AtomicU64,
    native_entries_staged: AtomicU64,
    native_compact_entries_staged: AtomicU64,
    native_compact_cross_checked_entries: AtomicU64,
    native_batch_validation_ns: AtomicU64,
    native_writer_acquire_ns: AtomicU64,
    native_stage_ns: AtomicU64,
    native_invalidation_ns: AtomicU64,
    native_upsert_ns: AtomicU64,
    native_authority_ns: AtomicU64,
    native_commit_ns: AtomicU64,
    native_transaction_hold_ns: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct DbContentionSnapshot {
    pub writer_lock_acquisitions: u64,
    pub writer_lock_wait_us: u64,
    pub monitoring_lock_acquisitions: u64,
    pub monitoring_lock_wait_us: u64,
    pub native_import_transactions: u64,
    pub native_global_invalidations: u64,
    pub native_entries_staged: u64,
    pub native_compact_entries_staged: u64,
    pub native_compact_cross_checked_entries: u64,
    pub native_batch_validation_us: u64,
    pub native_writer_acquire_us: u64,
    pub native_stage_us: u64,
    pub native_invalidation_us: u64,
    pub native_upsert_us: u64,
    pub native_authority_us: u64,
    pub native_commit_us: u64,
    pub native_transaction_hold_us: u64,
}

fn add(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(value))
    });
}

impl DbLockTimings {
    pub(super) fn record_writer(&self, elapsed: Duration) {
        add(&self.writer_acquisitions, 1);
        add(
            &self.writer_wait_ns,
            elapsed.as_nanos().min(u128::from(u64::MAX)) as u64,
        );
    }

    pub(super) fn record_monitoring(&self, elapsed: Duration) {
        add(&self.monitoring_acquisitions, 1);
        add(
            &self.monitoring_wait_ns,
            elapsed.as_nanos().min(u128::from(u64::MAX)) as u64,
        );
    }

    pub(super) fn record_native_import(&self, entries: usize, timings: NativeImportTimings) {
        add(&self.native_import_transactions, 1);
        add(&self.native_global_invalidations, (entries != 0) as u64);
        add(&self.native_entries_staged, entries as u64);
        add(
            &self.native_compact_entries_staged,
            timings.compact_entries_staged as u64,
        );
        add(
            &self.native_compact_cross_checked_entries,
            timings.compact_cross_checked_entries as u64,
        );
        for (counter, duration) in [
            (&self.native_batch_validation_ns, timings.batch_validation),
            (&self.native_writer_acquire_ns, timings.writer_acquire),
            (&self.native_stage_ns, timings.stage),
            (&self.native_invalidation_ns, timings.invalidation),
            (&self.native_upsert_ns, timings.upsert),
            (&self.native_authority_ns, timings.authority),
            (&self.native_commit_ns, timings.commit),
            (&self.native_transaction_hold_ns, timings.transaction_hold),
        ] {
            add(counter, duration_ns(duration));
        }
    }

    pub(super) fn snapshot(&self) -> DbContentionSnapshot {
        DbContentionSnapshot {
            writer_lock_acquisitions: self.writer_acquisitions.load(Ordering::Relaxed),
            writer_lock_wait_us: self.writer_wait_ns.load(Ordering::Relaxed) / 1000,
            monitoring_lock_acquisitions: self.monitoring_acquisitions.load(Ordering::Relaxed),
            monitoring_lock_wait_us: self.monitoring_wait_ns.load(Ordering::Relaxed) / 1000,
            native_import_transactions: self.native_import_transactions.load(Ordering::Relaxed),
            native_global_invalidations: self.native_global_invalidations.load(Ordering::Relaxed),
            native_entries_staged: self.native_entries_staged.load(Ordering::Relaxed),
            native_compact_entries_staged: self
                .native_compact_entries_staged
                .load(Ordering::Relaxed),
            native_compact_cross_checked_entries: self
                .native_compact_cross_checked_entries
                .load(Ordering::Relaxed),
            native_batch_validation_us: self.native_batch_validation_ns.load(Ordering::Relaxed)
                / 1000,
            native_writer_acquire_us: self.native_writer_acquire_ns.load(Ordering::Relaxed) / 1000,
            native_stage_us: self.native_stage_ns.load(Ordering::Relaxed) / 1000,
            native_invalidation_us: self.native_invalidation_ns.load(Ordering::Relaxed) / 1000,
            native_upsert_us: self.native_upsert_ns.load(Ordering::Relaxed) / 1000,
            native_authority_us: self.native_authority_ns.load(Ordering::Relaxed) / 1000,
            native_commit_us: self.native_commit_ns.load(Ordering::Relaxed) / 1000,
            native_transaction_hold_us: self.native_transaction_hold_ns.load(Ordering::Relaxed)
                / 1000,
        }
    }
}

fn duration_ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
#[path = "contention_tests.rs"]
mod tests;
