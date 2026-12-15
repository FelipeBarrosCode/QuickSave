// SPDX-License-Identifier: GPL-3.0-only
use super::{invalid, ReleasePermit};
use noland_state_core::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskKind {
    LocalPayload,
    SealedPack,
    DownloadCache,
    Journal,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUsage {
    /// Allocated bytes plus outstanding reservations (never logical file sizes).
    pub charged: u64,
    pub allocated: u64,
    pub reserved_unwritten: u64,
    pub peak: u64,
    pub objects: usize,
}
struct Charge {
    kind: DiskKind,
    reserved: u64,
    allocated: u64,
    leased: bool,
}
struct Ledger {
    limit: u64,
    // Wider totals keep even a faulty native allocation report accounted without
    // overflow. Incremental totals avoid scanning every retained chunk per write.
    charged: u128,
    allocated: u128,
    peak: u64,
    max_artifacts: u32,
    objects: BTreeMap<Uuid, Charge>,
    retired: BTreeSet<Uuid>,
}

/// Shared across capture, pack sealing, retry and restore/download caches.
/// Dropping a lease NEVER frees its charge: an orphan remains on disk until a
/// native owner proves release. Reconstruct charges from owned inventory before
/// admitting writes after restart. Unknown artifacts must not be swept.
#[derive(Clone)]
pub struct DiskBudget {
    operation: Uuid,
    inner: Arc<Mutex<Ledger>>,
}
impl DiskBudget {
    pub fn new(operation: Uuid, limit: u64, max_artifacts: u32) -> Result<Self> {
        if operation.is_nil() || limit == 0 || max_artifacts == 0 || max_artifacts > 1_000_000 {
            return Err(invalid("invalid disk budget"));
        }
        Ok(Self {
            operation,
            inner: Arc::new(Mutex::new(Ledger {
                limit,
                charged: 0,
                allocated: 0,
                peak: 0,
                max_artifacts,
                objects: BTreeMap::new(),
                retired: BTreeSet::new(),
            })),
        })
    }
    pub fn operation(&self) -> Uuid {
        self.operation
    }
    pub fn max_artifacts(&self) -> u32 {
        self.inner.lock().expect("disk ledger").max_artifacts
    }
    pub fn limit(&self) -> u64 {
        self.inner.lock().expect("disk ledger").limit
    }
    pub fn usage(&self) -> DiskUsage {
        let l = self.inner.lock().expect("disk ledger");
        let allocated = clamp(l.allocated);
        let charged = clamp(l.charged);
        DiskUsage {
            charged,
            allocated,
            reserved_unwritten: clamp(l.charged - l.allocated),
            peak: l.peak,
            objects: l.objects.len(),
        }
    }
    pub(super) fn validate_local(&self, artifact: Uuid, object_bytes: u64) -> Result<()> {
        let l = self.inner.lock().expect("disk ledger");
        let c = l
            .objects
            .get(&artifact)
            .ok_or_else(|| invalid("local backing has no operation disk reservation"))?;
        if c.kind != DiskKind::LocalPayload || c.reserved.max(c.allocated) < object_bytes {
            return Err(invalid("local backing disk reservation mismatch"));
        }
        Ok(())
    }
    pub fn reserve(&self, artifact: Uuid, kind: DiskKind, bytes: u64) -> Result<DiskLease> {
        let mut l = self.inner.lock().expect("disk ledger");
        if artifact.is_nil()
            || l.objects.contains_key(&artifact)
            || l.retired.contains(&artifact)
            || l.objects.len() + l.retired.len() >= l.max_artifacts as usize
        {
            return Err(invalid("duplicate/invalid disk owner"));
        }
        let total = l.charged + u128::from(bytes);
        if total > u128::from(l.limit) {
            return Err(invalid("operation disk budget exhausted"));
        }
        l.objects.insert(
            artifact,
            Charge {
                kind,
                reserved: bytes,
                allocated: 0,
                leased: true,
            },
        );
        l.charged = total;
        l.peak = l.peak.max(clamp(total));
        Ok(DiskLease {
            budget: self.clone(),
            artifact,
            released: false,
        })
    }
    /// Reattach a charge after its Rust owner was dropped. This grants accounting
    /// ownership only; independently verify the exact native artifact before use.
    pub fn resume_lease(&self, artifact: Uuid) -> Result<DiskLease> {
        let mut l = self.inner.lock().expect("disk ledger");
        let c = l
            .objects
            .get_mut(&artifact)
            .ok_or_else(|| invalid("unknown disk owner"))?;
        if c.leased {
            return Err(invalid("disk lease still live"));
        }
        c.leased = true;
        Ok(DiskLease {
            budget: self.clone(),
            artifact,
            released: false,
        })
    }
}

fn clamp(bytes: u128) -> u64 {
    bytes.min(u128::from(u64::MAX)) as u64
}

pub struct DiskLease {
    budget: DiskBudget,
    artifact: Uuid,
    released: bool,
}
impl Drop for DiskLease {
    fn drop(&mut self) {
        if let Some(c) = self
            .budget
            .inner
            .lock()
            .expect("disk ledger")
            .objects
            .get_mut(&self.artifact)
        {
            c.leased = false;
        }
    }
}
impl DiskLease {
    pub fn artifact(&self) -> Uuid {
        self.artifact
    }
    pub(super) fn budget(&self) -> DiskBudget {
        self.budget.clone()
    }
    pub fn operation(&self) -> Uuid {
        self.budget.operation
    }
    pub fn kind(&self) -> Result<DiskKind> {
        self.budget
            .inner
            .lock()
            .expect("disk ledger")
            .objects
            .get(&self.artifact)
            .map(|c| c.kind)
            .ok_or_else(|| invalid("released disk lease"))
    }
    pub fn reserved(&self) -> u64 {
        self.budget
            .inner
            .lock()
            .expect("disk ledger")
            .objects
            .get(&self.artifact)
            .map_or(0, |c| c.reserved.max(c.allocated))
    }
    /// Must precede allocation. The bound includes filesystem block/metadata
    /// effects as reported by the native adapter, not merely logical byte length.
    pub fn resize(&mut self, bytes: u64) -> Result<()> {
        let mut l = self.budget.inner.lock().expect("disk ledger");
        let c = l
            .objects
            .get(&self.artifact)
            .ok_or_else(|| invalid("released disk lease"))?;
        let next = bytes.max(c.allocated);
        let total = l.charged - u128::from(c.reserved.max(c.allocated)) + u128::from(next);
        if total > u128::from(l.limit) {
            return Err(invalid("operation disk budget exhausted"));
        }
        l.objects.get_mut(&self.artifact).expect("charge").reserved = next;
        l.charged = total;
        l.peak = l.peak.max(clamp(total));
        Ok(())
    }
    /// An underestimated allocation poisons admission by charging the observed
    /// excess before returning an error. Never hide an ENOSPC/partial-write cost.
    pub fn reconcile(&mut self, allocated: u64) -> Result<()> {
        let mut l = self.budget.inner.lock().expect("disk ledger");
        let c = l
            .objects
            .get_mut(&self.artifact)
            .ok_or_else(|| invalid("released disk lease"))?;
        let exceeded = allocated > c.reserved;
        let old_allocated = c.allocated;
        let old_charge = c.reserved.max(c.allocated);
        c.allocated = allocated;
        let new_charge = c.reserved.max(c.allocated);
        l.allocated = l.allocated - u128::from(old_allocated) + u128::from(allocated);
        l.charged = l.charged - u128::from(old_charge) + u128::from(new_charge);
        l.peak = l.peak.max(clamp(l.charged));
        if exceeded || l.charged > u128::from(l.limit) {
            return Err(invalid("native allocation exceeded reservation"));
        }
        Ok(())
    }
    /// Explicit native identity-checked release only. For plaintext a permit is
    /// additionally required, proving no durable references or replay pins remain.
    /// Callback success must include closing all allocation-holding handles and
    /// native release barriers, not just unlinking an open file. Callback failure
    /// retains the charge; no Drop implementation deletes data.
    pub fn release_owned(
        &mut self,
        permit: Option<&ReleasePermit>,
        release: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        if self.released {
            return Err(invalid("already released"));
        }
        if self.kind()? == DiskKind::LocalPayload
            && !permit.is_some_and(|p| p.matches(self.operation(), self.artifact))
        {
            return Err(invalid("local release requires durable eligibility"));
        }
        release()?;
        let mut l = self.budget.inner.lock().expect("disk ledger");
        let c = l.objects.remove(&self.artifact).expect("live disk lease");
        l.charged -= u128::from(c.reserved.max(c.allocated));
        l.allocated -= u128::from(c.allocated);
        l.retired.insert(self.artifact);
        self.released = true;
        Ok(())
    }
    /// Cancel an unused creation reservation. Native code must prove the exact
    /// pre-admitted object was never created and its name remains absent.
    pub fn release_uncreated(&mut self, verify_absent: impl FnOnce() -> Result<()>) -> Result<()> {
        {
            let ledger = self.budget.inner.lock().expect("disk ledger");
            let charge = ledger
                .objects
                .get(&self.artifact)
                .ok_or_else(|| invalid("released disk lease"))?;
            if self.released || charge.allocated != 0 {
                return Err(invalid("created object cannot cancel its reservation"));
            }
        }
        verify_absent()?;
        let mut ledger = self.budget.inner.lock().expect("disk ledger");
        let charge = ledger
            .objects
            .remove(&self.artifact)
            .expect("live disk lease");
        ledger.charged -= u128::from(charge.reserved);
        ledger.retired.insert(self.artifact);
        self.released = true;
        Ok(())
    }
}
