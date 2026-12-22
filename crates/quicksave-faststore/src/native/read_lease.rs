// SPDX-License-Identifier: GPL-3.0-only
//! Per-reader renewal over the serialized native account and managed SDK grant checks.
use super::issue_grant;
use crate::{Binding, Grant, GrantFailure, Operation};
use anyhow::{ensure, Result};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

const READ: [Operation; 3] = [Operation::Get, Operation::Head, Operation::List];
// In addition to Freshness's clock/expiry margin, leave time for config and issuance.
const RENEW_BEFORE: Duration = Duration::from_secs(45);

pub struct ReadLease {
    current: Mutex<Option<Arc<Grant>>>,
    pub(super) binding: Binding,
    pub(super) key: Zeroizing<[u8; 32]>,
}

fn remaining(grant: &Grant, binding: &Binding) -> Result<Duration> {
    ensure!(
        grant.operations.len() == READ.len() && READ.iter().all(|op| grant.operations.contains(op)),
        GrantFailure::TemporaryAccess
    );
    grant.with_credentials(binding, Operation::Get, |s| s.remaining)
}

impl ReadLease {
    pub fn transfer_grant(
        &self,
        backup: bool,
        validate: impl Fn(&[u8; 32]) -> Result<()>,
    ) -> Result<Grant> {
        use Operation::*;
        let prior = self.checkout(&validate)?;
        let operations: &[Operation] = if backup {
            &[
                Get,
                Head,
                List,
                Put,
                CreateMultipart,
                UploadPart,
                CompleteMultipart,
                ListParts,
                AbortMultipart,
                Delete,
            ]
        } else {
            &READ
        };
        let (grant, _) = issue_grant(&self.binding, operations, Some(&self.key), Some(prior), !backup)?;
        validate(&self.key)?;
        Ok(grant)
    }
    pub fn new(grant: Arc<Grant>, binding: &Binding, key: &[u8; 32]) -> Result<Self> {
        remaining(&grant, binding)?;
        Ok(Self {
            current: Mutex::new(Some(grant)),
            binding: binding.clone(),
            key: Zeroizing::new(*key),
        })
    }

    /// Blocking worker only. The returned grant is pinned for this request, not
    /// looked up again at completion. No account lock is held during R2 I/O.
    pub fn checkout(&self, validate: impl Fn(&[u8; 32]) -> Result<()>) -> Result<Arc<Grant>> {
        self.checkout_with(
            || validate(&self.key),
            |prior| {
                let (grant, _) = issue_grant(&self.binding, &READ, Some(&self.key), Some(prior), false)?;
                Ok(grant)
            },
        )
    }

    fn checkout_with(
        &self,
        validate: impl Fn() -> Result<()>,
        issue: impl FnOnce(Arc<Grant>) -> Result<Grant>,
    ) -> Result<Arc<Grant>> {
        let mut slot = self
            .current
            .lock()
            .map_err(|_| GrantFailure::TemporaryAccess)?;
        // Take before dispatch: any error, including an uncertain credential POST,
        // closes this reader rather than allowing a waiting request to replay it.
        let mut grant = slot.take().ok_or(GrantFailure::TemporaryAccess)?;
        if remaining(&grant, &self.binding)? <= RENEW_BEFORE {
            validate()?;
            let next = issue(grant.clone())?;
            validate()?;
            grant
                .freshness
                .remaining(std::time::SystemTime::now(), std::time::Instant::now())?;
            ensure!(
                remaining(&next, &self.binding)? > RENEW_BEFORE,
                GrantFailure::TemporaryAccess
            );
            grant = Arc::new(next);
        }
        *slot = Some(grant.clone());
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::tests::{binding, body, validate};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn synthetic(session: &Arc<()>, ttl: i64) -> Grant {
        let mut g = validate(body(&READ, ttl), &READ).unwrap();
        g.session = Arc::downgrade(session);
        g
    }
    fn reader(session: &Arc<()>) -> ReadLease {
        ReadLease::new(Arc::new(synthetic(session, 90)), &binding(), &[7; 32]).unwrap()
    }
    #[test]
    fn concurrent_renewal_is_single_flight_and_isolated() {
        let session = Arc::new(());
        let lease = reader(&session);
        let other = reader(&session);
        let issues = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        lease
                            .checkout_with(
                                || Ok(()),
                                |_| {
                                    issues.fetch_add(1, Ordering::Relaxed);
                                    Ok(synthetic(&session, 300))
                                },
                            )
                            .unwrap()
                    })
                })
                .collect();
            let grants: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
            assert!(grants.iter().all(|g| Arc::ptr_eq(g, &grants[0])));
            assert!(grants[0]
                .with_credentials(&binding(), Operation::Put, |_| panic!())
                .is_err());
        });
        assert_eq!(issues.load(Ordering::Relaxed), 1);
        assert!(other
            .checkout_with(|| Ok(()), |_| anyhow::bail!("lost response"))
            .is_err());
        assert!(other.checkout_with(|| panic!(), |_| panic!()).is_err());
        assert!(lease.checkout_with(|| panic!(), |_| panic!()).is_ok());
    }
    #[test]
    fn expired_or_disconnected_grants_cannot_start_renewal() {
        let session = Arc::new(());
        let expired = reader(&session);
        let disconnected = reader(&session);
        let prior = expired.current.lock().unwrap().as_ref().unwrap().clone();
        prior
            .freshness
            .remaining(
                std::time::SystemTime::now() + Duration::from_secs(1000),
                std::time::Instant::now(),
            )
            .unwrap_err();
        assert!(expired.checkout_with(|| panic!(), |_| panic!()).is_err());
        drop(session);
        assert!(disconnected
            .checkout_with(|| panic!(), |_| panic!())
            .is_err());
    }

    #[test]
    fn renewal_rejects_drift_short_ttl_and_wider_scope() {
        for case in 0..5 {
            let session = Arc::new(());
            let lease = reader(&session);
            let checks = std::cell::Cell::new(0);
            let result = lease.checkout_with(
                || {
                    checks.set(checks.get() + 1);
                    ensure!(case != 3 || checks.get() != 2, "revision changed");
                    Ok(())
                },
                |_| {
                    let mut next = synthetic(&session, 300);
                    match case {
                        0 => next.binding.device_id.push('x'),
                        1 => next.operations.push(Operation::Put),
                        2 => next = synthetic(&session, 90),
                        4 => next.binding.generation += 1,
                        _ => (),
                    }
                    Ok(next)
                },
            );
            assert!(result.is_err());
            assert!(lease.checkout_with(|| panic!(), |_| panic!()).is_err());
        }
    }
}
