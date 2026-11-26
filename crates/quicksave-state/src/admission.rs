// SPDX-License-Identifier: GPL-3.0-only
//! Commit-scoped authority, distinct from an unlocked metadata projection.
use super::*;

/// Maximum number of exact grants in one locked verification batch.
pub const MAX_GRANT_BATCH: usize = 256;

/// Borrowed authority available only while workspace mutation locks are held.
/// Not cloneable or constructible by consumers. Never retain it across a commit
/// callback or call ordinary WorkspaceStore methods from that callback.
pub struct WorkspaceAdmission<'a> {
    snapshot: &'a WorkspaceReadSnapshot,
}

impl WorkspaceAdmission<'_> {
    /// Guard-aware verification: no workspace operation/state-file relocking.
    pub fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        self.snapshot.verify_grant(kind, scope, grant)
    }

    /// Verify an ordered batch against this admission's already-locked document.
    /// No relocking or reuse of a previous call's verification results.
    pub fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
        check_grant_batch_len(checks.len())?;
        self.snapshot
            .store
            .verify_grant_batch_in_document(&self.snapshot.document, checks)
    }

    /// Read the exact private row from the held transaction, not a browse projection.
    pub fn software_record(&self, id: &str) -> Result<Value> {
        validate_id(id)?;
        let software = self
            .snapshot
            .document
            .software
            .iter()
            .find(|record| record.id == id)
            .context("software not found")?;
        Ok(serde_json::to_value(software)?)
    }

    pub fn app_tracking_policy(&self) -> Result<Option<Value>> {
        let Some(policy) = &self.snapshot.document.settings.app_tracking else {
            return Ok(None);
        };
        let scope = serde_json::to_value(&policy.policy_scope)?;
        if !policy.policy_scope.enabled
            || !self.verify_grant("app_tracking_policy", &scope, &policy.policy_grant)?
        {
            return Ok(None);
        }
        Ok(Some(serde_json::to_value(policy)?))
    }
}

impl WorkspaceStore {
    /// Verify exact `(kind, scope, signature)` tuples under one fresh workspace
    /// lock and document read. Returns a boolean per tuple in input order; any
    /// verification error discards the whole batch. Empty batches do no I/O.
    ///
    /// This is a point-in-time read, not authority to commit or publish after
    /// the locks are released. Use `WorkspaceAdmission::verify_grant_batch`
    /// when verifying inside guarded metadata admission.
    pub fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
        check_grant_batch_len(checks.len())?;
        if checks.is_empty() {
            return Ok(Vec::new());
        }
        self.with_locked_workspace_document(|_, document| {
            self.verify_grant_batch_in_document(&document, checks)
        })
    }

    fn verify_grant_batch_in_document(
        &self,
        document: &WorkspaceDocument,
        checks: &[(&str, &Value, &Value)],
    ) -> Result<Vec<bool>> {
        if checks.is_empty() {
            return Ok(Vec::new());
        }
        let binding = self.encrypted_workspace_binding()?;
        let verified = if document.encrypted_secrets.is_some() {
            // Both callers hold the state lock, so one authenticated map covers
            // this batch only. Verify each MAC and nonce, including duplicates.
            secret_store::with_locked_grant_reads(
                document,
                self.inner.vault.as_ref(),
                &binding,
                |vault| verify_grant_checks(vault, document, checks),
            )?
        } else {
            let batch_key = Mutex::new(None);
            let legacy = UnmigratedSecretAccess {
                legacy: LegacySecretAccess(self.inner.vault.as_ref()),
                device_key: &batch_key,
            };
            verify_grant_checks(&legacy, document, checks)?
        };
        ensure!(
            self.encrypted_workspace_binding()? == binding,
            "native workspace identity changed during grant batch"
        );
        Ok(verified)
    }

    /// Hold both the in-process operation lock and the cross-process state-file
    /// lock through final authority checks, external DB commit AND bookkeeping.
    ///
    /// Global order: Tracker apps -> workspace operation -> state-file -> DB.
    /// Acquire any Tracker admission before entering this method. The callback
    /// must use only the supplied guard for workspace authority and must not
    /// reenter Tracker, WorkspaceStore, or a bridge submission lock it holds.
    /// A snapshot's is_current() is NOT a replacement for this admission.
    ///
    /// Serializes supported workspace APIs (including revoke_grant, policy
    /// replacement and encrypted-vault mutation), not hostile filesystem/vault
    /// writes outside those APIs. No writable secret access is exposed.
    pub fn with_metadata_admission<R>(
        &self,
        commit: impl FnOnce(&WorkspaceAdmission<'_>) -> Result<R>,
    ) -> Result<R> {
        self.with_locked_workspace_document(|_, document| {
            let secret_access = if document.encrypted_secrets.is_some() {
                Some(secret_store::SnapshotSecretAccess::new(
                    &document,
                    self.inner.vault.clone(),
                    self.encrypted_workspace_binding()?,
                )?)
            } else {
                None
            };
            let snapshot = WorkspaceReadSnapshot {
                store: self.clone(),
                document,
                secret_access,
            };
            commit(&WorkspaceAdmission {
                snapshot: &snapshot,
            })
        })
    }

    pub(super) fn with_locked_workspace_document<R>(
        &self,
        read: impl FnOnce(&state_file::LockedState<'_>, WorkspaceDocument) -> Result<R>,
    ) -> Result<R> {
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock()?;
        let document = decode_document(&locked.read()?.context("workspace state disappeared")?)?;
        read(&locked, document)
    }
}

fn check_grant_batch_len(len: usize) -> Result<()> {
    ensure!(
        len <= MAX_GRANT_BATCH,
        "workspace grant batch exceeds limit"
    );
    Ok(())
}

fn verify_grant_checks(
    vault: &dyn SecretAccess,
    document: &WorkspaceDocument,
    checks: &[(&str, &Value, &Value)],
) -> Result<Vec<bool>> {
    let mut verified = Vec::with_capacity(checks.len());
    for &(kind, scope, signature) in checks {
        if !grant_signature_well_formed(signature)? {
            verified.push(false);
            continue;
        }
        // Bound caller input before cloning it into the explicit envelope.
        ensure!(kind.len() <= 64, "authority kind exceeds limit");
        bounded_json(scope, 2 * 1024 * 1024)?;
        let envelope = json!({"kind":kind,"scope":scope});
        let (kind, scope) = normalize_scope(&envelope)?;
        verified.push(
            WorkspaceStore::verified_bound_payload(vault, document, &kind, scope, signature)?
                .is_some(),
        );
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn grant_batch_core_checks_exact_mac_and_current_nonce_without_writes() -> Result<()> {
        let document = WorkspaceDocument::default();
        let vault = MemoryVault::default();
        let access = LegacySecretAccess(&vault);
        let kind = "bundle_index";
        let scope = json!({"softwareId":"synthetic-batch", "digest":"approved"});
        let changed_scope = json!({"softwareId":"synthetic-batch", "digest":"changed"});
        let key = [42; 32];
        let nonce = "01".repeat(32);
        let account = authority_account(kind, &scope)?;
        let payload = json!({"scope":bind_scope(&document, &scope)?, "kind":kind, "nonce":nonce});
        let mut signature = grant::seal(&key, &payload)?;
        signature["kind"] = json!(kind);
        signature["nonce"] = json!(nonce);
        signature["authorityRef"] = json!(account);
        vault.seed(
            QUICKSAVE_VAULT_SERVICE,
            DEVICE_KEY_ACCOUNT,
            &hex::encode(key),
        )?;
        let registry = |nonce: &str| json!({"version":1,"active":true,"nonce":nonce}).to_string();
        vault.seed(QUICKSAVE_VAULT_SERVICE, &account, &registry(&nonce))?;

        let mut forged = signature.clone();
        forged["mac"] = json!("00".repeat(32));
        let checks = [
            (kind, &scope, &signature),
            (kind, &changed_scope, &signature),
            ("tracking", &scope, &signature),
            (kind, &scope, &forged),
            (kind, &scope, &Value::Null),
            (kind, &scope, &signature),
        ];
        assert_eq!(
            verify_grant_checks(&access, &document, &checks)?,
            [true, false, false, false, false, true]
        );
        let log = vault.access_log()?;
        assert_eq!(
            log["reads"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|read| read[1] == account)
                .count(),
            2,
            "even a duplicate tuple must read the durable nonce"
        );
        assert_eq!(log["writes"], json!([]));

        let oversized = json!({"extra":"x".repeat(1024)});
        assert!(
            verify_grant_checks(&access, &document, &[checks[0], (kind, &scope, &oversized)])
                .is_err()
        );
        vault.seed(
            QUICKSAVE_VAULT_SERVICE,
            &account,
            &registry(&"02".repeat(32)),
        )?;
        assert_eq!(
            verify_grant_checks(&access, &document, &checks)?,
            [false; 6]
        );
        vault.deny_access(true)?;
        assert!(verify_grant_checks(&access, &document, &checks).is_err());
        Ok(())
    }

    #[cfg(any(unix, windows))]
    #[test]
    #[cfg_attr(
        windows,
        ignore = "native Windows state fixture requires volume flush permission"
    )]
    fn grant_batch_uses_one_locked_read_and_observes_real_revocation() -> Result<()> {
        for encrypted in [false, true] {
            let temporary = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
            let workspace = temporary.path().join("workspace");
            let vault = MemoryVault::default();
            let writer = WorkspaceStore::open_with_vault(&workspace, Arc::new(vault.clone()))?;
            let scope = json!({"softwareId":"synthetic-batch"});
            let tracking = writer.issue_grant("tracking", &scope)?;
            let discovery = writer.issue_grant("bundle_discovery", &scope)?;
            if encrypted {
                writer.migrate_to_encrypted_state()?;
            }
            let store = WorkspaceStore::open_with_vault(&workspace, Arc::new(vault.clone()))?;
            let checks = [
                ("tracking", &scope, &tracking),
                ("bundle_discovery", &scope, &discovery),
            ];
            let reads = || state_file::TEST_READS.with(std::cell::Cell::get);
            let before = reads();
            let writes = vault.access_log()?["writes"].clone();
            let document = std::fs::read(workspace.join("state.json"))?;
            assert!(store.verify_grant_batch(&[])?.is_empty());
            assert!(store
                .verify_grant_batch(&checks.repeat(MAX_GRANT_BATCH))
                .is_err());
            assert_eq!(reads(), before);

            assert_eq!(store.verify_grant_batch(&checks)?, [true, true]);
            assert_eq!(reads() - before, 1);
            let before = reads();
            store.with_metadata_admission(|admission| {
                assert_eq!(admission.verify_grant_batch(&checks)?, [true, true]);
                assert_eq!(reads() - before, 1);
                Ok(())
            })?;
            store.with_metadata_verification_snapshot(|| {
                let before = reads();
                assert_eq!(store.verify_grant_batch(&checks)?, [true, true]);
                assert_eq!(reads() - before, 1, "batch must not use the projection");
                Ok(())
            })?;
            assert_eq!(std::fs::read(workspace.join("state.json"))?, document);
            assert_eq!(vault.access_log()?["writes"], writes);
            assert!(store.inner.verified_grants.lock().unwrap().is_empty());

            writer.revoke_grant("tracking", &scope)?;
            let before = reads();
            assert_eq!(store.verify_grant_batch(&checks)?, [false, true]);
            assert_eq!(reads() - before, 1);
        }
        Ok(())
    }

    #[test]
    fn admission_serializes_precommit_revocation_through_bookkeeping() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let store = WorkspaceStore::open_with_vault(
            &temporary.path().join("workspace"),
            Arc::new(MemoryVault::default()),
        )?;
        let scope = json!({"softwareId":"synthetic-admission"});
        let grant = store.issue_grant("tracking", &scope)?;
        let (attempting, attempted) = mpsc::sync_channel(0);
        let (finished, completion) = mpsc::sync_channel(1);
        let writer = store.clone();
        let writer_scope = scope.clone();
        let thread = store.with_metadata_admission(|admission| {
            assert!(admission.verify_grant("tracking", &scope, &grant)?);
            // The contender proves the actual mutex is held before attempting
            // the public revocation API; no sleep decides the ordering.
            let thread = std::thread::spawn(move || {
                assert!(matches!(
                    writer.inner.operation.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                attempting.send(()).unwrap();
                let result = writer.revoke_grant("tracking", &writer_scope);
                finished.send(result).unwrap();
            });
            attempted.recv_timeout(Duration::from_secs(5))?;
            assert!(matches!(
                completion.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
            // Deterministic precommit boundary, then simulated DB bookkeeping.
            // Actual DB rollback/commit belongs to the bridge integration test.
            assert!(admission.verify_grant("tracking", &scope, &grant)?);
            assert!(matches!(
                completion.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
            Ok(thread)
        })?;
        completion.recv_timeout(Duration::from_secs(5))??;
        thread.join().unwrap();
        assert!(!store.verify_grant("tracking", &scope, &grant)?);
        Ok(())
    }
}
