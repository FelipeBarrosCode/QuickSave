// SPDX-License-Identifier: GPL-3.0-only
//! Local tracking requires a signing key, not bulk cloud-credential import.
use crate::{
    decode_document,
    encrypted_vault::VaultContents,
    migration::{MigrationCondition, MigrationStage},
    pending_legacy::{PendingLegacy, PENDING_LEGACY_ACCOUNT},
    secret_store::{LockedSecretAccess, VaultIntegrityFailure, ENCRYPTED_VAULT_ACCOUNT},
    vault::{ApprovedMigrationVault, NativeVaultFailure, SessionVaultGate, MAX_VAULT_ACCOUNTS},
    WorkspaceStore, DEVICE_KEY_ACCOUNT, QUICKSAVE_VAULT_SERVICE,
};
use anyhow::{ensure, Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "local_tracking_setup_tests.rs"]
mod tests;

impl WorkspaceStore {
    pub fn is_workspace_binding_error(error: &anyhow::Error) -> bool {
        matches!(
            error.downcast_ref::<VaultIntegrityFailure>(),
            Some(VaultIntegrityFailure::DifferentWorkspace)
        )
    }

    fn verify_encrypted_storage_access(&self) -> Result<()> {
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock()?;
        let _access = LockedSecretAccess::new(
            &locked,
            self.inner.vault.as_ref(),
            self.encrypted_workspace_binding()?,
        )?;
        Ok(())
    }

    /// One active native item, no legacy inventory or cloud/session construction.
    /// Ordinary NativeVault makes this check noninteractive on macOS.
    pub fn encrypted_storage_readiness(&self) -> Result<Value> {
        Ok(Self::project_encrypted_storage_readiness(
            self.verify_encrypted_storage_access(),
        ))
    }

    pub(crate) fn project_encrypted_storage_readiness(result: Result<()>) -> Value {
        match result {
            Ok(()) => json!({"ready":true}),
            Err(error) => {
                let issue_code =
                    if let Some(failure) = error.downcast_ref::<VaultIntegrityFailure>() {
                        failure.code()
                    } else if error
                        .downcast_ref::<NativeVaultFailure>()
                        .is_some_and(|failure| failure.authorization_required())
                    {
                        "authorization_required"
                    } else {
                        "unavailable"
                    };
                json!({"ready":false,"issueCode":issue_code})
            }
        }
    }

    pub fn authorize_tracking_storage_scoped(
        &self,
        generation: u64,
        identity: &str,
    ) -> Result<Value> {
        self.access_tracking_storage(generation, identity, false)
    }

    pub fn reconnect_workspace_scoped(&self, generation: u64, identity: &str) -> Result<Value> {
        self.access_tracking_storage(generation, identity, true)
    }

    fn access_tracking_storage(
        &self,
        generation: u64,
        identity: &str,
        reconnect: bool,
    ) -> Result<Value> {
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock().context(MigrationStage::LoadState)?;
        let bytes = locked
            .read()
            .context(MigrationStage::LoadState)?
            .context("workspace state disappeared")
            .context(MigrationStage::LoadState)?;
        let document = decode_document(&bytes).context(MigrationStage::LoadState)?;
        let binding = self
            .encrypted_workspace_binding()
            .context(MigrationStage::LoadState)?;
        ensure!(
            generation == document.generation && identity == hex::encode(binding),
            MigrationCondition::ScopeChanged
        );
        let vault = self.inner.vault.as_ref();
        if reconnect {
            LockedSecretAccess::reconnect(&locked, vault, binding, document)
        } else {
            LockedSecretAccess::new(&locked, vault, binding).map(drop)
        }
        .map_err(|error| MigrationStage::VerifyAnchor.attach(error))?;
        Ok(json!({"ready":true,"trackingStarted":false,"legacyCredentialImport":false}))
    }

    /// Private interactive backend cannot escape into background workers.
    /// Confirm that normal noninteractive access works before reporting ready.
    pub fn authorize_tracking_storage_with_native_authorization(
        directory: &Path,
        generation: u64,
        identity: &str,
    ) -> Result<Value> {
        Self::access_with_native_authorization(directory, generation, identity, false)
    }

    pub fn reconnect_workspace_with_native_authorization(
        directory: &Path,
        generation: u64,
        identity: &str,
    ) -> Result<Value> {
        Self::access_with_native_authorization(directory, generation, identity, true)
    }

    fn access_with_native_authorization(
        directory: &Path,
        generation: u64,
        identity: &str,
        reconnect: bool,
    ) -> Result<Value> {
        let backing = Arc::new(SessionVaultGate::new(Arc::new(ApprovedMigrationVault)));
        let interactive =
            Self::open_inner(directory, backing, false).context(MigrationStage::LoadState)?;
        interactive.access_tracking_storage(generation, identity, reconnect)?;
        let normal = Self::open(directory).context(MigrationStage::LoadState)?;
        normal
            .verify_encrypted_storage_access()
            .map_err(|error| MigrationStage::VerifyAnchor.attach(error))?;
        Ok(json!({"ready":true,"trackingStarted":false,"legacyCredentialImport":false}))
    }

    /// Native-ticket entry point; only this one action can request the existing
    /// signing-key authorization. No cloud/provider/repository value is read.
    pub fn setup_local_tracking_with_native_authorization(
        directory: &Path,
        generation: u64,
        identity: &str,
    ) -> Result<Value> {
        let backing = Arc::new(SessionVaultGate::new(Arc::new(ApprovedMigrationVault)));
        let store =
            Self::open_inner(directory, backing, false).context(MigrationStage::LoadState)?;
        store.setup_local_tracking_scoped(generation, identity)
    }

    /// Injected/native implementation after explicit local-setup approval.
    pub fn setup_local_tracking_scoped(&self, generation: u64, identity: &str) -> Result<Value> {
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock().context(MigrationStage::LoadState)?;
        let bytes = locked
            .read()
            .context(MigrationStage::LoadState)?
            .context("workspace state disappeared")
            .context(MigrationStage::LoadState)?;
        let mut document = decode_document(&bytes).context(MigrationStage::LoadState)?;
        let binding = self
            .encrypted_workspace_binding()
            .context(MigrationStage::LoadState)?;
        ensure!(
            generation == document.generation && identity == hex::encode(binding),
            MigrationCondition::ScopeChanged
        );
        ensure!(
            document.encrypted_secrets.is_none(),
            MigrationCondition::AlreadyEncrypted
        );
        let next_generation = generation
            .checked_add(1)
            .context("state generation exhausted")
            .context(MigrationStage::PrepareEncrypted)?;
        let vault = self.inner.vault.as_ref();
        if vault
            .read(QUICKSAVE_VAULT_SERVICE, ENCRYPTED_VAULT_ACCOUNT)
            .context(MigrationStage::CheckNativeAnchor)?
            .is_some()
        {
            return Err(MigrationStage::CheckNativeAnchor
                .attach(MigrationCondition::MissingEncryptedState.into()));
        }
        let mut accounts = vault
            .accounts(QUICKSAVE_VAULT_SERVICE)
            .context(MigrationStage::Inventory)?;
        accounts.sort();
        ensure!(
            accounts.len() <= MAX_VAULT_ACCOUNTS
                && accounts.windows(2).all(|pair| pair[0] < pair[1])
                && !accounts
                    .iter()
                    .any(|account| account == ENCRYPTED_VAULT_ACCOUNT
                        || account == PENDING_LEGACY_ACCOUNT),
            MigrationStage::Inventory
        );
        let mut contents = VaultContents {
            entries: BTreeMap::new(),
        };
        let has_existing_signer = accounts.iter().any(|account| account == DEVICE_KEY_ACCOUNT);
        let encoded = if has_existing_signer {
            let encoded = vault
                .read(QUICKSAVE_VAULT_SERVICE, DEVICE_KEY_ACCOUNT)
                .context(MigrationStage::ReadLocalSigner)?
                .ok_or(MigrationCondition::SourceChanged)
                .context(MigrationStage::ReadLocalSigner)?;
            crate::decode_key(&encoded).map_err(|_| {
                MigrationStage::ReadLocalSigner
                    .attach(MigrationCondition::InvalidLocalSigner.into())
            })?;
            encoded
        } else {
            let mut key = Zeroizing::new([0u8; 32]);
            OsRng
                .try_fill_bytes(key.as_mut())
                .map_err(|_| anyhow::anyhow!("local signing randomness unavailable"))
                .context(MigrationStage::PrepareEncrypted)?;
            Zeroizing::new(hex::encode(key.as_ref()))
        };
        // Revalidate ONLY the signing key and account metadata. Cloud secrets
        // are not fetched, probed for readability, or treated as absent.
        let mut observed = vault
            .accounts(QUICKSAVE_VAULT_SERVICE)
            .context(MigrationStage::VerifyInventory)?;
        observed.sort();
        ensure!(
            accounts == observed,
            MigrationStage::VerifyInventory.attach(MigrationCondition::SourceChanged.into())
        );
        if has_existing_signer {
            let verified = vault
                .read(QUICKSAVE_VAULT_SERVICE, DEVICE_KEY_ACCOUNT)
                .context(MigrationStage::VerifyLocalSigner)?
                .ok_or(MigrationCondition::SourceChanged)
                .context(MigrationStage::VerifyLocalSigner)?;
            ensure!(
                verified.as_str() == encoded.as_str(),
                MigrationStage::VerifyLocalSigner.attach(MigrationCondition::SourceChanged.into())
            );
        }
        contents
            .entries
            .insert(DEVICE_KEY_ACCOUNT.into(), encoded.as_str().into());
        let remaining = accounts
            .iter()
            .filter(|account| account.as_str() != DEVICE_KEY_ACCOUNT)
            .cloned()
            .collect::<Vec<_>>();
        let deferred = remaining.len();
        if !remaining.is_empty() {
            PendingLegacy::new(accounts, remaining)
                .and_then(|pending| pending.install(&mut contents))
                .context(MigrationStage::PrepareEncrypted)?;
        }
        let access = LockedSecretAccess::initialize(
            &locked,
            vault,
            self.encrypted_workspace_binding()
                .context(MigrationStage::PrepareEncrypted)?,
            contents,
        )
        .map_err(|error| MigrationStage::PrepareEncrypted.attach(error))?;
        document.generation = next_generation;
        access
            .publish_metadata(&document)
            .map_err(|error| MigrationStage::PublishMetadata.attach(error))?;
        *self
            .inner
            .device_key
            .lock()
            .map_err(|_| anyhow::anyhow!("device cache poisoned"))? = None;
        self.inner
            .verified_grants
            .lock()
            .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?
            .clear();
        crate::metadata_verification::invalidate(self);
        Ok(json!({"format":"encrypted_state","localTrackingSetup":true,
            "legacyCredentialsDeferred":deferred,"trackingStarted":false,
            "cloudOrUploadStarted":false,"oldCredentialValuesChanged":false}))
    }
}
