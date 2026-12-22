// SPDX-License-Identifier: GPL-3.0-only
//! Native workspace settings and vault-bound authority. See README.md for the
//! cross-component API and explicit native-consent requirements.

mod admission;
mod cold_grants;
// Verbatim portable JWE contract from No Land's services/shared_storage.
mod connection_token;
mod connection_transfer;
mod encrypted_vault;
mod faststore;
pub use faststore::{FastStoreKeyCandidate, ManagedAccess};
mod grant;
mod import;
mod lifecycle;
mod local_tracking_setup;
mod metadata_verification;
mod migration;
mod model;
mod pending_legacy;

/// Native adapters may distinguish a deliberately deferred legacy authority
/// from a missing/revoked value or an OS vault failure. Never inspect error text.
pub fn is_legacy_credential_deferred(error: &anyhow::Error) -> bool {
    error.is::<pending_legacy::LegacyCredentialDeferred>()
}
mod provider;
mod secret_store;
mod state_file;
mod tracking_reconcile;
mod vault;

pub use admission::{WorkspaceAdmission, MAX_GRANT_BATCH};
pub use cold_grants::NewTrackingBundleGrants;
pub use lifecycle::{NativeOAuthProfile, NativeRecoveryExport};
pub use metadata_verification::MetadataProjectionChanged;
#[cfg(windows)]
pub use migration::WindowsStorageInspection;
pub use migration::{migration_error_message, MigrationStage};
pub use model::{
    AppTrackingBaseDirectory, AppTrackingIdentityPolicy, AppTrackingPolicyScope,
    AppTrackingSettings, BackupDestinationState, NativeFileStampID, ProviderRecord,
    ScopeProviderId, StateAutoEnrollment, StateRoot, StateSoftware, WorkspaceDocument,
    WorkspaceSettings,
};
pub use provider::ProviderSetup;
pub use quicksave_faststore::{mac_staging_profile, MacStagingProfile};
pub use tracking_reconcile::{TrackingReconcileBuilder, TrackingReconcileSigner};
pub use vault::{
    fresh_mac_workspace, CredentialVault, MemoryVault, NativeVault, DEVICE_KEY_ACCOUNT,
    QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT,
};

use anyhow::{bail, ensure, Context, Result};
use provider::{
    fields_from_value, parse_kind, validate_credentials, validate_fields, SecretProfile,
};
use rand::{rngs::OsRng, RngCore};
use secret_store::{LegacySecretAccess, SecretAccess};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use zeroize::{Zeroize, Zeroizing};

/// Native bridge input ONLY. Deliberately not Debug, Clone, or Serialize.
/// Its public fields satisfy the native Rust contract, not an IPC DTO.
pub struct ProviderAccess {
    pub managed: Option<ManagedAccess>,
    pub provider_id: String,
    pub session: Value,
    pub repository_key: [u8; 32],
    pub read_only: bool,
}

impl ProviderAccess {
    /// Native-only performance metadata, not credentials. Consume before the
    /// source session is decoded; source RPC's performance_mode owns the original
    /// CPU/memory/provider-aware profile. No new per-object config is created.
    pub fn transfer_policy(&self) -> Value {
        self.session
            .get("native_transfer_policy")
            .cloned()
            .unwrap_or(Value::Null)
    }
}

impl Drop for ProviderAccess {
    fn drop(&mut self) {
        self.repository_key.zeroize();
        zeroize_json(&mut self.session);
    }
}

struct Inner {
    file: state_file::StateFile,
    operation: Mutex<()>,
    vault: Arc<dyn CredentialVault>,
    // Legacy device keys only. Encrypted contexts never read this cache, and the
    // native encrypted-anchor absence is checked before every legacy cache use.
    device_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    verified_grants: Mutex<BTreeMap<String, (String, String)>>,
    data_directory: PathBuf,
    data_root: quicksave_platform::SafeRoot,
}

#[derive(Clone)]
pub struct WorkspaceStore {
    inner: Arc<Inner>,
}

/// Request-scoped native metadata view. Do not retain between UI requests or
/// use instead of fresh publication guards. All MAC/nonce checks remain real;
/// only repeated whole-state reads are removed.
pub struct WorkspaceReadSnapshot {
    store: WorkspaceStore,
    document: WorkspaceDocument,
    secret_access: Option<secret_store::SnapshotSecretAccess>,
}

/// The legacy native vault is used only when the persisted document has not
/// explicitly migrated. This adapter imposes no Send/Sync bound on lock access.
struct UnmigratedSecretAccess<'a> {
    legacy: LegacySecretAccess<'a>,
    device_key: &'a Mutex<Option<Zeroizing<[u8; 32]>>>,
}
impl UnmigratedSecretAccess<'_> {
    fn ensure_unmigrated(&self) -> Result<()> {
        ensure!(
            self.legacy
                .0
                .read(
                    QUICKSAVE_VAULT_SERVICE,
                    secret_store::ENCRYPTED_VAULT_ACCOUNT
                )?
                .is_none(),
            "encrypted native vault exists; refusing legacy-state rollback"
        );
        Ok(())
    }
}
impl SecretAccess for UnmigratedSecretAccess<'_> {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
        self.ensure_unmigrated()?;
        if service == QUICKSAVE_VAULT_SERVICE && account == DEVICE_KEY_ACCOUNT {
            let mut cache = self
                .device_key
                .lock()
                .map_err(|_| anyhow::anyhow!("device key cache poisoned"))?;
            if let Some(key) = cache.as_ref() {
                return Ok(Some(Zeroizing::new(hex::encode(key.as_ref()))));
            }
            let value = self.legacy.read(service, account)?;
            if let Some(encoded) = &value {
                *cache = Some(decode_key(encoded)?);
            }
            return Ok(value);
        }
        self.legacy.read(service, account)
    }
    fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
        self.ensure_unmigrated()?;
        if service == QUICKSAVE_VAULT_SERVICE && account == DEVICE_KEY_ACCOUNT {
            *self
                .device_key
                .lock()
                .map_err(|_| anyhow::anyhow!("device key cache poisoned"))? = None;
        }
        self.legacy.write(service, account, value)
    }
    fn delete(&self, service: &str, account: &str) -> Result<()> {
        self.ensure_unmigrated()?;
        if service == QUICKSAVE_VAULT_SERVICE && account == DEVICE_KEY_ACCOUNT {
            *self
                .device_key
                .lock()
                .map_err(|_| anyhow::anyhow!("device key cache poisoned"))? = None;
        }
        self.legacy.delete(service, account)
    }
}
impl WorkspaceReadSnapshot {
    fn with_secret_access<R>(
        &self,
        read: impl FnOnce(&dyn SecretAccess) -> Result<R>,
    ) -> Result<R> {
        // Recheck the retained native root without reopening state.json. Frozen
        // metadata grants still read the persistent native anchor on EVERY call.
        self.store.encrypted_workspace_binding()?;
        match &self.secret_access {
            Some(access) => read(access),
            None => read(&UnmigratedSecretAccess {
                legacy: LegacySecretAccess(self.store.inner.vault.as_ref()),
                device_key: &self.store.inner.device_key,
            }),
        }
    }

    pub fn verify_grant(&self, kind: &str, scope: &Value, signature: &Value) -> Result<bool> {
        if !grant_signature_well_formed(signature)? {
            return Ok(false);
        }
        self.with_secret_access(|vault| {
            self.store.verify_bound(
                vault,
                &self.document,
                &json!({"kind":kind,"scope":scope}),
                signature,
            )
        })
    }
    pub fn software_records(&self) -> &[StateSoftware] {
        &self.document.software
    }

    pub fn verify_tracking_grant(&self, software_id: &str) -> Result<bool> {
        let software = self
            .document
            .software
            .iter()
            .find(|software| software.id == software_id)
            .context("software not found")?;
        let Some(signature) = &software.tracking_grant else {
            return Ok(false);
        };
        if !grant_signature_well_formed(signature)? {
            return Ok(false);
        }
        self.with_secret_access(|vault| {
            self.store
                .verify_tracking_in_document(vault, &self.document, software_id)
        })
    }
    /// Optional end-of-read validation, comparing decoded content rather than
    /// trusting an attacker-editable generation counter. Not a long-lived cache.
    pub fn is_current(&self) -> Result<bool> {
        self.store.encrypted_workspace_binding()?;
        Ok(self.store.document()? == self.document)
    }
}

impl WorkspaceStore {
    /// Creates/loads only private settings. No native vault reads on open.
    pub fn open(data_dir: &Path) -> Result<Self> {
        Self::open_with_vault(
            data_dir,
            Arc::new(vault::SessionVaultGate::new(Arc::new(NativeVault))),
        )
    }

    pub fn open_with_vault(data_dir: &Path, vault: Arc<dyn CredentialVault>) -> Result<Self> {
        let store = Self {
            inner: Arc::new(Inner {
                file: state_file::StateFile::open(data_dir)?,
                operation: Mutex::new(()),
                vault,
                device_key: Mutex::new(None),
                verified_grants: Mutex::new(BTreeMap::new()),
                data_directory: data_dir.to_path_buf(),
                data_root: quicksave_platform::SafeRoot::open(data_dir)?,
            }),
        };
        // Initial publication is under the same OS lock as every later update.
        let _operation = store
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = store.inner.file.lock()?;
        match locked.read()? {
            Some(bytes) => {
                decode_document(&bytes)?;
            }
            None => {
                locked.replace(&encode_document(&WorkspaceDocument::default())?)?;
            }
        }
        drop(locked);
        drop(_operation);
        Ok(store)
    }

    /// Trusted native closure only. Reload under flock, preserve concurrent
    /// changes, validate, and skip durable replacement for identical updates.
    pub fn transaction<R>(
        &self,
        update: impl FnOnce(&mut WorkspaceDocument) -> Result<R>,
    ) -> Result<R> {
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock()?;
        let bytes = locked.read()?.context("workspace state disappeared")?;
        let mut document = decode_document(&bytes)?;
        let before = document.clone();
        let result = update(&mut document)?;
        ensure!(
            document.encrypted_secrets == before.encrypted_secrets,
            "metadata transactions cannot replace encrypted secrets"
        );
        ensure!(
            document.generation == before.generation,
            "transaction cannot replace the state generation"
        );
        document.validate()?;
        if document != before {
            metadata_verification::invalidate(self);
            document.generation = before
                .generation
                .checked_add(1)
                .context("state generation exhausted")?;
            ensure!(
                locked.read()?.as_deref() == Some(bytes.as_slice()),
                "workspace state changed during transaction"
            );
            locked.replace(&encode_document(&document)?)?;
        }
        Ok(result)
    }

    /// Secret operations borrow this already-held OS lock. Each encrypted
    /// mutation is independently durable, even when the metadata closure fails.
    fn transaction_with_secrets<R>(
        &self,
        update: impl FnOnce(&mut WorkspaceDocument, &dyn SecretAccess) -> Result<R>,
    ) -> Result<R> {
        self.transaction_with_secrets_if(&|| true, update)?
            .context("unconditional workspace commit was rejected")
    }

    fn transaction_with_secrets_if<R>(
        &self,
        is_current: &dyn Fn() -> bool,
        update: impl FnOnce(&mut WorkspaceDocument, &dyn SecretAccess) -> Result<R>,
    ) -> Result<Option<R>> {
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock()?;
        let bytes = locked.read()?.context("workspace state disappeared")?;
        let mut document = decode_document(&bytes)?;
        let before = document.clone();
        let binding = self.encrypted_workspace_binding()?;
        let access = if document.encrypted_secrets.is_some() {
            // No native anchor, decrypted key or mutable secret state is cached.
            self.inner
                .verified_grants
                .lock()
                .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?
                .clear();
            Some(crate::secret_store::LockedSecretAccess::new(
                &locked,
                self.inner.vault.as_ref(),
                binding,
            )?)
        } else {
            None
        };
        let legacy = UnmigratedSecretAccess {
            legacy: LegacySecretAccess(self.inner.vault.as_ref()),
            device_key: &self.inner.device_key,
        };
        let vault: &dyn SecretAccess = match &access {
            Some(access) => access,
            None => &legacy,
        };
        let result = update(&mut document, vault)?;
        ensure!(
            self.encrypted_workspace_binding()? == binding,
            "native workspace identity changed during secret access"
        );
        ensure!(
            document.generation == before.generation,
            "transaction cannot replace the state generation"
        );
        ensure!(
            document.encrypted_secrets == before.encrypted_secrets,
            "secret transaction cannot replace encrypted envelopes directly"
        );
        document.validate()?;
        if document != before {
            metadata_verification::invalidate(self);
            document.generation = before
                .generation
                .checked_add(1)
                .context("state generation exhausted")?;
            if let Some(access) = access {
                // Merges the freshest durable slots, never the closure's old copy.
                if !access.publish_metadata_if(&document, is_current)? {
                    return Ok(None);
                }
            } else {
                // A new read is mandatory before every state-file replacement.
                ensure!(
                    locked.read()?.as_deref() == Some(bytes.as_slice()),
                    "workspace state changed during transaction"
                );
                let encoded = encode_document(&document)?;
                if !is_current() {
                    return Ok(None);
                }
                locked.replace(&encoded)?;
            }
        } else if !is_current() {
            return Ok(None);
        }
        Ok(Some(result))
    }

    pub(crate) fn encrypted_workspace_binding(&self) -> Result<[u8; 32]> {
        Self::encrypted_workspace_binding_for(&self.inner.data_root)
    }

    fn encrypted_workspace_binding_for(root: &quicksave_platform::SafeRoot) -> Result<[u8; 32]> {
        let identity = root.identity()?;
        let mut digest = Sha256::new();
        digest.update(b"QuickSave/encrypted-secrets/workspace/v1\0");
        digest.update(identity.device.to_le_bytes());
        digest.update(identity.file_id[0].to_le_bytes());
        digest.update(identity.file_id[1].to_le_bytes());
        Ok(digest.finalize().into())
    }

    /// A retained metadata snapshot never supplies secret authority. Validate it
    /// against a fresh locked document before loading the current native anchor.
    fn with_snapshot_secrets<R>(
        &self,
        snapshot: &WorkspaceDocument,
        read: impl FnOnce(&dyn SecretAccess) -> Result<R>,
    ) -> Result<R> {
        if snapshot.encrypted_secrets.is_none() {
            return read(&UnmigratedSecretAccess {
                legacy: LegacySecretAccess(self.inner.vault.as_ref()),
                device_key: &self.inner.device_key,
            });
        }
        self.transaction_with_secrets(|current, vault| {
            ensure!(current == snapshot, "workspace metadata projection changed");
            read(vault)
        })
    }

    pub fn document(&self) -> Result<WorkspaceDocument> {
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock()?;
        decode_document(&locked.read()?.context("workspace state disappeared")?)
    }

    /// Native service metadata only. Keep the encrypted vault envelope out of
    /// serialization rather than allocating its JSON and removing it afterward.
    pub fn metadata_document(&self) -> Result<WorkspaceDocument> {
        let mut document = self.document()?;
        document.encrypted_secrets = None;
        Ok(document)
    }

    pub fn read_snapshot(&self) -> Result<WorkspaceReadSnapshot> {
        let document = self.document()?;
        let secret_access = if document.encrypted_secrets.is_some() {
            Some(secret_store::SnapshotSecretAccess::new(
                &document,
                self.inner.vault.clone(),
                self.encrypted_workspace_binding()?,
            )?)
        } else {
            None
        };
        Ok(WorkspaceReadSnapshot {
            store: self.clone(),
            document,
            secret_access,
        })
    }

    /// Pure non-secret DTO. Does not read the vault even for a forged grant.
    /// Existing authority is shown enabled after a native worker has verified
    /// the device key; an unverified startup flag is never treated as authority.
    pub fn sanitized(&self) -> Result<Value> {
        let document = self.document()?;
        let software = document
            .software
            .iter()
            .map(|software| {
                let tracking_verified = self
                    .cached_tracking_verify(&document, software)
                    .unwrap_or(false);
                let autosave_verified = tracking_verified
                    && (|| {
                        let provider = document
                            .providers
                            .iter()
                            .find(|provider| Some(&provider.id) == software.provider_id.as_ref())?;
                        let scope = grant::autosave_scope(software, provider).ok()?;
                        let stored = software.autosave_grant.as_ref()?;
                        self.cached_verify(&document, &scope, stored).ok()
                    })()
                    .unwrap_or(false);
                let mut value = software.sanitized(autosave_verified);
                if software.tracked && !tracking_verified {
                    value["tracked"] = json!(false);
                    value["status"] = json!("not_tracked");
                }
                value
            })
            .collect::<Vec<_>>();
        let needs_backup = software
            .iter()
            .filter(|value| value["tracked"] == true && value["dirty"] == true)
            .count();
        let autosave_enabled = software
            .iter()
            .filter(|value| value["autosave"] == true)
            .count();
        let connected = document
            .providers
            .iter()
            .filter(|provider| provider.status == "connected")
            .count();
        let app_tracking = document.settings.app_tracking.as_ref().map(|policy| {
            let scope = serde_json::to_value(&policy.policy_scope).unwrap_or(Value::Null);
            let verified = self
                .cached_verify(
                    &document,
                    &json!({"kind":"app_tracking_policy","scope":scope}),
                    &policy.policy_grant,
                )
                .unwrap_or(false);
            json!({"enabled":policy.policy_scope.enabled && verified,
                "policyVersion":policy.policy_scope.role_policy_version,
                "defaultProviderId":policy.policy_scope.provider_id,
                "verified":verified})
        });
        Ok(json!({
            "providers":document.providers.iter().map(ProviderRecord::sanitized).collect::<Vec<_>>(),
            "software":software, "activity":[], "settings":{
                "launchAtLogin":document.settings.launch_at_login,
                "keepLocalData":document.settings.keep_local_data,
                "appTracking":app_tracking,
            },
            "summary":{"needsBackup":needs_backup,"autosaveEnabled":autosave_enabled,"connectedProviders":connected},
        }))
    }

    pub fn provider_types(&self) -> Value {
        provider::provider_definitions()
    }

    /// Native restore plan/journal authority, NOT a repository/master key.
    /// Borrows bounded message bytes and hashes directly: no JSON normalization
    /// or whole-message copy. Native authority is freshly read for every use.
    pub fn recovery_mac(&self, bytes: &[u8]) -> Result<[u8; 32]> {
        self.native_document_mac(b"QuickSave/native-restore-recovery/v1\0", bytes, true)
    }

    /// Recovery/verification only: missing native device authority is an error.
    /// Never generate a replacement key while validating a retained journal.
    pub fn recovery_mac_existing(&self, bytes: &[u8]) -> Result<[u8; 32]> {
        self.native_document_mac(b"QuickSave/native-restore-recovery/v1\0", bytes, false)
    }

    /// Separate purpose for the parent's durable native operation ledger.
    pub fn operation_mac(&self, bytes: &[u8]) -> Result<[u8; 32]> {
        self.native_document_mac(b"QuickSave/native-operation-ledger/v1\0", bytes, true)
    }

    /// Read-only operation-ledger verification. Seal with operation_mac only
    /// after native consent; verification cannot manufacture missing authority.
    pub fn operation_mac_existing(&self, bytes: &[u8]) -> Result<[u8; 32]> {
        self.native_document_mac(b"QuickSave/native-operation-ledger/v1\0", bytes, false)
    }

    /// Verify the native key once for the four independent same-owner retry
    /// derivations. No key or authority is cached across operations.
    pub fn retry_owner_macs_existing(&self, messages: [&[u8]; 4]) -> Result<[[u8; 32]; 4]> {
        self.native_document_macs(b"QuickSave/native-operation-ledger/v1\0", messages, false)
    }

    fn native_document_mac(
        &self,
        domain: &[u8],
        bytes: &[u8],
        create_key: bool,
    ) -> Result<[u8; 32]> {
        Ok(self.native_document_macs(domain, [bytes], create_key)?[0])
    }

    fn native_document_macs<const N: usize>(
        &self,
        domain: &[u8],
        messages: [&[u8]; N],
        create_key: bool,
    ) -> Result<[[u8; 32]; N]> {
        use hmac::{Hmac, Mac};
        ensure!(
            messages
                .iter()
                .all(|bytes| bytes.len() <= 512 * 1024 * 1024),
            "native authority document exceeds 512 MiB"
        );
        // Native root identities bind a vault-shared device key to this exact
        // QuickSave workspace, without trusting a path or JSON generation.
        let identity = self.inner.data_root.identity()?;
        let cached_legacy_key = self
            .inner
            .device_key
            .lock()
            .map_err(|_| anyhow::anyhow!("device key cache poisoned"))?
            .clone();
        let key = if let Some(key) = cached_legacy_key {
            // Preserve the metadata/ledger MAC fast path without file reads.
            // A FRESH anchor check is mandatory: a cache cannot authorize a
            // legacy key after another process migrates the workspace.
            if self
                .inner
                .vault
                .read(
                    QUICKSAVE_VAULT_SERVICE,
                    secret_store::ENCRYPTED_VAULT_ACCOUNT,
                )?
                .is_none()
            {
                key
            } else {
                self.transaction_with_secrets(|_, vault| {
                    self.device_key(vault, create_key)?
                        .context("native device authority key is unavailable")
                })?
            }
        } else {
            self.transaction_with_secrets(|_, vault| {
                self.device_key(vault, create_key)?
                    .context("native device authority key is unavailable")
            })?
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(&key[..])?;
        mac.update(domain);
        mac.update(&identity.device.to_le_bytes());
        mac.update(&identity.file_id[0].to_le_bytes());
        mac.update(&identity.file_id[1].to_le_bytes());
        let result = messages.map(|bytes| {
            let mut message_mac = mac.clone();
            message_mac.update(&(bytes.len() as u64).to_le_bytes());
            message_mac.update(bytes);
            message_mac.finalize().into_bytes().into()
        });
        ensure!(
            self.inner.data_root.identity()? == identity,
            "native workspace identity changed during authentication"
        );
        Ok(result)
    }

    /// Native-only persistence of Tracker's exact {policyScope,policyGrant}.
    /// Parent obtains one-use native consent and issues the app_tracking_policy
    /// grant first. A bool/JSON object cannot create authority on its own.
    pub fn set_app_tracking_policy(&self, input: &Value) -> Result<()> {
        bounded_json(input, 640 * 1024)?;
        let policy: AppTrackingSettings = serde_json::from_value(input.clone())
            .map_err(|_| anyhow::anyhow!("invalid native app-tracking policy"))?;
        policy.validate()?;
        let scope = serde_json::to_value(&policy.policy_scope)?;
        self.transaction_with_secrets(|document, vault| {
            ensure!(
                self.verify_bound(
                    vault,
                    document,
                    &json!({"kind":"app_tracking_policy","scope":scope}),
                    &policy.policy_grant
                )?,
                "app-tracking policy requires a valid native grant"
            );
            if let Some(old) = &document.settings.app_tracking {
                let old_scope = serde_json::to_value(&old.policy_scope)?;
                if old_scope != scope {
                    self.revoke_bound(vault, "app_tracking_policy", &old_scope)?;
                }
            }
            document.settings.app_tracking = Some(policy);
            Ok(())
        })
    }

    pub fn clear_app_tracking_policy(&self) -> Result<()> {
        self.transaction_with_secrets(|document, vault| {
            if let Some(old) = &document.settings.app_tracking {
                self.revoke_bound(
                    vault,
                    "app_tracking_policy",
                    &serde_json::to_value(&old.policy_scope)?,
                )?;
            }
            document.settings.app_tracking = None;
            Ok(())
        })
    }

    /// Revalidates durable native authority at worker startup/use, never on a
    /// pure dashboard read. Returns no device key.
    pub fn app_tracking_policy(&self) -> Result<Option<Value>> {
        let document = self.document()?;
        let Some(policy) = document.settings.app_tracking.as_ref() else {
            return Ok(None);
        };
        let scope = serde_json::to_value(&policy.policy_scope)?;
        if !policy.policy_scope.enabled
            || !self.with_snapshot_secrets(&document, |vault| {
                self.verify_bound(
                    vault,
                    &document,
                    &json!({"kind":"app_tracking_policy","scope":scope}),
                    &policy.policy_grant,
                )
            })?
        {
            return Ok(None);
        }
        Ok(Some(serde_json::to_value(policy)?))
    }

    /// Caller has native-approved this exact transient credential/profile input.
    /// This configures a profile; the bridge must perform real health checks.
    pub fn connect_provider(&self, input: &Value) -> Result<Value> {
        self.connect_provider_id(input)?;
        self.sanitized()
    }

    /// Return the profile created by this exact commit, not a snapshot diff
    /// that can confuse concurrent connections or imports with one another.
    pub fn connect_provider_id(&self, input: &Value) -> Result<String> {
        bounded_json(input, 2 * 1024 * 1024)?;
        let kind = parse_kind(required_str(input, "kind")?)?;
        let name = required_str(input, "name")?.to_owned();
        validate_text(&name, 512, "provider name")?;
        let fields = fields_from_value(input.get("fields"))?;
        validate_fields(kind, &fields, true)?;
        let credentials = input.get("credentials").context(
            "provider credentials are required; complete native authorization before saving a profile",
        )?;
        validate_credentials(kind, credentials)?;
        if kind.is_oauth() {
            ensure!(credentials["value"]["refresh_token"].as_str().is_some_and(|token| !token.trim().is_empty()),
                "Durable shared-storage OAuth requires an actual refresh token; authorize the registered client with offline access");
        }
        let (bucket, prefix) = provider::connection_root(input, kind, &fields)?;
        let read_only = match input.get("readOnly") {
            None => false,
            Some(value) => value.as_bool().context("readOnly must be a boolean")?,
        };
        let id = uuid::Uuid::new_v4().to_string();
        let record = ProviderRecord {
            id: id.clone(),
            name,
            kind: kind.as_str().into(),
            status: "connecting".into(),
            origin: "quicksave".into(),
            read_only,
            bucket,
            prefix,
            public_scope: provider::public_scope(&fields)?,
            credential_ref: format!("provider.{id}"),
            repository_key_ref: REPOSITORY_KEY_ACCOUNT.into(),
            source_profile_id: None,
            authority_revision: 0,
            error: None,
        };
        let secret = SecretProfile {
            version: 1,
            credential_generation: 0,
            authority_revision: 0,
            provider_id: id.clone(),
            kind: record.kind.clone(),
            bucket: record.bucket.clone(),
            prefix: record.prefix.clone(),
            read_only,
            repository_key_ref: record.repository_key_ref.clone(),
            credentials: credentials.clone(),
            provider_fields: fields,
            verified_drive: None,
            faststore: None,
        };
        // Validate exact adapter/session shape locally, without provider I/O.
        let mut validation_session = secret.session("configure")?;
        zeroize_json(&mut validation_session);
        self.transaction_with_secrets(|document, vault| {
            ensure!(
                document.providers.len() < model::MAX_PROVIDERS,
                "too many provider profiles"
            );
            self.ensure_repository_key(document, vault)?;
            self.write_secret(vault, &record.credential_ref, &secret)?;
            document.providers.push(record);
            Ok(())
        })?;
        Ok(id)
    }

    /// Native-completed OAuth result only, never an IPC endpoint that accepts
    /// webview tokens. Browser/registration consent is owned by quicksave-oauth.
    pub fn connect_oauth(&self, input: &Value) -> Result<Value> {
        let kind = parse_kind(required_str(input, "kind")?)?;
        ensure!(
            kind.is_oauth(),
            "connect_oauth requires an OAuth storage provider"
        );
        self.connect_provider(input)
    }

    /// Native-only refresh of an existing OAuth profile, never an editable-field
    /// update or account-switch API. The caller's native OAuth flow must bind the
    /// refreshed tokens to the same provider account/client; opaque token strings
    /// cannot establish account ownership here.
    ///
    /// Accepts only the exact No Land `o_auth2` credential shape. Routing, client
    /// fields, key reference, read-only policy, health and authority grants remain
    /// unchanged. An omitted/null refresh token preserves the existing native
    /// refresh token; a nonempty replacement persists provider token rotation.
    /// Failures never publish settings or report a successful durable refresh.
    pub fn update_oauth_credentials(&self, provider_id: &str, credentials: &Value) -> Result<()> {
        self.update_oauth_credentials_inner(provider_id, None, credentials)
            .map(|_| ())
    }

    /// Native-only refresh handoff. Read the expected generation atomically with
    /// the original access using `oauth_credential_generation_for_access`.
    /// A stale worker cannot replace a newer rotation or resurrect a disconnect.
    /// Returns the new vault-only generation after checked durable read-back.
    pub fn update_oauth_credentials_cas(
        &self,
        provider_id: &str,
        expected_generation: u64,
        credentials: &Value,
    ) -> Result<u64> {
        self.update_oauth_credentials_inner(provider_id, Some(expected_generation), credentials)
    }

    /// Typed sink adapter. The temporary tagged credential is zeroized on both
    /// success and error; no token-bearing value needs to cross an IPC boundary.
    pub fn update_oauth_tokens_cas(
        &self,
        provider_id: &str,
        expected_generation: u64,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_at: i64,
    ) -> Result<u64> {
        let mut credentials = json!({"type":"o_auth2","value":{
            "access_token":access_token,"refresh_token":refresh_token,"expires_at":expires_at,
        }});
        let result =
            self.update_oauth_credentials_cas(provider_id, expected_generation, &credentials);
        zeroize_json(&mut credentials);
        result
    }

    fn update_oauth_credentials_inner(
        &self,
        provider_id: &str,
        expected_generation: Option<u64>,
        credentials: &Value,
    ) -> Result<u64> {
        validate_id(provider_id)?;
        // Reject malformed or expanded inputs before any credential-vault read.
        validate_credentials(
            noland_rclone_adapter::ProviderKind::GoogleDrive,
            credentials,
        )?;
        if let Some(token) = credentials["value"]
            .get("refresh_token")
            .filter(|value| !value.is_null())
        {
            let token = token
                .as_str()
                .context("OAuth refresh token must be a string")?;
            ensure!(
                !token.trim().is_empty() && !token.chars().any(char::is_control),
                "OAuth refresh token is empty or contains invalid characters"
            );
        }
        self.transaction_with_secrets(|document, vault| {
            let provider = document.providers.iter().find(|provider| provider.id == provider_id)
                .context("OAuth provider not found")?;
            ensure!(provider.status != "disconnected", "OAuth provider is disconnected");
            let kind = parse_kind(&provider.kind)?;
            ensure!(kind.is_oauth(), "credential refresh requires an existing OAuth provider");
            let mut secret = self.read_secret_with_access(vault, provider)
                .map_err(|_| anyhow::anyhow!("native OAuth profile is unavailable or its identity changed"))?;
            if let Some(expected) = expected_generation {
                ensure!(
                    secret.credential_generation == expected,
                    "native OAuth credentials changed during this operation; reattach fresh access or reauthorize"
                );
            }
            validate_credentials(kind, &secret.credentials)
                .map_err(|_| anyhow::anyhow!("existing native OAuth credentials are invalid"))?;
            let mut refreshed = credentials.clone();
            if refreshed["value"].get("refresh_token").is_none_or(Value::is_null) {
                refreshed["value"]["refresh_token"] = secret.credentials["value"]
                    .get("refresh_token").cloned().unwrap_or(Value::Null);
            }
            zeroize_json(&mut secret.credentials);
            secret.credentials = refreshed;
            secret.credential_generation = secret.credential_generation.checked_add(1)
                .context("native OAuth credential generation exhausted")?;
            let mut validation_session = secret.session("oauth-refresh")
                .map_err(|_| anyhow::anyhow!("native OAuth credential update is invalid"))?;
            zeroize_json(&mut validation_session);
            let encoded = Zeroizing::new(serde_json::to_string(&secret)
                .map_err(|_| anyhow::anyhow!("native OAuth credential encoding failed"))?);
            vault.write(QUICKSAVE_VAULT_SERVICE, &provider.credential_ref, &encoded)
                .map_err(|_| anyhow::anyhow!("native OAuth credential persistence failed; retry the native flow or reconnect"))?;
            // Enforce read-back for injected backends too. A backend's Ok is not
            // evidence of an atomic/persistent replacement. Never compensate by
            // blindly restoring an old, potentially already-rotated token.
            let verified = vault.read(QUICKSAVE_VAULT_SERVICE, &provider.credential_ref)
                .map_err(|_| anyhow::anyhow!("native OAuth credential persistence could not be verified"))?;
            ensure!(
                verified.as_deref().map(String::as_str) == Some(encoded.as_str()),
                "native OAuth credential persistence failed verification; retry the native flow or reconnect"
            );
            Ok(secret.credential_generation)
        })
    }

    /// Checks the complete operation-scoped session against the current vault
    /// before registering a refresh sink. No credentials/generation are IPC DTOs.
    pub fn oauth_credential_generation_for_access(&self, access: &ProviderAccess) -> Result<u64> {
        validate_id(&access.provider_id)?;
        let operation = access
            .session
            .get("operation_id")
            .and_then(Value::as_str)
            .context("native provider access has no operation binding")?;
        validate_id(operation)?;
        self.transaction_with_secrets(|document, vault| {
            let provider = document
                .providers
                .iter()
                .find(|provider| provider.id == access.provider_id)
                .context("OAuth provider not found")?;
            ensure!(
                provider.status != "disconnected",
                "OAuth provider is disconnected"
            );
            ensure!(
                parse_kind(&provider.kind)?.is_oauth(),
                "native refresh sink requires OAuth"
            );
            let secret = self.read_secret_with_access(vault, provider)?;
            let mut expected = secret.session(operation)?;
            let matches = expected == access.session && secret.read_only == access.read_only;
            zeroize_json(&mut expected);
            ensure!(
                matches,
                "native provider session is stale or its routing changed"
            );
            Ok(secret.credential_generation)
        })
    }

    /// Removes only this application's credential item, never any encryption key
    /// or cloud data. The app-wide master key survives all disconnections.
    pub fn disconnect_provider(&self, id: &str) -> Result<()> {
        self.disconnect_provider_with_result(id).map(|_| ())
    }

    /// Return only the provider row and exact affected app IDs after revocation
    /// is durable, without reopening state.json or projecting the dashboard.
    pub fn disconnect_provider_with_result(&self, id: &str) -> Result<Value> {
        validate_id(id)?;
        self.transaction_with_secrets(|document, vault| {
            let provider = document
                .providers
                .iter_mut()
                .find(|provider| provider.id == id)
                .context("provider not found")?;
            let mut affected = Vec::new();
            let mut grants = Vec::new();
            for software in &mut document.software {
                if software.provider_id.as_deref() == Some(id) {
                    grants.push(authority_account(
                        "autosave",
                        &json!({"softwareId":software.id}),
                    )?);
                    affected.push(software.id.clone());
                    software.autosave = false;
                    software.autosave_grant = None;
                }
            }
            if !grants.is_empty() {
                let accounts = grants.iter().collect::<std::collections::BTreeSet<_>>();
                self.inner
                    .verified_grants
                    .lock()
                    .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?
                    .retain(|_, (account, _)| !accounts.contains(account));
            }
            vault.revoke_provider_and_autosave(&provider.credential_ref, &grants)?;
            provider.status = "disconnected".into();
            provider.error = None;
            Ok(json!({"provider":provider.sanitized(),"affectedSoftwareIds":affected}))
        })
    }

    /// Select one native provider row without serializing the entire workspace.
    pub fn provider_record(&self, id: &str) -> Result<Value> {
        validate_id(id)?;
        let document = self.document()?;
        let provider = document
            .providers
            .iter()
            .find(|provider| provider.id == id)
            .context("provider not found")?;
        Ok(serde_json::to_value(provider)?)
    }

    fn commit_imports(
        &self,
        mut imports: Vec<import::ImportedProfile>,
        transfer_scope: &Value,
    ) -> Result<usize> {
        self.transaction_with_secrets(|document, vault| {
            let existing: std::collections::BTreeSet<_> = document
                .providers
                .iter()
                .filter(|p| p.status != "disconnected")
                .map(connection_transfer::profile_identity)
                .collect();
            ensure!(
                self.transfer_scope_for(document)? == *transfer_scope,
                "Connection transfer scope changed"
            );
            imports.retain(|item| !existing.contains(&item.source_id));
            ensure!(
                document.providers.len() + imports.len() <= model::MAX_PROVIDERS,
                "too many provider profiles"
            );
            // Validate every record, destination and adapter session before writing any secret.
            let mut prepared = Vec::with_capacity(imports.len());
            for import in &mut imports {
                let id = uuid::Uuid::new_v4().to_string();
                let record = ProviderRecord {
                    id: id.clone(),
                    name: import.name.clone(),
                    kind: import.kind.clone(),
                    status: "connecting".into(),
                    origin: "token".into(),
                    // Native import approval grants local read/write access for
                    // new profiles only. Provider verification is still pending.
                    read_only: false,
                    bucket: import.bucket.clone(),
                    prefix: import.prefix.clone(),
                    public_scope: provider::public_scope(&import.fields)?,
                    credential_ref: format!("provider.{id}"),
                    repository_key_ref: format!("repository.import.{id}"),
                    source_profile_id: Some(import.source_id.clone()),
                    authority_revision: 0,
                    error: None,
                };
                record.validate()?;
                let secret = SecretProfile {
                    version: 1,
                    credential_generation: 0,
                    authority_revision: 0,
                    provider_id: id,
                    kind: record.kind.clone(),
                    bucket: record.bucket.clone(),
                    prefix: record.prefix.clone(),
                    read_only: record.read_only,
                    repository_key_ref: record.repository_key_ref.clone(),
                    credentials: std::mem::take(&mut import.credentials),
                    provider_fields: std::mem::take(&mut import.fields),
                    verified_drive: None,
                    faststore: None,
                };
                let mut validation_session = secret.session("import")?;
                zeroize_json(&mut validation_session);
                prepared.push((record, secret));
            }
            for ((record, secret), import) in prepared.into_iter().zip(&imports) {
                let key_hex = Zeroizing::new(hex::encode(import.key.as_ref()));
                vault.write(
                    QUICKSAVE_VAULT_SERVICE,
                    &record.repository_key_ref,
                    &key_hex,
                )?;
                ensure!(
                    vault
                        .read(QUICKSAVE_VAULT_SERVICE, &record.repository_key_ref)?
                        .as_deref()
                        .map(String::as_str)
                        == Some(key_hex.as_str()),
                    "Imported repository-key persistence failed verification"
                );
                self.write_secret(vault, &record.credential_ref, &secret)?;
                document.providers.push(record);
            }
            Ok(imports.len())
        })
    }

    /// Native bridge only. Includes guarded No Land session JSON, never a UI DTO.
    pub fn provider_access(&self, id: &str, operation_id: &str) -> Result<ProviderAccess> {
        self.provider_access_inner(id, operation_id, None, false, faststore::authorize)
    }

    /// Request a read grant for FastStore. `ProviderAccess::read_only` still
    /// describes profile authority, not the scope of this temporary grant.
    pub fn provider_read_access(&self, id: &str, operation_id: &str) -> Result<ProviderAccess> {
        self.provider_access_inner(id, operation_id, None, true, faststore::authorize)
    }

    /// Persist the folder resolved by the native Drive client under the exact
    /// OAuth session that performed the lookup. A refresh or reauthorization
    /// that races the lookup invalidates the write.
    pub fn pin_verified_drive_destination(
        &self,
        access: &ProviderAccess,
        destination: noland_rclone_adapter::VerifiedDriveDestination,
    ) -> Result<()> {
        let operation = access.session["operation_id"]
            .as_str()
            .context("Drive setup operation is missing")?;
        self.transaction_with_secrets(|document, vault| {
            let provider = document
                .providers
                .iter()
                .find(|provider| {
                    provider.id == access.provider_id
                        && provider.kind == "google_drive"
                        && provider.origin == "quicksave"
                        && provider.source_profile_id.is_none()
                        && provider.status != "disconnected"
                        && !provider.read_only
                })
                .context("Approved Drive setup profile is missing")?;
            let mut secret = self.read_secret_with_access(vault, provider)?;
            let mut expected = secret.session(operation)?;
            let matches = expected == access.session && !access.read_only;
            zeroize_json(&mut expected);
            ensure!(matches, "Drive setup authority changed during lookup");
            ensure!(
                secret.verified_drive.is_none(),
                "Drive destination is already pinned"
            );
            secret.verified_drive = Some(destination);
            let mut validation = secret.session(operation)?;
            zeroize_json(&mut validation);
            self.write_secret(vault, &provider.credential_ref, &secret)
        })
    }

    /// Compare the approved profile under the same lock as the private session
    /// read. A snapshot check on either side alone cannot bind the session to it.
    pub fn provider_setup_access(
        &self,
        id: &str,
        operation_id: &str,
        profile: &Value,
    ) -> Result<ProviderAccess> {
        self.provider_access_inner(id, operation_id, Some(profile), false, faststore::authorize)
    }

    fn provider_access_inner(
        &self,
        id: &str,
        operation_id: &str,
        expected_setup_profile: Option<&Value>,
        read_grant: bool,
        grant: impl FnOnce(
            &quicksave_faststore::Binding,
            bool,
            Option<&[u8; 32]>,
        ) -> Result<faststore::Authorization>,
    ) -> Result<ProviderAccess> {
        validate_id(id)?;
        validate_id(operation_id)?;
        // Keep state snapshot, routing validation, and vault read under one lock.
        let load = |document: &mut WorkspaceDocument, vault: &dyn SecretAccess| -> Result<_> {
            let provider = document
                .providers
                .iter()
                .find(|provider| provider.id == id)
                .context("provider not found")?;
            ensure!(
                provider.status != "disconnected",
                "provider is disconnected"
            );
            if let Some(expected) = expected_setup_profile {
                ensure!(
                    &serde_json::to_value(provider)? == expected
                        && provider.repository_key_ref == REPOSITORY_KEY_ACCOUNT
                        && ProviderSetup::from_saved_profile(expected)?.is_some(),
                    "The approved native setup profile changed"
                );
            }
            let secret = self.read_secret_with_access(vault, provider)?;
            if secret.faststore.is_some()
                && provider.repository_key_ref == format!("repository.managed.{id}")
            {
                return Ok((secret, None));
            }
            let encoded = vault
                .read(QUICKSAVE_VAULT_SERVICE, &provider.repository_key_ref)?
                .context("provider repository key is missing from the native vault")?;
            Ok((secret, Some(decode_key(&encoded)?)))
        };
        let access = |secret: &SecretProfile, repository_key, session, managed| ProviderAccess {
            managed,
            provider_id: id.to_owned(),
            session,
            repository_key,
            read_only: secret.read_only,
        };
        enum Access {
            Ready(ProviderAccess),
            FastStore(
                quicksave_faststore::Binding,
                u64,
                bool,
                Option<Zeroizing<[u8; 32]>>,
            ),
        }
        let initial = self.transaction_with_secrets(|document, vault| {
            let (mut secret, key) = load(document, vault)?;
            if let Some(binding) = secret.faststore.take() {
                return Ok(Access::FastStore(
                    binding,
                    secret.authority_revision,
                    secret.read_only,
                    key,
                ));
            }
            Ok(Access::Ready(access(
                &secret,
                *key.context("Missing provider key")?,
                secret.session(operation_id)?,
                None,
            )))
        })?;
        let (binding, revision, read_only, repository_key) = match initial {
            Access::Ready(ready) => return Ok(ready),
            Access::FastStore(binding, revision, policy, key) => (binding, revision, policy, key),
        };
        let read_grant = read_grant || read_only;
        // Native authorization can rotate tokens and block on the network.
        // Never hold the workspace mutex or OS file lock across it.
        ensure!(
            read_grant || repository_key.is_some(),
            "FastStore write approval missing"
        );
        let authorization = grant(&binding, read_grant, repository_key.as_deref())?;
        ensure!(
            repository_key
                .as_deref()
                .is_none_or(|expected| expected == &*authorization.key),
            "Managed key differs from approved key"
        );
        self.transaction_with_secrets(|document, vault| {
            let (current, key) = load(document, vault)?;
            ensure!(
                current.faststore.as_ref() == Some(&binding)
                    && current.authority_revision == revision
                    && current.read_only == read_only
                    && key == repository_key,
                "FastStore authority changed during authorization"
            );
            let session = faststore::metadata(operation_id, revision, read_grant);
            Ok(access(
                &current,
                *authorization.key,
                session,
                authorization.access,
            ))
        })
    }

    /// Separate native consent for exactly this profile/root. JSON is not a grant.
    pub fn grant_provider_write(&self, id: &str) -> Result<()> {
        self.grant_provider_write_inner(id, None)
    }

    /// Bind native write consent to the complete provider_record snapshot.
    pub fn grant_provider_write_for_profile(&self, id: &str, profile: &Value) -> Result<()> {
        self.grant_provider_write_inner(id, Some(profile))
    }

    fn grant_provider_write_inner(&self, id: &str, expected: Option<&Value>) -> Result<()> {
        validate_id(id)?;
        self.transaction_with_secrets(|document, vault| {
            let provider = document
                .providers
                .iter_mut()
                .find(|provider| provider.id == id)
                .context("provider not found")?;
            ensure!(
                provider.status != "disconnected",
                "provider is disconnected"
            );
            if let Some(profile) = expected {
                ensure!(
                    serde_json::to_value(&*provider)? == *profile,
                    "The approved provider profile changed before granting writes"
                );
            }
            let mut secret = self.read_secret_with_access(vault, provider)?;
            if provider.kind == "faststore" {
                ensure!(
                    expected.is_some()
                        && provider.status == "connected"
                        && provider.read_only
                        && provider.repository_key_ref == format!("repository.import.{id}"),
                    "FastStore writes require an approved connected read-only recovery profile"
                );
                let encoded = vault
                    .read(QUICKSAVE_VAULT_SERVICE, &secret.repository_key_ref)?
                    .context("FastStore recovery key missing")?;
                decode_key(&encoded)?;
            }
            secret.read_only = false;
            self.write_secret(vault, &provider.credential_ref, &secret)?;
            provider.read_only = false;
            self.revoke_provider_autosave(document, vault, id)
        })
    }

    // A changed grant never silently reactivates prior autosave.
    fn revoke_provider_autosave(
        &self,
        document: &mut WorkspaceDocument,
        vault: &dyn SecretAccess,
        id: &str,
    ) -> Result<()> {
        for software in &mut document.software {
            if software.provider_id.as_deref() == Some(id) {
                self.revoke_bound(vault, "autosave", &json!({"softwareId":software.id}))?;
                software.autosave = false;
                software.autosave_grant = None;
            }
        }
        Ok(())
    }

    pub fn grant_provider_writes(&self, id: &str) -> Result<()> {
        self.grant_provider_write(id)
    }
    pub fn authorize_provider_writes(&self, id: &str) -> Result<()> {
        self.grant_provider_write(id)
    }

    pub fn provider_writable(&self, id: &str) -> Result<bool> {
        // Receipt publication and watcher writes may run concurrently. Resolve
        // the profile and its vault binding under one lock, rather than comparing
        // two whole workspace versions across an unlocked interval.
        self.transaction_with_secrets(|document, vault| {
            let Some(provider) = document.providers.iter().find(|provider| provider.id == id)
            else {
                return Ok(false);
            };
            if provider.status != "connected" || provider.read_only {
                return Ok(false);
            }
            let secret = self.read_secret_with_access(vault, provider)?;
            if secret.faststore.is_some() {
                let Some(encoded) =
                    vault.read(QUICKSAVE_VAULT_SERVICE, &secret.repository_key_ref)?
                else {
                    return Ok(false);
                };
                decode_key(&encoded)?;
            }
            Ok(!secret.read_only)
        })
    }

    /// Trusted native health evidence only; never a user-supplied success flag.
    /// Raw provider error text is deliberately not retained or returned.
    pub fn record_provider_health(&self, id: &str, report: &Value) -> Result<()> {
        self.record_provider_health_inner(id, report, None)
    }

    /// Do not apply a health result to a profile changed during the probe.
    pub fn record_provider_health_for_profile(
        &self,
        id: &str,
        profile: &Value,
        report: &Value,
    ) -> Result<()> {
        bounded_json(profile, 256 * 1024)?;
        self.record_provider_health_inner(id, report, Some(profile))
    }

    /// Folder-creation readback belongs to the exact profile approved before
    /// the remote operation. Compare again inside the health transaction.
    pub fn record_drive_folder_health(
        &self,
        id: &str,
        profile: &Value,
        report: &Value,
    ) -> Result<()> {
        ensure!(
            profile["kind"] == "google_drive"
                && profile["origin"] == "quicksave"
                && profile["readOnly"] == false,
            "Invalid Drive folder health profile"
        );
        self.record_provider_health_for_profile(id, profile, report)
    }

    fn record_provider_health_inner(
        &self,
        id: &str,
        report: &Value,
        expected_profile: Option<&Value>,
    ) -> Result<()> {
        validate_id(id)?;
        bounded_json(report, 16 * 1024)?;
        if let Some(provider_id) = report.get("providerId").and_then(Value::as_str) {
            ensure!(
                provider_id == id,
                "health evidence belongs to a different provider"
            );
        }
        let listed = report.get("canList").and_then(Value::as_bool) == Some(true);
        let accessible = report.get("repositoryAccessible").and_then(Value::as_bool) == Some(true);
        let empty = report.get("repositoryEmpty").and_then(Value::as_bool) == Some(true);
        let can_read = report.get("canRead").and_then(Value::as_bool);
        let key_verified = report.get("keyVerified").and_then(Value::as_bool);
        let healthy = listed
            && accessible
            && report.get("error").is_none_or(Value::is_null)
            && if report["connectionVerified"] == true {
                can_read == Some(true) && report["canWrite"] == true
            } else if empty {
                // An actual readonly API list + absent repository head authenticates
                // a new empty root without inventing a successful decrypt/read.
                can_read == Some(false) && key_verified == Some(false)
            } else {
                can_read == Some(true) && key_verified == Some(true)
            };
        self.transaction_with_secrets(|document, vault| {
            let provider = document
                .providers
                .iter_mut()
                .find(|provider| provider.id == id)
                .context("provider not found")?;
            ensure!(
                provider.status != "disconnected",
                "provider is disconnected"
            );
            if let Some(expected) = expected_profile {
                ensure!(
                    serde_json::to_value(&*provider)? == *expected,
                    "The approved provider profile changed before health readback"
                );
            }
            // A modified prefix/ref/read-only flag cannot be legitimized by a
            // health report for some other native credential binding.
            let secret = self.read_secret_with_access(vault, provider)?;
            let durable = secret.faststore.is_some()
                || !parse_kind(&provider.kind)?.is_oauth()
                || secret.credentials["value"]["refresh_token"]
                    .as_str()
                    .is_some_and(|token| !token.trim().is_empty());
            provider.status = if healthy && durable {
                "connected"
            } else {
                "error"
            }
            .into();
            provider.error = if healthy && durable {
                None
            } else {
                Some(
                    "Provider health verification failed; reconnect or retry the native check."
                        .into(),
                )
            };
            Ok(())
        })
    }

    pub fn software(&self) -> Result<Vec<Value>> {
        self.document()?
            .software
            .iter()
            .map(|software| Ok(serde_json::to_value(software)?))
            .collect()
    }

    pub fn software_record(&self, id: &str) -> Result<Value> {
        validate_id(id)?;
        let document = self.document()?;
        let software = document
            .software
            .iter()
            .find(|software| software.id == id)
            .context("software not found")?;
        Ok(serde_json::to_value(software)?)
    }

    /// Native read projection, not a write patch or proof of destination access.
    /// Callers must still verify the signed source, work and provider bindings.
    pub fn software_record_for_backup_destination(
        &self,
        id: &str,
        provider_id: &str,
    ) -> Result<Value> {
        validate_id(id)?;
        validate_id(provider_id)?;
        let mut software = self
            .document()?
            .software
            .into_iter()
            .find(|software| software.id == id)
            .context("software not found")?;
        let destination = software
            .backup_destinations
            .remove(provider_id)
            .unwrap_or_default();
        software.backup_destinations.clear();
        software.pending_work = software
            .pending_work
            .filter(|reference| model::pending_work_provider_id(reference) == Some(provider_id))
            .or(destination.pending_work);
        if software.provider_id.as_deref() != Some(provider_id) {
            software.provider_id = Some(provider_id.into());
            software.baseline = destination.baseline;
            software.baseline_full_scope = destination.baseline_full_scope;
            software.capture_receipt = destination.capture_receipt;
            software.last_confirmed_uploaded_generation =
                destination.last_confirmed_uploaded_generation;
            software.last_saved_at = destination.last_saved_at;
            software.last_confirmed_version = None;
            software.confirmed_generation = None;
            software.autosave = false;
            software.autosave_grant = None;
        }
        Ok(serde_json::to_value(software)?)
    }

    /// Bounded typed merge patch. Omitted baseline/grant/generation fields survive
    /// coalesced updates. Native authority is never inferred from tracked=true.
    pub fn pause_tracking_authorization(&self, record: &Value) -> Result<()> {
        bounded_json(record, 3 * 1024 * 1024)?;
        let id = required_str(record, "id")?;
        validate_id(id)?;
        self.transaction(|document| {
            let software = document.software.iter_mut().find(|software|software.id == id)
                .context("software not found")?;
            for (name, current) in [
                ("dirtyGeneration",&mut software.dirty_generation),
                ("unknownGeneration",&mut software.unknown_generation),
            ] {
                if let Some(value) = record.get(name) {
                    let value = value.as_u64().context("invalid denial-only generation")?;
                    *current = (*current).max(value);
                }
            }
            software.authorization_pending = true;
            software.reconciliation_required = true;
            software.confirmed_generation = None;
            software.dirty = true;
            software.status = "needs_authorization".into();
            software.error = Some("Tracking authorization is temporarily unavailable; existing approvals and history are retained.".into());
            Ok(())
        })
    }

    /// Native record persistence; changing scope still requires fresh authority.
    /// Destination patches merge by provider and then by field; optional fields
    /// clear on explicit null. A destination projection is not a write patch.
    pub fn update_software(&self, patch: &Value) -> Result<Value> {
        bounded_json(patch, 3 * 1024 * 1024)?;
        let id = required_str(patch, "id")?.to_owned();
        validate_id(&id)?;
        let patch = patch
            .as_object()
            .context("software update must be an object")?;
        let destinations_patch = patch
            .get("backupDestinations")
            .map(|value| {
                value
                    .as_object()
                    .context("backup destinations must be an object")
            })
            .transpose()?;
        self.transaction_with_secrets(|document, vault| {
            let position = document
                .software
                .iter()
                .position(|software| software.id == id);
            let previous = position.map(|position| &document.software[position]);
            let mut initial = match previous {
                Some(previous) => previous.clone(),
                None => {
                    ensure!(
                        document.software.len() < model::MAX_SOFTWARE,
                        "too many software records"
                    );
                    StateSoftware::new(
                        id.clone(),
                        patch
                            .get("name")
                            .and_then(Value::as_str)
                            .context("new software needs a name")?
                            .to_owned(),
                    )
                }
            };
            let mut destinations = std::mem::take(&mut initial.backup_destinations);
            if let Some(patch) = destinations_patch {
                for (provider_id, fields) in patch {
                    ensure!(
                        destinations.len() < model::MAX_PROVIDERS
                            || destinations.contains_key(provider_id),
                        "too many backup destinations"
                    );
                    let fields = fields
                        .as_object()
                        .context("backup destination must be an object")?;
                    let mut merged = serde_json::Map::new();
                    if let Some(existing) = destinations.get(provider_id) {
                        let Value::Object(object) = serde_json::to_value(existing)? else {
                            bail!("invalid backup destination state");
                        };
                        merged = object;
                    }
                    merged.extend(fields.clone());
                    let destination =
                        serde_json::from_value(Value::Object(merged)).map_err(|_| {
                            anyhow::anyhow!("backup destination contains unknown or invalid fields")
                        })?;
                    destinations.insert(provider_id.clone(), destination);
                }
            }
            let mut merged = serde_json::to_value(&initial)?;
            let object = merged
                .as_object_mut()
                .context("invalid software document")?;
            for (key, value) in patch {
                if key != "backupDestinations" {
                    object.insert(key.clone(), value.clone());
                }
            }
            let mut candidate: StateSoftware = serde_json::from_value(merged).map_err(|_| {
                anyhow::anyhow!("software update contains unknown or invalid fields")
            })?;
            candidate.backup_destinations = destinations;
            ensure!(candidate.id == id, "software identity changed");
            ensure!(
                candidate.unknown_generation >= initial.unknown_generation,
                "unknown generation cannot move backwards"
            );
            if candidate.unknown_generation != initial.unknown_generation {
                // A newer uncertainty partition invalidates CURRENT cleanliness,
                // never the historical baseline/version or signed root authority.
                candidate.dirty = true;
                candidate.reconciliation_required = true;
            }
            if candidate.status == "saved" && (candidate.dirty || candidate.reconciliation_required)
            {
                candidate.status = if candidate.reconciliation_required {
                    "checking"
                } else {
                    "needs_backup"
                }
                .into();
            }
            // Never copy an old/upload-only confirmation into CURRENT truth.
            // Nor can a supplied confirmedGeneration override Tracker's flags.
            // A nonzero uncertainty partition does not permanently ban a later
            // clean result from the actual native receipt/index verification.
            candidate.confirmed_generation = candidate.current_confirmation();
            let tracking_changed = initial.roots != candidate.roots
                || initial.app_id != candidate.app_id
                || initial.source_identity != candidate.source_identity
                || initial.auto_enrollment != candidate.auto_enrollment
                || initial.tracked != candidate.tracked;
            let provider_changed = initial.provider_id != candidate.provider_id;
            // Invalid metadata must not trigger independently durable grant revocations.
            candidate.validate()?;
            model::validate_pending_work_quota(
                document
                    .software
                    .iter()
                    .enumerate()
                    .filter_map(|(index, record)| (Some(index) != position).then_some(record))
                    .chain(std::iter::once(&candidate)),
            )?;
            if initial.tracking_grant.is_some() && candidate.tracking_grant.is_none() {
                self.revoke_bound(vault, "tracking", &json!({"softwareId":id}))?;
            }
            if initial.autosave && (!candidate.autosave || candidate.autosave_grant.is_none()) {
                self.revoke_bound(vault, "autosave", &json!({"softwareId":id}))?;
            }
            if tracking_changed && !patch.contains_key("trackingGrant") {
                if previous.is_some() {
                    self.revoke_bound(vault, "tracking", &json!({"softwareId":id}))?;
                }
                candidate.tracking_grant = None;
            }
            if (tracking_changed || provider_changed) && !patch.contains_key("autosaveGrant") {
                if previous.is_some() {
                    self.revoke_bound(vault, "autosave", &json!({"softwareId":id}))?;
                }
                candidate.autosave = false;
                candidate.autosave_grant = None;
            }
            if let Some(stored) = candidate
                .tracking_grant
                .as_ref()
                .filter(|value| !value.is_null())
            {
                let scope = grant::tracking_scope(&candidate)?;
                ensure!(
                    self.verify_bound(vault, document, &scope, stored)?,
                    "tracking grant does not authorize these roots/app"
                );
            }
            if candidate.autosave {
                let provider = document
                    .providers
                    .iter()
                    .find(|provider| Some(&provider.id) == candidate.provider_id.as_ref())
                    .context("autosave provider not found")?;
                let scope = grant::autosave_scope(&candidate, provider)?;
                let stored = candidate
                    .autosave_grant
                    .as_ref()
                    .context("autosave requires a native authority grant")?;
                ensure!(
                    self.verify_bound(vault, document, &scope, stored)?,
                    "autosave grant does not authorize this scope"
                );
                ensure!(
                    candidate.tracking_grant.is_some(),
                    "autosave requires signed tracking authority"
                );
            }
            let value = serde_json::to_value(&candidate)?;
            if let Some(position) = position {
                document.software[position] = candidate;
            } else {
                document.software.push(candidate);
            }
            Ok(value)
        })
    }

    pub fn set_software_provider(&self, software_id: &str, provider_id: &str) -> Result<()> {
        validate_id(provider_id)?;
        self.transaction_with_secrets(|document, vault| {
            ensure!(
                document
                    .providers
                    .iter()
                    .any(|provider| provider.id == provider_id),
                "provider not found"
            );
            let software = document
                .software
                .iter_mut()
                .find(|software| software.id == software_id)
                .context("software not found")?;
            if software.provider_id.as_deref() != Some(provider_id) {
                self.revoke_bound(vault, "autosave", &json!({"softwareId":software_id}))?;
                software.provider_id = Some(provider_id.into());
                software.autosave = false;
                software.autosave_grant = None;
            }
            Ok(())
        })
    }

    /// Caller must have native-approved exactly the current roots/app/allowlist.
    pub fn seal_tracking_grant(&self, software_id: &str) -> Result<Value> {
        self.transaction_with_secrets(|document, vault| {
            let software = document
                .software
                .iter()
                .find(|software| software.id == software_id)
                .context("software not found")?;
            let signature = self.issue_bound(
                vault,
                document,
                "tracking",
                &grant::tracking_scope(software)?,
            )?;
            let software = document
                .software
                .iter_mut()
                .find(|software| software.id == software_id)
                .context("software not found")?;
            software.tracking_grant = Some(signature.clone());
            Ok(signature)
        })
    }

    pub fn verify_tracking_grant(&self, software_id: &str) -> Result<bool> {
        Ok(self.verified_tracking_record(software_id)?.is_some())
    }

    /// Return the record covered by this admission, without reopening the
    /// workspace and potentially handing back a different revision.
    pub fn verified_tracking_record(&self, software_id: &str) -> Result<Option<StateSoftware>> {
        // Execution admission must not race a cooperating metadata writer
        // between snapshot verification and its end check. Hold one read scope,
        // without publishing state or relaxing the metadata-UI snapshot checks.
        validate_id(software_id)?;
        let _operation = self
            .inner
            .operation
            .lock()
            .map_err(|_| anyhow::anyhow!("workspace state lock poisoned"))?;
        let locked = self.inner.file.lock()?;
        let bytes = locked.read()?.context("workspace state disappeared")?;
        let mut document = decode_document(&bytes)?;
        let index = document
            .software
            .iter()
            .position(|software| software.id == software_id)
            .context("software not found")?;
        let software = &document.software[index];
        let Some(signature) = &software.tracking_grant else {
            return Ok(None);
        };
        if software.authorization_pending || !grant_signature_well_formed(signature)? {
            return Ok(None);
        }
        let Ok(scope) = grant::tracking_scope(software) else {
            return Ok(None);
        };
        let binding = self.encrypted_workspace_binding()?;
        let encrypted = if document.encrypted_secrets.is_some() {
            Some(secret_store::LockedSecretAccess::new(
                &locked,
                self.inner.vault.as_ref(),
                binding,
            )?)
        } else {
            None
        };
        let legacy = UnmigratedSecretAccess {
            legacy: LegacySecretAccess(self.inner.vault.as_ref()),
            device_key: &self.inner.device_key,
        };
        let vault: &dyn SecretAccess = match &encrypted {
            Some(access) => access,
            None => &legacy,
        };
        let verified = self.verify_tracking_scope(vault, &document, software, &scope, signature)?;
        // External writers that ignore the OS lock still cannot publish an
        // authority result for a replaced/edited document or workspace.
        ensure!(
            self.encrypted_workspace_binding()? == binding
                && locked.read()?.as_deref() == Some(bytes.as_slice()),
            MetadataProjectionChanged
        );
        Ok(verified.then(|| document.software.swap_remove(index)))
    }

    fn verify_tracking_in_document(
        &self,
        vault: &dyn SecretAccess,
        document: &WorkspaceDocument,
        software_id: &str,
    ) -> Result<bool> {
        let software = document
            .software
            .iter()
            .find(|software| software.id == software_id)
            .context("software not found")?;
        if software.authorization_pending {
            return Ok(false);
        }
        let Some(signature) = &software.tracking_grant else {
            return Ok(false);
        };
        let Ok(scope) = grant::tracking_scope(software) else {
            return Ok(false);
        };
        self.verify_tracking_scope(vault, document, software, &scope, signature)
    }

    fn verify_tracking_scope(
        &self,
        vault: &dyn SecretAccess,
        document: &WorkspaceDocument,
        software: &StateSoftware,
        scope: &Value,
        signature: &Value,
    ) -> Result<bool> {
        if !self.verify_bound(vault, document, scope, signature)? {
            return Ok(false);
        }
        if let Some(enrollment) = &software.auto_enrollment {
            if !self.verify_bound(
                vault,
                document,
                &json!({"kind":"app_tracking_policy","scope":enrollment.policy_scope}),
                &enrollment.policy_grant,
            )? || !self.verify_bound(
                vault,
                document,
                &json!({"kind":"bundle_discovery","scope":enrollment.discovery_scope}),
                &enrollment.discovery_grant,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn cached_tracking_verify(
        &self,
        document: &WorkspaceDocument,
        software: &StateSoftware,
    ) -> Result<bool> {
        if software.authorization_pending {
            return Ok(false);
        }
        let Some(signature) = &software.tracking_grant else {
            return Ok(false);
        };
        let scope = grant::tracking_scope(software)?;
        if !self.cached_verify(document, &scope, signature)? {
            return Ok(false);
        }
        if let Some(enrollment) = &software.auto_enrollment {
            if !self.cached_verify(
                document,
                &json!({"kind":"app_tracking_policy","scope":enrollment.policy_scope}),
                &enrollment.policy_grant,
            )? || !self.cached_verify(
                document,
                &json!({"kind":"bundle_discovery","scope":enrollment.discovery_scope}),
                &enrollment.discovery_grant,
            )? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Native-approved opt-in. Disable never creates/loads a device key.
    pub fn set_autosave(&self, software_id: &str, provider_id: &str, enabled: bool) -> Result<()> {
        self.transaction_with_secrets(|document, vault| {
            let software = document
                .software
                .iter()
                .find(|software| software.id == software_id)
                .context("software not found")?;
            if !enabled {
                self.revoke_bound(vault, "autosave", &json!({"softwareId":software_id}))?;
                let software = document
                    .software
                    .iter_mut()
                    .find(|software| software.id == software_id)
                    .context("software not found")?;
                software.autosave = false;
                software.autosave_grant = None;
                return Ok(());
            }
            let provider = document
                .providers
                .iter()
                .find(|provider| provider.id == provider_id)
                .context("provider not found")?;
            let secret = self.read_secret_with_access(vault, provider)?;
            ensure!(!secret.read_only, "provider has no native write grant");
            let tracking_scope = grant::tracking_scope(software)?;
            let tracking_signature = software
                .tracking_grant
                .as_ref()
                .context("tracking authority must be approved before autosave")?;
            ensure!(
                self.verify_bound(vault, document, &tracking_scope, tracking_signature)?,
                "tracking authority is invalid"
            );
            let signature = self.issue_bound(
                vault,
                document,
                "autosave",
                &grant::autosave_scope(software, provider)?,
            )?;
            let software = document
                .software
                .iter_mut()
                .find(|software| software.id == software_id)
                .context("software not found")?;
            software.autosave = true;
            software.autosave_grant = Some(signature);
            Ok(())
        })
    }

    pub fn verify_autosave_grant(&self, software_id: &str, provider_id: &str) -> Result<bool> {
        self.verify_autosave_binding(software_id, provider_id, None)
    }

    /// Compare the queued work to the same signed row and provider whose
    /// authority we verify, without reopening the vault for each frozen MAC.
    pub fn verify_frozen_autosave_grant(
        &self,
        software_id: &str,
        provider_id: &str,
        authorization: &Value,
    ) -> Result<bool> {
        self.verify_autosave_binding(software_id, provider_id, Some(authorization))
    }

    fn verify_autosave_binding(
        &self,
        software_id: &str,
        provider_id: &str,
        frozen: Option<&Value>,
    ) -> Result<bool> {
        self.transaction_with_secrets(|document, vault| {
            let software = document
                .software
                .iter()
                .find(|software| software.id == software_id)
                .context("software not found")?;
            if !software.autosave {
                return Ok(false);
            }
            let Some(provider) = document
                .providers
                .iter()
                .find(|provider| provider.id == provider_id)
            else {
                return Ok(false);
            };
            if provider.status != "connected" || provider.read_only {
                return Ok(false);
            }
            let (Some(tracking_signature), Some(signature)) =
                (&software.tracking_grant, &software.autosave_grant)
            else {
                return Ok(false);
            };
            let Ok(tracking_scope) = grant::tracking_scope(software) else {
                return Ok(false);
            };
            if !self.verify_bound(vault, document, &tracking_scope, tracking_signature)? {
                return Ok(false);
            }
            let Ok(scope) = grant::autosave_scope(software, provider) else {
                return Ok(false);
            };
            if frozen.is_some_and(|work| {
                work["trackingScope"] != tracking_scope
                    || work["autosaveScope"] != scope
                    || &work["trackingGrant"] != tracking_signature
                    || &work["autosaveGrant"] != signature
            }) {
                return Ok(false);
            }
            if !self.verify_bound(vault, document, &scope, signature)? {
                return Ok(false);
            }
            let secret = self.read_secret_with_access(vault, provider)?;
            Ok(!secret.read_only)
        })
    }

    /// Native callers may sign tracking/baseline scopes. A top-level providerId
    /// automatically adds its current exact native routing binding to the MAC.
    pub fn grant_seal(&self, scope: &Value) -> Result<Value> {
        self.transaction_with_secrets(|document, vault| {
            let (kind, scope) = normalize_scope(scope)?;
            if matches!(kind.as_str(), "bundle_index" | "bundle_manifest") {
                self.seal_bundle_sidecar(vault, document, &kind, scope, true)
            } else {
                self.issue_bound(vault, document, &kind, scope)
            }
        })
    }

    pub fn grant_verify(&self, scope: &Value, signature: &Value) -> Result<bool> {
        if !grant_signature_well_formed(signature)? {
            return Ok(false);
        }
        if let Some(result) = metadata_verification::verify(self, scope, signature) {
            return result;
        }
        self.transaction_with_secrets(|document, vault| {
            self.verify_bound(vault, document, scope, signature)
        })
    }

    pub fn issue_grant(&self, kind: &str, scope: &Value) -> Result<Value> {
        self.grant_seal(&json!({"kind":kind,"scope":scope}))
    }

    pub fn verify_grant(&self, kind: &str, scope: &Value, signature: &Value) -> Result<bool> {
        self.grant_verify(&json!({"kind":kind,"scope":scope}), signature)
    }

    pub fn revoke_grant(&self, kind: &str, scope: &Value) -> Result<()> {
        self.transaction_with_secrets(|_, vault| self.revoke_bound(vault, kind, scope))
    }

    pub fn grant_revoke(&self, scope: &Value) -> Result<()> {
        let (kind, scope) = normalize_scope(scope)?;
        self.revoke_grant(&kind, scope)
    }

    pub fn mark_dirty(&self, id: &str) -> Result<u64> {
        self.transaction(|document| {
            let software = document
                .software
                .iter_mut()
                .find(|software| software.id == id)
                .context("software not found")?;
            software.dirty_generation = software
                .dirty_generation
                .checked_add(1)
                .context("dirty generation exhausted")?;
            software.dirty = true;
            software.confirmed_generation = None;
            software.status = "needs_backup".into();
            Ok(software.dirty_generation)
        })
    }

    pub fn mark_saved(
        &self,
        id: &str,
        captured_generation: u64,
        version: &str,
        saved_at: &str,
    ) -> Result<()> {
        validate_text(version, 1024, "confirmed version")?;
        chrono::DateTime::parse_from_rfc3339(saved_at).context("saved time must be RFC3339")?;
        self.transaction(|document| {
            let software = document
                .software
                .iter_mut()
                .find(|software| software.id == id)
                .context("software not found")?;
            ensure!(
                captured_generation <= software.dirty_generation,
                "saved generation is in the future"
            );
            ensure!(
                captured_generation >= software.last_confirmed_uploaded_generation,
                "stale confirmation cannot replace a newer baseline"
            );
            software.last_confirmed_uploaded_generation = captured_generation;
            software.last_confirmed_version = Some(version.into());
            software.last_saved_at = Some(saved_at.into());
            software.dirty = software.dirty_generation != captured_generation;
            software.status = if software.dirty {
                "needs_backup"
            } else if software.reconciliation_required {
                "checking"
            } else {
                "saved"
            }
            .into();
            software.confirmed_generation = software.current_confirmation();
            Ok(())
        })
    }

    fn verify_bound(
        &self,
        vault: &dyn SecretAccess,
        document: &WorkspaceDocument,
        scope: &Value,
        signature: &Value,
    ) -> Result<bool> {
        if !grant_signature_well_formed(signature)? {
            return Ok(false);
        }
        let (kind, scope) = match normalize_scope(scope) {
            Ok(value) => value,
            Err(_) => return Ok(false),
        };
        let Some(payload) = Self::verified_bound_payload(vault, document, &kind, scope, signature)?
        else {
            return Ok(false);
        };
        if authority_slot_provider(&kind, scope)?.is_none() {
            self.remember_verified(&payload, signature)?;
        }
        Ok(true)
    }

    // Shared by the single and batch paths after signature validation and
    // scope normalization, without access to the legacy dashboard cache.
    fn verified_bound_payload(
        vault: &dyn SecretAccess,
        document: &WorkspaceDocument,
        kind: &str,
        scope: &Value,
        signature: &Value,
    ) -> Result<Option<Value>> {
        let Ok(accounts) = authority_accounts(kind, scope) else {
            return Ok(None);
        };
        let Some(reference) = signature.get("authorityRef").and_then(Value::as_str) else {
            return Ok(None);
        };
        if !accounts.contains(reference) {
            return Ok(None);
        }
        let payload = match signature_payload(document, kind, scope, signature) {
            Ok(value) => value,
            Err(_) => return Ok(None),
        };
        let Some(key) = read_device_key(vault)? else {
            return Ok(None);
        };
        if !grant::verify(&key, &payload, signature)? {
            return Ok(None);
        }
        let current = vault.read(QUICKSAVE_VAULT_SERVICE, &accounts.current)?;
        let stored = if reference == accounts.current {
            current
        } else if current.is_none() {
            // The MAC still authenticates the original scope/provider. Only an
            // absent slot permits legacy fallback; a tombstone or corrupt slot
            // must not resurrect the legacy signature.
            vault.read(QUICKSAVE_VAULT_SERVICE, reference)?
        } else {
            None
        };
        let Some(stored) = stored else {
            return Ok(None);
        };
        let authority: Value = serde_json::from_str(&stored)
            .map_err(|_| anyhow::anyhow!("native authority registry is invalid"))?;
        if authority.get("version").and_then(Value::as_u64) != Some(1)
            || authority.get("active").and_then(Value::as_bool) != Some(true)
            || authority.get("nonce") != signature.get("nonce")
        {
            return Ok(None);
        }
        Ok(Some(payload))
    }

    fn issue_bound(
        &self,
        vault: &dyn SecretAccess,
        document: &WorkspaceDocument,
        kind: &str,
        scope: &Value,
    ) -> Result<Value> {
        let accounts = authority_accounts(kind, scope)?;
        let account = &accounts.current;
        let key = self
            .device_key(vault, true)?
            .context("device authority key missing")?;
        let mut random = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(random.as_mut())
            .map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
        let nonce = hex::encode(random.as_ref());
        let (payload, signature) = seal_bound_grant(&key, document, kind, scope, &nonce, account)?;
        let registry = Zeroizing::new(serde_json::to_string(
            &json!({"version":1,"active":true,"nonce":nonce}),
        )?);
        vault.write(QUICKSAVE_VAULT_SERVICE, account, &registry)?;
        // Rotating a scope's native nonce invalidates every previously issued
        // signature, including a state.json rollback to an earlier "enabled".
        self.inner
            .verified_grants
            .lock()
            .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?
            .retain(|_, (existing_account, _)| existing_account != account);
        if accounts.legacy.is_none() {
            self.remember_verified(&payload, &signature)?;
        }
        Ok(signature)
    }

    fn revoke_bound(&self, vault: &dyn SecretAccess, kind: &str, scope: &Value) -> Result<()> {
        let account = authority_account(kind, scope)?;
        self.inner
            .verified_grants
            .lock()
            .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?
            .retain(|_, (existing_account, _)| existing_account != &account);
        vault.write(
            QUICKSAVE_VAULT_SERVICE,
            &account,
            r#"{"version":1,"active":false}"#,
        )
    }

    fn remember_verified(&self, payload: &Value, signature: &Value) -> Result<()> {
        let mac = signature
            .get("mac")
            .and_then(Value::as_str)
            .context("grant MAC missing")?;
        let fingerprint = hex::encode(Sha256::digest(grant::canonical(payload)?));
        let mut verified = self
            .inner
            .verified_grants
            .lock()
            .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?;
        if verified.len() >= 16_384 {
            verified.clear();
        }
        let account = signature
            .get("authorityRef")
            .and_then(Value::as_str)
            .context("grant authority reference missing")?;
        verified.insert(mac.into(), (account.into(), fingerprint));
        Ok(())
    }

    fn cached_verify(
        &self,
        document: &WorkspaceDocument,
        scope: &Value,
        signature: &Value,
    ) -> Result<bool> {
        // Dashboard projections remain vault-free. A cached verification cannot
        // establish freshness of a mutable encrypted-store native anchor.
        if document.encrypted_secrets.is_some() {
            return Ok(false);
        }
        let (kind, scope) = normalize_scope(scope)?;
        let accounts = authority_accounts(&kind, scope)?;
        if accounts.legacy.is_some()
            || signature.get("authorityRef").and_then(Value::as_str) != Some(&accounts.current)
        {
            // Provider-scoped grants need fresh slot checks even if a legacy MAC
            // was seen earlier or another WorkspaceStore changed the registry.
            return Ok(false);
        }
        let payload = signature_payload(document, &kind, scope, signature)?;
        let Some(mac) = signature.get("mac").and_then(Value::as_str) else {
            return Ok(false);
        };
        let fingerprint = hex::encode(Sha256::digest(grant::canonical(&payload)?));
        Ok(self
            .inner
            .verified_grants
            .lock()
            .map_err(|_| anyhow::anyhow!("authority cache poisoned"))?
            .get(mac)
            .is_some_and(|(_, expected)| expected == &fingerprint))
    }

    fn device_key(
        &self,
        vault: &dyn SecretAccess,
        create: bool,
    ) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let key = match read_device_key(vault)? {
            Some(key) => key,
            None if create => {
                let mut key = Zeroizing::new([0u8; 32]);
                OsRng
                    .try_fill_bytes(key.as_mut())
                    .map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
                let encoded = Zeroizing::new(hex::encode(key.as_ref()));
                vault.write(QUICKSAVE_VAULT_SERVICE, DEVICE_KEY_ACCOUNT, &encoded)?;
                ensure!(
                    vault
                        .read(QUICKSAVE_VAULT_SERVICE, DEVICE_KEY_ACCOUNT)?
                        .as_deref()
                        .map(String::as_str)
                        == Some(encoded.as_str()),
                    "native device-key persistence failed verification"
                );
                key
            }
            None => return Ok(None),
        };
        Ok(Some(key))
    }

    fn ensure_repository_key(
        &self,
        document: &WorkspaceDocument,
        vault: &dyn SecretAccess,
    ) -> Result<()> {
        // Even disconnected profiles retain their key. Connecting another
        // provider must not silently replace a missing shared master key.
        let first = !document
            .providers
            .iter()
            .any(|p| p.repository_key_ref == REPOSITORY_KEY_ACCOUNT);
        self.repository_key(vault, first)?
            .context("saved repository key is missing; explicit recovery is required")?;
        Ok(())
    }

    fn repository_key(
        &self,
        vault: &dyn SecretAccess,
        create: bool,
    ) -> Result<Option<Zeroizing<[u8; 32]>>> {
        match vault.read(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT)? {
            Some(encoded) => Ok(Some(decode_key(&encoded)?)),
            None if create => {
                let mut key = Zeroizing::new([0u8; 32]);
                OsRng
                    .try_fill_bytes(key.as_mut())
                    .map_err(|_| anyhow::anyhow!("OS randomness unavailable"))?;
                let encoded = Zeroizing::new(hex::encode(key.as_ref()));
                vault.write(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT, &encoded)?;
                ensure!(
                    vault
                        .read(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT)?
                        .as_deref()
                        .map(String::as_str)
                        == Some(encoded.as_str()),
                    "native repository-key persistence failed verification"
                );
                Ok(Some(key))
            }
            None => Ok(None),
        }
    }

    fn write_secret(
        &self,
        vault: &dyn SecretAccess,
        account: &str,
        secret: &SecretProfile,
    ) -> Result<()> {
        let encoded = Zeroizing::new(
            serde_json::to_string(secret)
                .map_err(|_| anyhow::anyhow!("protected profile encoding failed"))?,
        );
        vault.write(QUICKSAVE_VAULT_SERVICE, account, &encoded)?;
        ensure!(
            vault
                .read(QUICKSAVE_VAULT_SERVICE, account)?
                .as_deref()
                .map(String::as_str)
                == Some(encoded.as_str()),
            "native provider credential persistence failed verification"
        );
        Ok(())
    }

    fn read_secret_with_access(
        &self,
        vault: &dyn SecretAccess,
        provider: &ProviderRecord,
    ) -> Result<SecretProfile> {
        let encoded = vault
            .read(QUICKSAVE_VAULT_SERVICE, &provider.credential_ref)?
            .context("provider credentials are missing; reconnect explicitly")?;
        ensure!(
            encoded.len() <= vault::MAX_VAULT_VALUE_BYTES,
            "protected provider profile exceeds its size bound"
        );
        let secret: SecretProfile = serde_json::from_str(&encoded)
            .map_err(|_| anyhow::anyhow!("protected provider profile is invalid"))?;
        secret.verify_binding(provider)?;
        Ok(secret)
    }

    #[cfg(test)]
    fn read_secret(&self, provider: &ProviderRecord) -> Result<SecretProfile> {
        self.transaction_with_secrets(|_, vault| self.read_secret_with_access(vault, provider))
    }
}

fn read_device_key(vault: &dyn SecretAccess) -> Result<Option<Zeroizing<[u8; 32]>>> {
    vault
        .read(QUICKSAVE_VAULT_SERVICE, DEVICE_KEY_ACCOUNT)?
        .as_deref()
        .map(|encoded| decode_key(encoded))
        .transpose()
}

fn grant_signature_well_formed(signature: &Value) -> Result<bool> {
    bounded_json(signature, 1024)?;
    Ok(signature.get("version").and_then(Value::as_u64) == Some(1)
        && signature.get("algorithm").and_then(Value::as_str) == Some("hmac-sha256")
        && signature
            .get("mac")
            .and_then(Value::as_str)
            .is_some_and(|value| value.len() == 64))
}

fn normalize_scope(scope: &Value) -> Result<(String, &Value)> {
    bounded_json(scope, 2 * 1024 * 1024)?;
    if let (Some(kind), Some(inner)) = (
        scope.get("kind").and_then(Value::as_str),
        scope.get("scope"),
    ) {
        validate_id(kind)?;
        ensure!(kind.len() <= 64, "authority kind exceeds limit");
        return Ok((kind.into(), inner));
    }
    let kind = if scope.get("tracking").is_some()
        && scope.get("name").is_some()
        && scope.get("hash").is_some()
    {
        "baseline"
    } else if scope.get("tracking").is_some() && scope.get("providerId").is_some() {
        "autosave"
    } else if scope.get("softwareId").is_some() && scope.get("roots").is_some() {
        "tracking"
    } else {
        "native"
    };
    Ok((kind.into(), scope))
}

struct AuthorityAccounts {
    current: String,
    legacy: Option<String>,
}

impl AuthorityAccounts {
    fn contains(&self, reference: &str) -> bool {
        reference == self.current || self.legacy.as_deref() == Some(reference)
    }
}

fn authority_slot_provider<'a>(kind: &str, scope: &'a Value) -> Result<Option<&'a str>> {
    let provider = match kind {
        "tracking_baseline"
        | "tracking_frozen_work"
        | "tracking_full_capture"
        | "tracking_capture_receipt" => scope.get("providerId"),
        "tracking_capture_receipt_sidecar" => scope["captureScope"].get("providerId"),
        _ => None,
    };
    let Some(provider) = provider.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let provider = provider
        .as_str()
        .context("grant provider ID is not a string")?;
    validate_id(provider)?;
    Ok(Some(provider))
}

fn authority_account(kind: &str, scope: &Value) -> Result<String> {
    Ok(authority_accounts(kind, scope)?.current)
}

fn authority_accounts(kind: &str, scope: &Value) -> Result<AuthorityAccounts> {
    validate_id(kind)?;
    ensure!(kind.len() <= 64, "authority kind exceeds limit");
    bounded_json(scope, 2 * 1024 * 1024)?;
    let subject = scope.get("softwareId").and_then(Value::as_str).or_else(|| {
        scope
            .get("tracking")
            .and_then(|tracking| tracking.get("softwareId"))
            .and_then(Value::as_str)
    });
    let subject = match subject {
        Some(subject) => {
            validate_id(subject)?;
            subject.to_owned()
        }
        None => hex::encode(Sha256::digest(grant::canonical(scope)?)),
    };
    let account =
        |identity: Vec<u8>| format!("authority.{}", hex::encode(Sha256::digest(identity)));
    let legacy = account(serde_json::to_vec(&(kind, &subject))?);
    Ok(match authority_slot_provider(kind, scope)? {
        Some(provider) => AuthorityAccounts {
            current: account(serde_json::to_vec(&(kind, &subject, provider))?),
            legacy: Some(legacy),
        },
        None => AuthorityAccounts {
            current: legacy,
            legacy: None,
        },
    })
}

fn seal_bound_grant(
    key: &[u8; 32],
    document: &WorkspaceDocument,
    kind: &str,
    scope: &Value,
    nonce: &str,
    account: &str,
) -> Result<(Value, Value)> {
    let payload = json!({"scope":bind_scope(document,scope)?,"kind":kind,"nonce":nonce});
    let mut signature = grant::seal(key, &payload)?;
    signature["kind"] = json!(kind);
    signature["nonce"] = json!(nonce);
    signature["authorityRef"] = json!(account);
    Ok((payload, signature))
}

fn signature_payload(
    document: &WorkspaceDocument,
    kind: &str,
    scope: &Value,
    signature: &Value,
) -> Result<Value> {
    ensure!(
        signature.get("kind").and_then(Value::as_str) == Some(kind),
        "grant kind mismatch"
    );
    let nonce = signature
        .get("nonce")
        .and_then(Value::as_str)
        .context("grant nonce missing")?;
    ensure!(
        nonce.len() == 64 && nonce.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid grant nonce"
    );
    Ok(json!({"scope":bind_scope(document,scope)?,"kind":kind,"nonce":nonce}))
}

fn bind_scope(document: &WorkspaceDocument, scope: &Value) -> Result<Value> {
    bounded_json(scope, 2 * 1024 * 1024)?;
    let provider = match scope.get("providerId").filter(|value| !value.is_null()) {
        Some(value) => {
            let id = value
                .as_str()
                .context("grant provider ID is not a string")?;
            let provider = document
                .providers
                .iter()
                .find(|provider| provider.id == id)
                .context("grant provider not found")?;
            Some(grant::provider_authority(provider))
        }
        None => None,
    };
    Ok(json!({"scope":scope,"providerAuthority":provider,"keepLocalData":true}))
}

fn decode_document(bytes: &[u8]) -> Result<WorkspaceDocument> {
    ensure!(
        bytes.len() <= state_file::MAX_STATE_BYTES,
        "state.json exceeds 8 MiB"
    );
    let document: WorkspaceDocument = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("workspace state.json has invalid or unknown fields"))?;
    document.validate()?;
    Ok(document)
}

fn encode_document(document: &WorkspaceDocument) -> Result<Vec<u8>> {
    document.validate()?;
    let mut writer = LimitedWriter {
        bytes: Vec::new(),
        limit: state_file::MAX_STATE_BYTES,
    };
    serde_json::to_writer_pretty(&mut writer, document)?;
    Ok(std::mem::take(&mut writer.bytes))
}

struct LimitedWriter {
    bytes: Vec<u8>,
    limit: usize,
}
impl Drop for LimitedWriter {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
impl Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other("JSON exceeds bounded document size"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn bounded_json(value: &Value, limit: usize) -> Result<()> {
    // Bound traversal depth/node count before recursive serde serialization.
    let mut pending = vec![(value, 0usize)];
    let mut nodes = 0usize;
    while let Some((value, depth)) = pending.pop() {
        nodes += 1;
        ensure!(
            nodes <= 100_000 && depth <= 64,
            "JSON exceeds structural limits"
        );
        match value {
            Value::Array(values) => {
                ensure!(
                    pending.len() + values.len() <= 100_000,
                    "JSON exceeds node limit"
                );
                pending.extend(values.iter().map(|value| (value, depth + 1)));
            }
            Value::Object(values) => {
                ensure!(
                    pending.len() + values.len() <= 100_000,
                    "JSON exceeds node limit"
                );
                ensure!(
                    values.keys().all(|key| key.len() <= 32_768),
                    "JSON object key exceeds limit"
                );
                pending.extend(values.values().map(|value| (value, depth + 1)));
            }
            Value::String(value) => ensure!(value.len() <= limit, "JSON string exceeds limit"),
            _ => {}
        }
    }
    let mut writer = LimitedWriter {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut writer, value).context("JSON exceeds bounded document size")?;
    // JSON may contain credentials. Always clear the sizing buffer.
    writer.bytes.zeroize();
    Ok(())
}

pub(crate) fn validate_id(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 512
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
        "invalid logical identifier"
    );
    Ok(())
}

pub(crate) fn validate_text(value: &str, max: usize, label: &str) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && value.len() <= max && !value.chars().any(char::is_control),
        "invalid {label}"
    );
    Ok(())
}

fn required_str<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .context("required string field is missing")
}

fn optional_str(value: &Value, key: &str) -> Result<Option<String>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        _ => bail!("optional provider field must be a string"),
    }
}

pub(crate) fn validate_provider_root(bucket: Option<&str>, prefix: Option<&str>) -> Result<()> {
    if let Some(bucket) = bucket {
        validate_text(bucket, 1024, "bucket/container")?;
        ensure!(
            !bucket.contains(['/', '\\', ':']) && bucket != "." && bucket != "..",
            "invalid bucket/container"
        );
    }
    if let Some(prefix) = prefix {
        ensure!(
            prefix.len() <= 4096
                && !prefix.chars().any(char::is_control)
                && !prefix.contains(['\\', ':']),
            "invalid provider prefix"
        );
        ensure!(
            !prefix.split('/').any(|part| part == "." || part == ".."),
            "provider prefix contains dot traversal"
        );
    }
    Ok(())
}

pub(crate) fn decode_key(encoded: &str) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(
        encoded.len() == 64,
        "repository/device key encoding has wrong length"
    );
    let mut key = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(encoded, key.as_mut())
        .map_err(|_| anyhow::anyhow!("repository/device key encoding is invalid"))?;
    Ok(key)
}

pub(crate) fn zeroize_json(value: &mut Value) {
    match value {
        Value::String(value) => value.zeroize(),
        Value::Array(values) => {
            for value in values {
                zeroize_json(value);
            }
        }
        Value::Object(object) => {
            for value in object.values_mut() {
                zeroize_json(value);
            }
        }
        Value::Number(_) | Value::Bool(_) | Value::Null => {}
    }
    *value = Value::Null;
}

#[cfg(all(test, unix))]
mod tests;

#[cfg(all(test, any(unix, windows)))]
mod backup_destination_tests {
    use super::*;

    // Structurally valid only; no signed frame, file or native vault is used.
    pub(super) fn pending_work_reference(software: &str, bytes: u64) -> Value {
        let name = format!("work-{software}.json");
        let hash = "01".repeat(32);
        let scope = json!({
            "version":1,"softwareId":software,
            "workId":"22222222-2222-4222-8222-222222222222",
            "generation":u64::MAX,"originToken":"33333333-3333-4333-8333-333333333333",
            "appId":null,"providerId":null,
            "trackingScopeHash":"02".repeat(32),"trackingGrantHash":"03".repeat(32),
            "sourceIdentityHash":"04".repeat(32),"autosaveScopeHash":"05".repeat(32),
            "authorizationHash":"06".repeat(32),"automatic":false,"unknownGeneration":u64::MAX,
            "metadataIdentity":"07".repeat(32),"fullScopeProofHash":"08".repeat(32),
            "baselineReferenceHash":"09".repeat(32),"selectedIdsHash":"0a".repeat(32),
            "deletedIdsHash":"0b".repeat(32),"originalReferenceHash":"0c".repeat(32),
            "captureReceiptHash":"0d".repeat(32),"frameHash":hash,"name":name,"bytes":bytes,
            "stage":"metadata_frozen",
        });
        let account = authority_account("tracking_frozen_work", &scope).unwrap();
        json!({
            "version":1,"name":name,"hash":hash,"bytes":bytes,"scope":scope,
            "grant":{"version":1,"algorithm":"hmac-sha256","kind":"tracking_frozen_work",
                "nonce":"ce".repeat(32),"mac":"be".repeat(32),"authorityRef":account},
        })
    }

    fn destination_reference(software: &str, provider_id: &str, bytes: u64) -> Value {
        let mut reference = pending_work_reference(software, bytes);
        let name = format!("work-{software}-{provider_id}.json");
        reference["name"] = json!(name);
        reference["scope"]["name"] = json!(name);
        reference["scope"]["providerId"] = json!(provider_id);
        reference
    }

    #[test]
    fn schema_defaults_are_compatible_and_destination_fields_are_strict() -> Result<()> {
        let legacy: StateSoftware = serde_json::from_value(json!({"id":"app","name":"Fixture"}))?;
        assert!(legacy.backup_destinations.is_empty());
        assert!(serde_json::to_value(legacy)?
            .get("backupDestinations")
            .is_none());
        let state: StateSoftware = serde_json::from_value(json!({
            "id":"app","name":"Fixture","backupDestinations":{"alternate":{}},
        }))?;
        assert_eq!(
            state.backup_destinations["alternate"],
            BackupDestinationState::default()
        );
        assert_eq!(
            serde_json::to_value(state)?["backupDestinations"]["alternate"],
            json!({
                "baseline":null,"baselineFullScope":false,"captureReceipt":null,"pendingWork":null,
                "lastConfirmedUploadedGeneration":0,"lastSavedAt":null,
            })
        );
        for invalid in [
            r#"{"alternate":null}"#,
            r#"{"alternate":[]}"#,
            r#"{"alternate":{"lastConfirmedVersion":"not in this schema"}}"#,
            r#"{"alternate":{"lastConfirmedUploadedGeneration":-1}}"#,
            r#"{"alternate":{},"alternate":{}}"#,
        ] {
            let input =
                format!(r#"{{"id":"app","name":"Fixture","backupDestinations":{invalid}}}"#);
            assert!(
                serde_json::from_str::<StateSoftware>(&input).is_err(),
                "{input}"
            );
        }
        Ok(())
    }

    #[test]
    fn projection_scopes_history_and_prefers_legacy_pending_for_its_signed_provider() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("workspace");
        let vault = MemoryVault::default();
        let store = WorkspaceStore::open_with_vault(&path, Arc::new(vault.clone()))?;
        let default = "current";
        let detached = "detached";
        let id = "synthetic-app";
        let legacy = destination_reference(id, detached, 1024);
        let default_pending = destination_reference(id, default, 512);
        let alternate_pending = destination_reference(id, "alternate", 256);
        let mut other_detached_work = legacy.clone();
        other_detached_work["name"] = json!("work-another-detached-work.json");
        other_detached_work["scope"]["name"] = other_detached_work["name"].clone();
        store.transaction(|document| {
            document.providers.push(ProviderRecord {
                id: default.into(), name: "Synthetic default".into(),
                kind: "backblaze_b2".into(), status: "disconnected".into(),
                origin: "quicksave".into(), read_only: false, bucket: None, prefix: None,
                public_scope: BTreeMap::new(), credential_ref: format!("provider.{default}"),
                repository_key_ref: REPOSITORY_KEY_ACCOUNT.into(), source_profile_id: None,
                authority_revision: 0, error: None,
            });
            document.software.push(serde_json::from_value(json!({
                "id":id,"name":"Fixture","appId":"steam:480@fixture",
                "sourceIdentity":{"app_id":"steam:480"},"providerId":default,"dirtyGeneration":9,
                "confirmedGeneration":9,"lastConfirmedUploadedGeneration":9,
                "lastConfirmedVersion":"default-version","lastSavedAt":"default-time",
                "baseline":{"fixture":"default"},"baselineFullScope":true,
                "captureReceipt":{"fixture":"default-receipt"},"pendingWork":legacy,
                "autosave":true,"autosaveGrant":{"fixture":"autosave"},
                "trackingGrant":{"fixture":"tracking"},
                "bundleIndexSource":{"revisionId":"common-index"},
                "backupDestinations":{
                    (default):{"pendingWork":default_pending,"baseline":{"fixture":"shadow"}},
                    (detached):{"baseline":{"fixture":"detached"},"pendingWork":other_detached_work},
                    "alternate":{"baseline":{"fixture":"alternate"},"baselineFullScope":true,
                        "captureReceipt":{"fixture":"alternate-receipt"},"pendingWork":alternate_pending,
                        "lastConfirmedUploadedGeneration":3,"lastSavedAt":"alternate-time"},
                },
            }))?);
            Ok(())
        })?;
        vault.deny_access(true)?;
        let store = WorkspaceStore::open_with_vault(&path, Arc::new(vault.clone()))?;
        let before = std::fs::read(path.join("state.json"))?;
        let stored = store.software_record(id)?;
        assert_eq!(stored["pendingWork"], legacy);
        let current = store.software_record_for_backup_destination(id, default)?;
        assert_eq!(current["pendingWork"], default_pending);
        for field in [
            "baseline",
            "baselineFullScope",
            "captureReceipt",
            "lastSavedAt",
            "confirmedGeneration",
            "lastConfirmedUploadedGeneration",
            "lastConfirmedVersion",
            "autosave",
            "autosaveGrant",
        ] {
            assert_eq!(current[field], stored[field], "default changed {field}");
        }
        let recovered = store.software_record_for_backup_destination(id, detached)?;
        assert_eq!(recovered["pendingWork"], legacy);
        assert_eq!(recovered["baseline"]["fixture"], detached);
        let alternate = store.software_record_for_backup_destination(id, "alternate")?;
        assert_eq!(alternate["providerId"], "alternate");
        assert_eq!(alternate["pendingWork"], alternate_pending);
        for field in [
            "baseline",
            "baselineFullScope",
            "captureReceipt",
            "lastSavedAt",
            "lastConfirmedUploadedGeneration",
        ] {
            assert_eq!(
                alternate[field],
                stored["backupDestinations"]["alternate"][field]
            );
        }
        for field in [
            "id",
            "appId",
            "name",
            "sourceIdentity",
            "roots",
            "trackingGrant",
            "bundleIndexSource",
            "dirtyGeneration",
        ] {
            assert_eq!(
                alternate[field], stored[field],
                "common field changed: {field}"
            );
        }
        assert_eq!(alternate["autosave"], false);
        for field in [
            "autosaveGrant",
            "lastConfirmedVersion",
            "confirmedGeneration",
        ] {
            assert!(alternate[field].is_null());
        }
        let empty = store.software_record_for_backup_destination(id, "fresh")?;
        for field in ["pendingWork", "baseline", "captureReceipt", "lastSavedAt"] {
            assert!(empty[field].is_null(), "alternate inherited {field}");
        }
        assert_eq!(empty["baselineFullScope"], false);
        assert_eq!(empty["lastConfirmedUploadedGeneration"], 0);
        for projection in [
            &current,
            &recovered,
            &alternate,
            &empty,
            &store.sanitized()?["software"][0],
        ] {
            assert!(projection.get("backupDestinations").is_none());
        }
        assert!(store
            .software_record_for_backup_destination(id, "invalid/name")
            .is_err());
        assert_eq!(std::fs::read(path.join("state.json"))?, before);
        store.transaction(|document| {
            document.software[0].backup_destinations.remove(default);
            Ok(())
        })?;
        assert!(store
            .software_record_for_backup_destination(id, default)?
            .get("pendingWork")
            .is_none());
        assert_eq!(store.software_record(id)?["pendingWork"], legacy);
        assert_eq!(vault.access_log()?["reads"], json!([]));
        assert_eq!(vault.access_log()?["writes"], json!([]));
        Ok(())
    }

    #[test]
    fn destination_patches_preserve_other_fields_and_reject_bad_references_atomically() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let vault = MemoryVault::default();
        let store = WorkspaceStore::open_with_vault(
            &temp.path().join("workspace"),
            Arc::new(vault.clone()),
        )?;
        vault.deny_access(true)?;
        let id = "app";
        let legacy = destination_reference(id, "detached", 64);
        let pending = destination_reference(id, "a", 128);
        store.update_software(&json!({
            "id":id,"name":"Fixture","pendingWork":legacy,
            "backupDestinations":{"a":{"pendingWork":pending,"baseline":{"old":true}},
                "b":{"captureReceipt":{"other":true}}},
        }))?;
        let merged = store.update_software(&json!({
            "id":id,"backupDestinations":{"a":{"baseline":null,"lastSavedAt":"saved"}},
        }))?;
        assert_eq!(merged["pendingWork"], legacy);
        assert_eq!(merged["backupDestinations"]["a"]["pendingWork"], pending);
        assert_eq!(merged["backupDestinations"]["a"]["lastSavedAt"], "saved");
        assert!(merged["backupDestinations"]["a"]["baseline"].is_null());
        assert_eq!(
            merged["backupDestinations"]["b"]["captureReceipt"],
            json!({"other":true})
        );
        let before = store.document()?;
        for invalid in [
            json!({"b":{"pendingWork":pending}}), // Signed provider is a, not b.
            json!({"detached":{"pendingWork":legacy}}), // Duplicates the singular locator.
            json!({"a":{"pendingWork":pending_work_reference("another-app", 128)}}),
            json!({"a":{"captureReceipt":{"payload":"x".repeat(128 * 1024)}}}),
            json!({"a":{"baseline":{"payload":"x".repeat(2 * 1024 * 1024)}}}),
            json!({"a":{"baseline":{"password":"not permitted"}}}),
            json!({"invalid/path":{}}),
        ] {
            assert!(store
                .update_software(&json!({"id":id,"backupDestinations":invalid}))
                .is_err());
            assert_eq!(store.document()?, before);
        }
        let cleared = store.update_software(&json!({
            "id":id,"backupDestinations":{"a":{"pendingWork":null}},
        }))?;
        assert!(cleared["backupDestinations"]["a"]["pendingWork"].is_null());
        assert_eq!(cleared["pendingWork"], legacy);
        assert_eq!(vault.access_log()?["reads"], json!([]));
        assert_eq!(vault.access_log()?["writes"], json!([]));
        Ok(())
    }

    #[test]
    fn quota_counts_legacy_and_mapped_frames_together_across_software() -> Result<()> {
        let mut document = WorkspaceDocument::default();
        let mut legacy = StateSoftware::new("legacy".into(), "Fixture".into());
        legacy.pending_work = Some(pending_work_reference("legacy", 2 * 1024 * 1024));
        let mut alternate = StateSoftware::new("alternate".into(), "Fixture".into());
        for index in 0..63 {
            let provider = format!("provider-{index}");
            alternate.backup_destinations.insert(
                provider.clone(),
                BackupDestinationState {
                    pending_work: Some(destination_reference(
                        "alternate",
                        &provider,
                        2 * 1024 * 1024,
                    )),
                    ..Default::default()
                },
            );
        }
        document.software.extend([legacy, alternate]);
        document.validate()?;
        let mut duplicate = document.clone();
        let reference = duplicate.software[0].pending_work.as_mut().unwrap();
        let reused_name = json!("work-alternate-provider-0.json");
        reference["name"] = reused_name.clone();
        reference["scope"]["name"] = reused_name;
        assert!(duplicate
            .validate()
            .unwrap_err()
            .to_string()
            .contains("duplicate native work"));
        let reference = document.software[0].pending_work.as_mut().unwrap();
        reference["bytes"] = json!(2 * 1024 * 1024 + 1);
        reference["scope"]["bytes"] = reference["bytes"].clone();
        assert!(document
            .validate()
            .unwrap_err()
            .to_string()
            .contains("128 MiB"));
        let reference = document.software[0].pending_work.as_mut().unwrap();
        reference["bytes"] = json!(1);
        reference["scope"]["bytes"] = json!(1);
        document.software[1].backup_destinations.insert(
            "extra".into(),
            BackupDestinationState {
                pending_work: Some(destination_reference("alternate", "extra", 1)),
                ..Default::default()
            },
        );
        assert!(document
            .validate()
            .unwrap_err()
            .to_string()
            .contains("64 frames"));
        Ok(())
    }
}

#[cfg(all(test, any(unix, windows)))]
mod provider_authority_tests {
    use super::*;

    const SOFTWARE: &str = "synthetic-app";
    const KINDS: [&str; 5] = [
        "tracking_baseline",
        "tracking_frozen_work",
        "tracking_full_capture",
        "tracking_capture_receipt",
        "tracking_capture_receipt_sidecar",
    ];

    fn fixture() -> Result<(tempfile::TempDir, MemoryVault, WorkspaceStore)> {
        let temp = tempfile::tempdir()?;
        let vault = MemoryVault::default();
        let store = WorkspaceStore::open_with_vault(
            &temp.path().join("workspace"),
            Arc::new(vault.clone()),
        )?;
        store.transaction(|document| {
            for id in ["a", "b"] {
                document.providers.push(ProviderRecord {
                    id: id.into(),
                    name: format!("Synthetic destination {id}"),
                    kind: "backblaze_b2".into(),
                    status: "disconnected".into(),
                    origin: "quicksave".into(),
                    read_only: false,
                    bucket: None,
                    prefix: None,
                    public_scope: BTreeMap::new(),
                    credential_ref: format!("provider.{id}"),
                    repository_key_ref: REPOSITORY_KEY_ACCOUNT.into(),
                    source_profile_id: None,
                    authority_revision: 0,
                    error: None,
                });
            }
            Ok(())
        })?;
        Ok((temp, vault, store))
    }

    fn scope_for(kind: &str, provider: Option<&str>) -> Value {
        let tracking = json!({"softwareId":SOFTWARE,"roots":[]});
        let capture = json!({"softwareId":SOFTWARE,"providerId":provider,"generation":1});
        match kind {
            "tracking_baseline" => json!({"tracking":tracking,"providerId":provider,
                "name":"baseline-fixture.json","hash":"01".repeat(32)}),
            "tracking_frozen_work" => {
                let mut reference = backup_destination_tests::pending_work_reference(SOFTWARE, 64);
                reference["scope"]["providerId"] = json!(provider);
                reference["scope"].take()
            }
            "tracking_capture_receipt_sidecar" => json!({"tracking":tracking,
                "captureScope":capture,"name":"receipt-fixture.json","hash":"02".repeat(32)}),
            "autosave" => json!({"tracking":tracking,"providerId":provider}),
            _ => capture,
        }
    }

    fn legacy_account(kind: &str) -> Result<String> {
        // Pin the pre-partition account derivation independently of the new code.
        let identity = serde_json::to_vec(&(kind, SOFTWARE))?;
        Ok(format!(
            "authority.{}",
            hex::encode(Sha256::digest(identity))
        ))
    }

    #[test]
    fn scoped_issuance_rotation_and_revocation_leave_other_provider_grants_live() -> Result<()> {
        let (_temp, _vault, store) = fixture()?;
        for kind in KINDS {
            let a = scope_for(kind, Some("a"));
            let b = scope_for(kind, Some("b"));
            let grant_a = store.issue_grant(kind, &a)?;
            let grant_b = store.issue_grant(kind, &b)?;
            assert_ne!(grant_a["authorityRef"], grant_b["authorityRef"], "{kind}");
            assert_ne!(grant_a["authorityRef"], legacy_account(kind)?, "{kind}");
            assert_eq!(
                store.verify_grant_batch(&[(kind, &a, &grant_a), (kind, &b, &grant_b)])?,
                [true, true],
                "{kind}"
            );
            let mut wrong_provider = grant_a.clone();
            wrong_provider["authorityRef"] = grant_b["authorityRef"].clone();
            assert!(!store.verify_grant(kind, &b, &wrong_provider)?, "{kind}");
            let next_b = store.issue_grant(kind, &b)?;
            assert!(!store.verify_grant(kind, &b, &grant_b)?, "{kind}");
            assert!(store.verify_grant(kind, &b, &next_b)?, "{kind}");
            store.revoke_grant(kind, &b)?;
            assert!(!store.verify_grant(kind, &b, &next_b)?, "{kind}");
            assert!(store.verify_grant(kind, &a, &grant_a)?, "{kind}");

            if kind == "tracking_frozen_work" {
                let mut reference = backup_destination_tests::pending_work_reference(SOFTWARE, 64);
                reference["scope"] = a;
                reference["grant"] = grant_a;
                store.update_software(&json!({"id":SOFTWARE,"name":"Synthetic work",
                    "backupDestinations":{"a":{"pendingWork":reference}}}))?;
                assert_eq!(
                    store.software_record_for_backup_destination(SOFTWARE, "a")?["pendingWork"],
                    reference
                );
            }
        }
        Ok(())
    }

    #[test]
    fn legacy_grants_keep_original_binding_until_their_own_slot_exists() -> Result<()> {
        for encrypted in [false, true] {
            let (temp, vault, writer) = fixture()?;
            let document = writer.document()?;
            let key = [0x42; 32];
            let nonce = "12".repeat(32);
            vault.seed(
                QUICKSAVE_VAULT_SERVICE,
                DEVICE_KEY_ACCOUNT,
                &hex::encode(key),
            )?;
            let mut legacy = Vec::new();
            for kind in KINDS {
                let a = scope_for(kind, Some("a"));
                let account = legacy_account(kind)?;
                let (_, signature) = seal_bound_grant(&key, &document, kind, &a, &nonce, &account)?;
                vault.seed(
                    QUICKSAVE_VAULT_SERVICE,
                    &account,
                    &json!({"version":1,"active":true,"nonce":nonce}).to_string(),
                )?;
                legacy.push((kind, a, signature));
            }
            if encrypted {
                writer.migrate_to_encrypted_state()?;
            }
            let reader = WorkspaceStore::open_with_vault(
                &temp.path().join("workspace"),
                Arc::new(vault.clone()),
            )?;
            for (kind, a, legacy) in &legacy {
                let b = scope_for(kind, Some("b"));
                assert!(reader.verify_grant(kind, a, legacy)?, "{kind}");
                assert!(!reader.verify_grant(kind, &b, legacy)?, "{kind}");
                let envelope = json!({"kind":kind,"scope":a});
                assert!(
                    !reader.cached_verify(&reader.document()?, &envelope, legacy)?,
                    "{kind}"
                );
                let grant_b = writer.issue_grant(kind, &b)?;
                assert!(reader.verify_grant(kind, a, legacy)?, "{kind}");
                assert!(reader.verify_grant(kind, &b, &grant_b)?, "{kind}");
                writer.revoke_grant(kind, &b)?;
                let prior_snapshot = reader.read_snapshot()?;
                assert!(prior_snapshot.verify_grant(kind, a, legacy)?, "{kind}");
                assert!(!reader.verify_grant(kind, &b, &grant_b)?, "{kind}");

                if !encrypted {
                    // Revoking a provider that has never had a scoped grant
                    // must durably shadow just that provider's legacy nonce.
                    writer.revoke_grant(kind, a)?;
                } else {
                    let grant_a = writer.issue_grant(kind, a)?;
                    assert!(reader.verify_grant(kind, a, &grant_a)?, "{kind}");
                }
                assert!(!reader.verify_grant(kind, a, legacy)?, "{kind}");
                let stale = prior_snapshot.verify_grant(kind, a, legacy);
                if encrypted {
                    assert!(
                        stale.unwrap_err().is::<MetadataProjectionChanged>(),
                        "{kind}"
                    );
                } else {
                    assert!(!stale?, "{kind}");
                }
                assert!(
                    !reader.read_snapshot()?.verify_grant(kind, a, legacy)?,
                    "{kind}"
                );
                assert!(
                    !reader.with_metadata_verification_snapshot(
                        || reader.verify_grant(kind, a, legacy)
                    )?,
                    "{kind}"
                );
                assert_eq!(
                    reader.with_metadata_admission(|admission| {
                        admission.verify_grant_batch(&[(kind, a, legacy)])
                    })?,
                    [false],
                    "{kind}"
                );
                assert!(
                    !reader.cached_verify(&reader.document()?, &envelope, legacy)?,
                    "{kind}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn null_provider_fixtures_and_tracking_autosave_keep_shared_legacy_slots() -> Result<()> {
        let (_temp, _vault, store) = fixture()?;
        for kind in KINDS.into_iter().chain(["tracking", "autosave"]) {
            let mut a = scope_for(kind, None);
            let b = if matches!(kind, "tracking" | "autosave") {
                a = scope_for(kind, Some("a"));
                scope_for(kind, Some("b"))
            } else {
                let mut omitted = a.clone();
                let target = if kind == "tracking_capture_receipt_sidecar" {
                    &mut omitted["captureScope"]
                } else {
                    &mut omitted
                };
                target.as_object_mut().unwrap().remove("providerId");
                omitted
            };
            let first = store.issue_grant(kind, &a)?;
            let next = store.issue_grant(kind, &b)?;
            assert_eq!(first["authorityRef"], legacy_account(kind)?, "{kind}");
            assert_eq!(first["authorityRef"], next["authorityRef"], "{kind}");
            assert!(!store.verify_grant(kind, &a, &first)?, "{kind}");
            assert!(store.verify_grant(kind, &b, &next)?, "{kind}");
        }
        Ok(())
    }
}

#[cfg(all(test, any(unix, windows)))]
mod drive_folder_health_tests {
    use super::*;

    #[test]
    fn drive_folder_health_readback_requires_the_same_durable_provider_profile() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let store = WorkspaceStore::open_with_vault(
            &temporary.path().join("workspace"),
            Arc::new(MemoryVault::default()),
        )?;
        let configured = store.connect_provider(&json!({
            "kind":"google_drive","name":"Google Drive","prefix":"synthetic-root",
            "fields":{"client_id":"synthetic-desktop-client"},
            "credentials":{"type":"o_auth2","value":{"access_token":"PRIVATE-ACCESS",
                "refresh_token":"PRIVATE-REFRESH","expires_at":1900000000}},
        }))?;
        let id = configured["providers"][0]["id"].as_str().unwrap();
        let prior = serde_json::to_value(&store.document()?.providers[0])?;
        store.record_provider_health(id, &json!({"canList":false}))?;
        let report = json!({"providerId":id,"canList":true,"canRead":false,
            "repositoryAccessible":true,"repositoryEmpty":true,"keyVerified":false});
        assert!(store
            .record_drive_folder_health(id, &prior, &report)
            .is_err());
        let current = serde_json::to_value(&store.document()?.providers[0])?;
        assert_eq!(current["status"], "error");
        store.record_drive_folder_health(id, &current, &report)?;
        assert_eq!(store.document()?.providers[0].status, "connected");
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod locked_secret_integration_tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, MemoryVault, WorkspaceStore) {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let approved = base.join("opencode");
        let temp = tempfile::Builder::new()
            .prefix("quicksave-locked-secrets-")
            .tempdir_in(if approved.is_dir() { approved } else { base })
            .unwrap();
        let vault = MemoryVault::default();
        let store = WorkspaceStore::open_with_vault(
            &temp.path().join("workspace"),
            Arc::new(vault.clone()),
        )
        .unwrap();
        (temp, vault, store)
    }

    fn initialize(store: &WorkspaceStore, vault: &MemoryVault) {
        let mut contents = encrypted_vault::VaultContents {
            entries: BTreeMap::new(),
        };
        for account in vault.accounts(QUICKSAVE_VAULT_SERVICE).unwrap() {
            let value = vault
                .read(QUICKSAVE_VAULT_SERVICE, &account)
                .unwrap()
                .unwrap();
            contents.entries.insert(account, value.to_string());
        }
        let locked = store.inner.file.lock().unwrap();
        secret_store::LockedSecretAccess::initialize(
            &locked,
            vault,
            store.encrypted_workspace_binding().unwrap(),
            contents,
        )
        .unwrap();
    }

    #[test]
    fn encrypted_metadata_and_open_stay_vault_free_and_preserve_slots() {
        let (temp, vault, store) = fixture();
        initialize(&store, &vault);
        let slots = store.document().unwrap().encrypted_secrets;
        vault.deny_access(true).unwrap();
        let reopened = WorkspaceStore::open_with_vault(
            &temp.path().join("workspace"),
            Arc::new(vault.clone()),
        )
        .unwrap();
        reopened
            .transaction(|document| {
                document.settings.launch_at_login = true;
                Ok(())
            })
            .unwrap();
        assert_eq!(reopened.document().unwrap().encrypted_secrets, slots);
        let public = reopened.sanitized().unwrap();
        assert!(public.get("encryptedSecrets").is_none());
        assert!(!reopened
            .verify_grant("tracking", &json!({}), &Value::Null)
            .unwrap());
        assert!(reopened
            .transaction(|document| {
                document.encrypted_secrets = None;
                Ok(())
            })
            .is_err());
    }

    #[test]
    fn independently_durable_revocation_survives_failed_metadata_closure() {
        let (_temp, vault, store) = fixture();
        let scope = json!({"softwareId":"synthetic-app"});
        let signature = store.issue_grant("tracking", &scope).unwrap();
        initialize(&store, &vault);
        let before = store.document().unwrap();
        let failure: Result<()> = store.transaction_with_secrets(|document, access| {
            store.revoke_bound(access, "tracking", &scope)?;
            document.settings.launch_at_login = true;
            bail!("synthetic metadata failure")
        });
        assert!(failure.is_err());
        let after = store.document().unwrap();
        assert_eq!(after.generation, before.generation);
        assert!(!after.settings.launch_at_login);
        assert_ne!(after.encrypted_secrets, before.encrypted_secrets);
        assert!(!store.verify_grant("tracking", &scope, &signature).unwrap());
    }

    #[test]
    fn encrypted_verification_reads_fresh_anchor_without_republishing_metadata() {
        let (_temp, vault, store) = fixture();
        let scope = json!({"softwareId":"synthetic-app"});
        let signature = store.issue_grant("tracking", &scope).unwrap();
        initialize(&store, &vault);
        let snapshot = store.read_snapshot().unwrap();
        assert!(snapshot
            .verify_grant("tracking", &scope, &signature)
            .unwrap());
        assert!(snapshot.is_current().unwrap());
        vault
            .seed(
                QUICKSAVE_VAULT_SERVICE,
                secret_store::ENCRYPTED_VAULT_ACCOUNT,
                "{}",
            )
            .unwrap();
        assert!(snapshot
            .verify_grant("tracking", &scope, &signature)
            .is_err());
    }

    #[test]
    fn old_legacy_document_cannot_resurrect_retained_native_authority() {
        let (temp, vault, store) = fixture();
        let scope = json!({"softwareId":"synthetic-app"});
        let signature = store.issue_grant("tracking", &scope).unwrap();
        let legacy = encode_document(&store.document().unwrap()).unwrap();
        initialize(&store, &vault);
        std::fs::write(temp.path().join("workspace/state.json"), legacy).unwrap();
        // Metadata remains readable, but retained source native items are not
        // usable as a rollback fallback after explicit initialization.
        assert!(store.document().unwrap().encrypted_secrets.is_none());
        assert!(store.verify_grant("tracking", &scope, &signature).is_err());
    }
}
