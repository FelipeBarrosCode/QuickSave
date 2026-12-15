// SPDX-License-Identifier: GPL-3.0-only
//! A borrowed, non-reentrant state-lock context. The native item selects exactly
//! one encrypted slot; neither local generation nor a recovery fallback does.
use crate::{
    decode_document, encode_document,
    encrypted_vault::{EncryptedVault, VaultContents},
    migration::MigrationStage,
    pending_legacy::{LegacyCredentialDeferred, PendingLegacy, PENDING_LEGACY_ACCOUNT},
    state_file::LockedState,
    CredentialVault, WorkspaceDocument, QUICKSAVE_VAULT_SERVICE,
};
use anyhow::{ensure, Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const ENCRYPTED_VAULT_ACCOUNT: &str = "QuickSaveEncryptedStateVault.v1";
const MAX_ANCHOR_BYTES: usize = 4096;
pub(crate) const INACTIVE_GRANT: &str = r#"{"version":1,"active":false}"#;

#[derive(Debug)]
pub(crate) enum VaultIntegrityFailure {
    MissingNativeItem,
    InvalidNativeItem,
    DifferentWorkspace,
    MissingEncryptedState,
    StateDoesNotMatch,
    StateAuthenticationFailed,
}

impl VaultIntegrityFailure {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::MissingNativeItem => "missing_native_item",
            Self::InvalidNativeItem => "invalid_native_item",
            Self::DifferentWorkspace => "different_workspace",
            Self::MissingEncryptedState => "missing_encrypted_state",
            Self::StateDoesNotMatch => "state_does_not_match",
            Self::StateAuthenticationFailed => "state_authentication_failed",
        }
    }
}

impl std::fmt::Display for VaultIntegrityFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MissingNativeItem => "The existing QuickSave encryption-key item could not be found. Explicit recovery is required; no replacement key was created.",
            Self::InvalidNativeItem => "The existing QuickSave encryption-key item has an invalid or unsupported format. It was not replaced.",
            Self::DifferentWorkspace => "The existing QuickSave encryption-key item belongs to a different local workspace. It was not replaced.",
            Self::MissingEncryptedState => "The encrypted local workspace state is missing. The existing encryption-key item was not replaced.",
            Self::StateDoesNotMatch => "The local workspace state does not match the saved encryption-key item. Explicit recovery is required.",
            Self::StateAuthenticationFailed => "The encrypted local workspace state failed its integrity check. Explicit recovery is required.",
        })
    }
}

impl std::error::Error for VaultIntegrityFailure {}

/// Request-scoped logical secret operations. Intentionally NOT Send + Sync:
/// a borrowed OS-lock context must not impersonate a process-global vault.
pub(crate) trait SecretAccess {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>>;
    fn write(&self, service: &str, account: &str, value: &str) -> Result<()>;
    fn delete(&self, service: &str, account: &str) -> Result<()>;
    fn revoke_provider_and_autosave(&self, credential: &str, grants: &[String]) -> Result<()> {
        self.delete(QUICKSAVE_VAULT_SERVICE, credential)?;
        for grant in grants {
            self.write(QUICKSAVE_VAULT_SERVICE, grant, INACTIVE_GRANT)?;
        }
        Ok(())
    }
}

/// Explicit compatibility boundary, selected only for an unmigrated document.
/// This wrapper is never consulted by LockedSecretAccess for missing entries.
pub(crate) struct LegacySecretAccess<'a>(pub(crate) &'a dyn CredentialVault);

impl SecretAccess for LegacySecretAccess<'_> {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
        self.0.read(service, account)
    }
    fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
        ensure!(
            account != PENDING_LEGACY_ACCOUNT,
            "reserved migration account"
        );
        self.0.write(service, account, value)
    }
    fn delete(&self, service: &str, account: &str) -> Result<()> {
        ensure!(
            account != PENDING_LEGACY_ACCOUNT,
            "reserved migration account"
        );
        self.0.delete(service, account)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EncryptedSecretsSlots {
    pub current: EncryptedVault,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<EncryptedVault>,
}

impl EncryptedSecretsSlots {
    pub(crate) fn validate(&self) -> Result<()> {
        self.current.validate()?;
        if let Some(candidate) = &self.candidate {
            candidate.validate()?;
            ensure!(
                self.current.revision.checked_add(1) == Some(candidate.revision),
                "encrypted vault candidate revision is not consecutive"
            );
        }
        Ok(())
    }

    fn selected(&self, anchor: &Anchor) -> Result<&EncryptedVault> {
        self.validate()?;
        for envelope in std::iter::once(&self.current).chain(self.candidate.iter()) {
            if envelope.revision == anchor.revision && envelope.digest()? == anchor.digest {
                return Ok(envelope);
            }
        }
        Err(VaultIntegrityFailure::StateDoesNotMatch.into())
    }
}

// Never Debug: the one native item contains the KEK as well as the anchor.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Anchor {
    version: u32,
    workspace_binding: [u8; 32],
    key: [u8; 32],
    revision: u64,
    digest: [u8; 32],
}

impl Drop for Anchor {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn read_native_anchor(vault: &dyn CredentialVault, workspace_binding: &[u8; 32]) -> Result<Anchor> {
    let anchor = read_anchor_item(vault)?;
    ensure!(
        &anchor.workspace_binding == workspace_binding,
        VaultIntegrityFailure::DifferentWorkspace
    );
    Ok(anchor)
}

fn read_anchor_item(vault: &dyn CredentialVault) -> Result<Anchor> {
    let encoded = vault
        .read(QUICKSAVE_VAULT_SERVICE, ENCRYPTED_VAULT_ACCOUNT)?
        .ok_or(VaultIntegrityFailure::MissingNativeItem)?;
    ensure!(
        encoded.len() <= MAX_ANCHOR_BYTES,
        VaultIntegrityFailure::InvalidNativeItem
    );
    let anchor: Anchor =
        serde_json::from_str(&encoded).map_err(|_| VaultIntegrityFailure::InvalidNativeItem)?;
    ensure!(
        anchor.version == 1 && anchor.revision > 0,
        VaultIntegrityFailure::InvalidNativeItem
    );
    Ok(anchor)
}

/// READ-ONLY, request-scoped metadata verification. No filesystem access and no
/// publication authority. Parent must retain its end-of-frame state/root check.
/// Retain ONE context per frame to reuse decryption; every read still fetches
/// the actual persistent native anchor before consulting the decrypted map.
pub(crate) struct SnapshotSecretAccess {
    slots: EncryptedSecretsSlots,
    vault: Arc<dyn CredentialVault>,
    workspace_binding: [u8; 32],
    current_digest: [u8; 32],
    candidate_digest: Option<[u8; 32]>,
    invalidated: Cell<bool>,
    // Neither this context, the anchor nor decrypted contents implement Debug.
    // VaultContents and Anchor zeroize their secrets on eviction/drop.
    cached: RefCell<Option<(Anchor, VaultContents)>>,
}

impl SnapshotSecretAccess {
    pub(crate) fn new(
        snapshot: &WorkspaceDocument,
        vault: Arc<dyn CredentialVault>,
        workspace_binding: [u8; 32],
    ) -> Result<Self> {
        let slots = snapshot
            .encrypted_secrets
            .as_ref()
            .context("metadata snapshot has no encrypted vault")?;
        slots.validate()?;
        Ok(Self {
            slots: slots.clone(),
            vault,
            workspace_binding,
            current_digest: slots.current.digest()?,
            candidate_digest: slots
                .candidate
                .as_ref()
                .map(EncryptedVault::digest)
                .transpose()?,
            invalidated: Cell::new(false),
            cached: RefCell::new(None),
        })
    }

    fn selected(&self, anchor: &Anchor) -> Result<&EncryptedVault> {
        if anchor.revision == self.slots.current.revision && anchor.digest == self.current_digest {
            return Ok(&self.slots.current);
        }
        if let Some(candidate) = &self.slots.candidate {
            if anchor.revision == candidate.revision && Some(anchor.digest) == self.candidate_digest
            {
                return Ok(candidate);
            }
        }
        Err(crate::MetadataProjectionChanged.into())
    }
}

impl SecretAccess for SnapshotSecretAccess {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
        ensure!(
            service == QUICKSAVE_VAULT_SERVICE,
            "legacy vault fallback forbidden"
        );
        validate_account(account)?;
        // Never move this check behind the plaintext cache or accept missing /
        // denied native state as permission to reuse a previous successful read.
        let anchor = read_native_anchor(self.vault.as_ref(), &self.workspace_binding)?;
        if self.invalidated.get() {
            return Err(crate::MetadataProjectionChanged.into());
        }
        let mut cached = self.cached.borrow_mut();
        if let Some((previous, _)) = cached.as_ref() {
            if previous != &anchor {
                // Even when both envelopes appear in the frozen document, an
                // observed transition invalidates this frame rather than mixing
                // old and new authority across its individual verifications.
                *cached = None;
                self.invalidated.set(true);
                return Err(crate::MetadataProjectionChanged.into());
            }
        } else {
            let envelope = self.selected(&anchor).inspect_err(|_| {
                self.invalidated.set(true);
            })?;
            let contents = envelope.open(
                &anchor.key,
                &self.workspace_binding,
                anchor.revision,
                &anchor.digest,
            )?;
            PendingLegacy::from_contents(&contents)?;
            *cached = Some((anchor, contents));
        }
        read_entry(
            &cached
                .as_ref()
                .context("metadata secret cache is unavailable")?
                .1,
            account,
        )
    }

    fn write(&self, _: &str, _: &str, _: &str) -> Result<()> {
        anyhow::bail!("metadata snapshot secret access is read-only")
    }

    fn delete(&self, _: &str, _: &str) -> Result<()> {
        anyhow::bail!("metadata snapshot secret access is read-only")
    }
}

fn open_selected<'a>(
    document: &'a WorkspaceDocument,
    anchor: &Anchor,
    workspace_binding: &[u8; 32],
) -> Result<(&'a EncryptedVault, VaultContents)> {
    let selected = document
        .encrypted_secrets
        .as_ref()
        .ok_or(VaultIntegrityFailure::MissingEncryptedState)?
        .selected(anchor)?;
    let contents = selected
        .open(
            &anchor.key,
            workspace_binding,
            anchor.revision,
            &anchor.digest,
        )
        .map_err(|_| VaultIntegrityFailure::StateAuthenticationFailed)?;
    PendingLegacy::from_contents(&contents)
        .map_err(|_| VaultIntegrityFailure::StateAuthenticationFailed)?;
    Ok((selected, contents))
}

#[cfg(windows)]
pub(crate) fn verify_existing_encrypted_storage(
    document: &WorkspaceDocument,
    vault: &dyn CredentialVault,
    binding: &[u8; 32],
) -> Result<()> {
    ensure!(
        document.encrypted_secrets.is_some(),
        VaultIntegrityFailure::MissingEncryptedState
    );
    let anchor = read_native_anchor(vault, binding)?;
    open_selected(document, &anchor, binding)?;
    Ok(())
}

struct LockedGrantReads<'a>(&'a VaultContents);

impl SecretAccess for LockedGrantReads<'_> {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
        ensure!(
            service == QUICKSAVE_VAULT_SERVICE,
            "legacy vault fallback forbidden"
        );
        validate_account(account)?;
        read_entry(self.0, account)
    }

    fn write(&self, _: &str, _: &str, _: &str) -> Result<()> {
        anyhow::bail!("grant batch read context is read-only")
    }

    fn delete(&self, _: &str, _: &str) -> Result<()> {
        anyhow::bail!("grant batch read context is read-only")
    }
}

/// The caller keeps the workspace state lock throughout this synchronous call.
/// Unlike an unlocked metadata snapshot, supported mutations cannot interleave
/// between the two native reads. Still detect an observed anchor change.
pub(crate) fn with_locked_grant_reads<R>(
    document: &WorkspaceDocument,
    vault: &dyn CredentialVault,
    binding: &[u8; 32],
    read: impl FnOnce(&dyn SecretAccess) -> Result<R>,
) -> Result<R> {
    let anchor = read_native_anchor(vault, binding)?;
    let (_, contents) = open_selected(document, &anchor, binding)?;
    let result = read(&LockedGrantReads(&contents))?;
    ensure!(
        read_native_anchor(vault, binding)? == anchor,
        "native vault anchor changed during grant batch"
    );
    Ok(result)
}

pub(crate) type GrantInsertions = Vec<(String, Zeroizing<String>)>;

pub(crate) struct LockedSecretAccess<'a> {
    locked: &'a LockedState<'a>,
    vault: &'a dyn CredentialVault,
    workspace_binding: [u8; 32],
    persisted: RefCell<WorkspaceDocument>,
}

impl<'a> LockedSecretAccess<'a> {
    /// Only the explicit reconnect ticket may use the previous directory's
    /// binding. The native anchor must still select and decrypt this exact
    /// revision. Never accept a caller-provided old binding, key or revision.
    pub(crate) fn reconnect(
        locked: &'a LockedState<'a>,
        vault: &'a dyn CredentialVault,
        workspace_binding: [u8; 32],
        document: WorkspaceDocument,
    ) -> Result<()> {
        let anchor = read_anchor_item(vault)?;
        let (current, contents) = open_selected(&document, &anchor, &anchor.workspace_binding)?;
        if anchor.workspace_binding == workspace_binding {
            return Ok(());
        }
        let current = current.clone();
        let access = Self {
            locked,
            vault,
            workspace_binding,
            persisted: RefCell::new(document),
        };
        access.commit_candidate(anchor, current, &contents)
    }

    /// Never initializes, falls back to legacy entries, or acquires another lock.
    pub(crate) fn new(
        locked: &'a LockedState<'a>,
        vault: &'a dyn CredentialVault,
        workspace_binding: [u8; 32],
    ) -> Result<Self> {
        let document = decode_document(&locked.read()?.context("workspace state disappeared")?)?;
        ensure!(
            document.encrypted_secrets.is_some(),
            VaultIntegrityFailure::MissingEncryptedState
        );
        let access = Self {
            locked,
            vault,
            workspace_binding,
            persisted: RefCell::new(document),
        };
        // Authentication, not merely schema validation, is required on entry.
        let _ = access.load()?;
        Ok(access)
    }

    /// Explicit creation/migration only. Caller supplies the COMPLETE trusted
    /// inventory. No source item is modified or used as a missing-entry fallback.
    /// Failure after file publication deliberately leaves a fail-closed state.
    pub(crate) fn initialize(
        locked: &'a LockedState<'a>,
        vault: &'a dyn CredentialVault,
        workspace_binding: [u8; 32],
        contents: VaultContents,
    ) -> Result<Self> {
        PendingLegacy::from_contents(&contents)?;
        let mut document =
            decode_document(&locked.read()?.context("workspace state disappeared")?)?;
        ensure!(
            document.encrypted_secrets.is_none(),
            "encrypted vault is already present; initialization cannot reset it"
        );
        ensure!(
            vault
                .read(QUICKSAVE_VAULT_SERVICE, ENCRYPTED_VAULT_ACCOUNT)
                .context(MigrationStage::CheckNativeAnchor)?
                .is_none(),
            "native encrypted vault item already exists; initialization cannot replace it"
        );
        let mut anchor = Anchor {
            version: 1,
            workspace_binding,
            key: [0; 32],
            revision: 1,
            digest: [0; 32],
        };
        OsRng
            .try_fill_bytes(&mut anchor.key)
            .map_err(|_| anyhow::anyhow!("secure vault randomness unavailable"))?;
        let envelope = EncryptedVault::seal(&anchor.key, &workspace_binding, 1, &contents)?;
        anchor.digest = envelope.digest()?;
        document.encrypted_secrets = Some(EncryptedSecretsSlots {
            current: envelope,
            candidate: None,
        });
        document.credential_setup_pending = PendingLegacy::from_contents(&contents)?.is_some();
        // Preflight complete file bounds before touching the native item.
        let bytes = encode_document(&document)?;
        locked
            .replace(&bytes)
            .context(MigrationStage::WriteEncrypted)?;
        ensure!(
            locked
                .read()
                .context(MigrationStage::WriteEncrypted)?
                .as_deref()
                == Some(bytes.as_slice()),
            MigrationStage::WriteEncrypted
        );
        let access = Self {
            locked,
            vault,
            workspace_binding,
            persisted: RefCell::new(document),
        };
        access
            .write_anchor(&anchor)
            .map_err(|error| MigrationStage::CommitAnchor.attach(error))?;
        let _ = access
            .load()
            .map_err(|error| MigrationStage::VerifyAnchor.attach(error))?;
        Ok(access)
    }

    fn read_anchor(&self) -> Result<Anchor> {
        read_native_anchor(self.vault, &self.workspace_binding)
    }

    fn write_anchor(&self, expected: &Anchor) -> Result<()> {
        let encoded = Zeroizing::new(
            serde_json::to_string(expected)
                .map_err(|_| anyhow::anyhow!("native vault anchor encoding failed"))?,
        );
        ensure!(
            encoded.len() <= MAX_ANCHOR_BYTES,
            "native vault anchor exceeds limit"
        );
        // Even an error may have changed the native item. Do not compensate by
        // restoring an older key/anchor, and attempt read-back on either outcome.
        let outcome = self
            .vault
            .write(QUICKSAVE_VAULT_SERVICE, ENCRYPTED_VAULT_ACCOUNT, &encoded);
        let observed = self.read_anchor()?;
        ensure!(
            &observed == expected,
            "native vault anchor failed read-back verification"
        );
        outcome?;
        Ok(())
    }

    fn load(&self) -> Result<(Anchor, EncryptedVault, VaultContents)> {
        let document =
            decode_document(&self.locked.read()?.context("workspace state disappeared")?)?;
        let anchor = self.read_anchor()?;
        let (envelope, contents) = open_selected(&document, &anchor, &self.workspace_binding)?;
        let envelope = envelope.clone();
        *self.persisted.borrow_mut() = document;
        Ok((anchor, envelope, contents))
    }

    fn replace_document(&self, document: WorkspaceDocument) -> Result<()> {
        self.replace_document_if(document, &|| true)?;
        Ok(())
    }

    fn replace_document_if(
        &self,
        document: WorkspaceDocument,
        is_current: &dyn Fn() -> bool,
    ) -> Result<bool> {
        let bytes = encode_document(&document)?;
        // Refresh the observed native file version before EVERY replacement,
        // but never overwrite an intervening edit simply because it was reread.
        self.check_persisted()?;
        if !is_current() {
            return Ok(false);
        }
        self.locked.replace(&bytes)?;
        ensure!(
            self.locked.read()?.as_deref() == Some(bytes.as_slice()),
            "encrypted workspace replacement failed read-back"
        );
        *self.persisted.borrow_mut() = document;
        Ok(true)
    }

    fn check_persisted(&self) -> Result<()> {
        let observed =
            decode_document(&self.locked.read()?.context("workspace state disappeared")?)?;
        ensure!(
            observed == *self.persisted.borrow(),
            "workspace changed during encrypted vault operation"
        );
        Ok(())
    }

    fn mutate(&self, change: impl FnOnce(&mut VaultContents) -> Result<bool>) -> Result<()> {
        let (anchor, current, mut contents) = self.load()?;
        if !change(&mut contents)? {
            return Ok(());
        }
        self.commit_candidate(anchor, current, &contents)
    }

    /// Cold grants alone may stage INSERTS before committing once. This is not
    /// SecretAccess::write: no live value, tombstone or deferred entry can be
    /// replaced, and no other caller receives deferred mutation semantics.
    pub(crate) fn insert_cold_grants<R>(
        locked: &'a LockedState<'a>,
        vault: &'a dyn CredentialVault,
        workspace_binding: [u8; 32],
        document: WorkspaceDocument,
        build: impl FnOnce(&WorkspaceDocument, &dyn SecretAccess) -> Result<(R, GrantInsertions)>,
        check_binding: impl FnOnce() -> Result<()>,
    ) -> Result<R> {
        let access = Self {
            locked,
            vault,
            workspace_binding,
            persisted: RefCell::new(document),
        };
        let anchor = access.read_anchor()?;
        let document = access.persisted.borrow();
        let (current, mut contents) = open_selected(&document, &anchor, &workspace_binding)?;
        let (result, insertions) = build(&document, &LockedGrantReads(&contents))?;
        let current = (!insertions.is_empty()).then(|| current.clone());
        drop(document);
        ensure!(insertions.len() <= 4, "too many cold grant slots");
        for (account, value) in insertions {
            validate_account(&account)?;
            ensure!(
                (account == crate::DEVICE_KEY_ACCOUNT || account.starts_with("authority."))
                    && read_entry(&contents, &account)?.is_none(),
                "cold grant transaction cannot replace an existing entry"
            );
            contents.entries.insert(account, value.to_string());
        }
        check_binding()?;
        ensure!(
            access.read_anchor()? == anchor,
            "native vault anchor changed during cold grant issuance"
        );
        if let Some(current) = current {
            access.commit_candidate(anchor, current, &contents)?;
        } else {
            access.check_persisted()?;
        }
        Ok(result)
    }

    fn commit_candidate(
        &self,
        mut anchor: Anchor,
        current: EncryptedVault,
        contents: &VaultContents,
    ) -> Result<()> {
        let revision = anchor
            .revision
            .checked_add(1)
            .context("vault revision exhausted")?;
        let candidate =
            EncryptedVault::seal(&anchor.key, &self.workspace_binding, revision, contents)?;
        let digest = candidate.digest()?;
        // Always derive metadata from the last PERSISTED state, never from an
        // outer transaction's edited document.
        let mut prepared = self.persisted.borrow().clone();
        prepared.encrypted_secrets = Some(EncryptedSecretsSlots {
            current,
            candidate: Some(candidate),
        });
        self.replace_document(prepared)?;
        if anchor.workspace_binding != self.workspace_binding {
            // The old directory has its own lock. Do not supersede an
            // intervening update there while staging the relocated envelope.
            ensure!(
                read_anchor_item(self.vault)? == anchor,
                VaultIntegrityFailure::StateDoesNotMatch
            );
            anchor.workspace_binding = self.workspace_binding;
        }
        anchor.revision = revision;
        anchor.digest = digest;
        self.write_anchor(&anchor)?;
        // Leave both slots durable. The next mutation or publish normalizes;
        // absence of cleanup can never undo the anchor-selected mutation.
        Ok(())
    }

    pub(crate) fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
        ensure!(
            service == QUICKSAVE_VAULT_SERVICE,
            "legacy vault fallback forbidden"
        );
        validate_account(account)?;
        let (_, _, contents) = self.load()?;
        read_entry(&contents, account)
    }

    pub(crate) fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
        ensure!(
            service == QUICKSAVE_VAULT_SERVICE,
            "writes outside QuickSave vault forbidden"
        );
        validate_account(account)?;
        ensure!(
            account != PENDING_LEGACY_ACCOUNT,
            "reserved migration account"
        );
        ensure!(
            value.len() <= crate::encrypted_vault::MAX_PLAINTEXT,
            "encrypted vault value exceeds limit"
        );
        self.mutate(|contents| {
            let removed_pending = remove_pending(contents, account)?;
            if contents
                .entries
                .get(account)
                .is_some_and(|old| old == value)
            {
                return Ok(removed_pending);
            }
            if let Some(mut previous) = contents.entries.insert(account.into(), value.into()) {
                previous.zeroize();
            }
            Ok(true)
        })
    }

    pub(crate) fn delete(&self, service: &str, account: &str) -> Result<()> {
        ensure!(
            service == QUICKSAVE_VAULT_SERVICE,
            "deletes outside QuickSave vault forbidden"
        );
        validate_account(account)?;
        ensure!(
            account != PENDING_LEGACY_ACCOUNT,
            "reserved migration account"
        );
        self.mutate(|contents| {
            let removed_pending = remove_pending(contents, account)?;
            if let Some(mut previous) = contents.entries.remove(account) {
                previous.zeroize();
                return Ok(true);
            }
            Ok(removed_pending)
        })
    }

    /// Only the caller holding the state lock may supply the verified source
    /// values. Exact pending keys prevent resurrection after grant/revocation.
    pub(crate) fn complete_legacy_import(&self, entries: &BTreeMap<String, String>) -> Result<()> {
        self.mutate(|contents| {
            let manifest = PendingLegacy::from_contents(contents)?
                .context("no pending legacy import exists")?;
            ensure!(
                entries.keys().eq(manifest.remaining().iter()),
                "legacy import payload does not match pending accounts"
            );
            for (account, value) in entries {
                validate_account(account)?;
                ensure!(
                    !contents.entries.contains_key(account),
                    "legacy import would overwrite a current credential"
                );
                ensure!(
                    value.len() <= crate::encrypted_vault::MAX_PLAINTEXT,
                    "legacy import value exceeds limit"
                );
            }
            for (account, value) in entries {
                contents.entries.insert(account.clone(), value.clone());
            }
            if let Some(mut encoded) = contents.entries.remove(PENDING_LEGACY_ACCOUNT) {
                encoded.zeroize();
            }
            Ok(true)
        })
    }

    /// Parent owns metadata generation arithmetic. This method only merges the
    /// freshly authenticated committed slot into the supplied metadata candidate.
    pub(crate) fn publish_metadata(&self, document: &WorkspaceDocument) -> Result<()> {
        self.publish_metadata_if(document, &|| true)?;
        Ok(())
    }

    pub(crate) fn publish_metadata_if(
        &self,
        document: &WorkspaceDocument,
        is_current: &dyn Fn() -> bool,
    ) -> Result<bool> {
        let (_, selected, contents) = self.load()?;
        let mut merged = document.clone();
        merged.encrypted_secrets = Some(EncryptedSecretsSlots {
            current: selected,
            candidate: None,
        });
        merged.credential_setup_pending = PendingLegacy::from_contents(&contents)?.is_some();
        self.replace_document_if(merged, is_current)
    }
}

fn read_entry(contents: &VaultContents, account: &str) -> Result<Option<Zeroizing<String>>> {
    let manifest = PendingLegacy::from_contents(contents)?;
    if !contents.entries.contains_key(account)
        && manifest.as_ref().is_some_and(|pending| {
            pending
                .remaining()
                .binary_search_by(|candidate| candidate.as_str().cmp(account))
                .is_ok()
        })
    {
        return Err(LegacyCredentialDeferred.into());
    }
    Ok(contents.entries.get(account).cloned().map(Zeroizing::new))
}

fn remove_pending(contents: &mut VaultContents, account: &str) -> Result<bool> {
    let Some(mut manifest) = PendingLegacy::from_contents(contents)? else {
        return Ok(false);
    };
    if !manifest.remove(account) {
        return Ok(false);
    }
    manifest.install(contents)?;
    Ok(true)
}

fn validate_account(account: &str) -> Result<()> {
    ensure!(
        !account.is_empty() && account.len() <= 512 && !account.chars().any(char::is_control),
        "invalid encrypted vault account"
    );
    Ok(())
}

impl SecretAccess for LockedSecretAccess<'_> {
    fn read(&self, service: &str, account: &str) -> Result<Option<Zeroizing<String>>> {
        LockedSecretAccess::read(self, service, account)
    }
    fn write(&self, service: &str, account: &str, value: &str) -> Result<()> {
        LockedSecretAccess::write(self, service, account, value)
    }
    fn delete(&self, service: &str, account: &str) -> Result<()> {
        LockedSecretAccess::delete(self, service, account)
    }

    fn revoke_provider_and_autosave(&self, credential: &str, grants: &[String]) -> Result<()> {
        validate_account(credential)?;
        ensure!(
            credential.starts_with("provider.") && grants.len() <= crate::model::MAX_SOFTWARE,
            "invalid provider revocation batch"
        );
        for grant in grants {
            validate_account(grant)?;
            ensure!(
                grant.starts_with("authority."),
                "invalid provider autosave authority account"
            );
        }
        // One anchor-selected mutation revokes the credential and all affected
        // nonces before the outer metadata transaction marks them disconnected.
        self.mutate(|contents| {
            let mut changed = remove_pending(contents, credential)?;
            if let Some(mut previous) = contents.entries.remove(credential) {
                previous.zeroize();
                changed = true;
            }
            for account in grants {
                let pending = remove_pending(contents, account)?;
                match contents.entries.get_mut(account) {
                    Some(value) if value != INACTIVE_GRANT => {
                        value.zeroize();
                        *value = INACTIVE_GRANT.into();
                        changed = true;
                    }
                    None if pending => {
                        contents
                            .entries
                            .insert(account.clone(), INACTIVE_GRANT.into());
                    }
                    _ => {}
                }
                changed |= pending;
            }
            Ok(changed)
        })
    }
}

#[cfg(test)]
mod grant_read_tests {
    use super::*;
    use crate::MemoryVault;
    use serde_json::json;

    #[test]
    fn grant_batch_opens_only_the_selected_slot_and_rejects_anchor_change() -> Result<()> {
        let binding = [7; 32];
        let key = [22; 32];
        let encrypt = |revision, value: &str| {
            EncryptedVault::seal(
                &key,
                &binding,
                revision,
                &VaultContents {
                    entries: BTreeMap::from([("authority.fixture".into(), value.into())]),
                },
            )
        };
        let current = encrypt(2, "old")?;
        let candidate = encrypt(3, "new")?;
        let anchor_for = |slot: &EncryptedVault| -> Result<Zeroizing<String>> {
            Ok(Zeroizing::new(serde_json::to_string(&Anchor {
                version: 1,
                workspace_binding: binding,
                key,
                revision: slot.revision,
                digest: slot.digest()?,
            })?))
        };
        let old = anchor_for(&current)?;
        let new = anchor_for(&candidate)?;
        let document = WorkspaceDocument {
            encrypted_secrets: Some(EncryptedSecretsSlots {
                current,
                candidate: Some(candidate),
            }),
            ..WorkspaceDocument::default()
        };
        let vault = MemoryVault::default();
        let seed = |anchor| vault.seed(QUICKSAVE_VAULT_SERVICE, ENCRYPTED_VAULT_ACCOUNT, anchor);
        let read =
            |view: &dyn SecretAccess| view.read(QUICKSAVE_VAULT_SERVICE, "authority.fixture");
        for (anchor, expected) in [(old.as_str(), "old"), (new.as_str(), "new")] {
            seed(anchor)?;
            let before = vault.access_log()?["reads"].as_array().unwrap().len();
            with_locked_grant_reads(&document, &vault, &binding, |view| {
                for _ in 0..256 {
                    assert_eq!(read(view)?.unwrap().as_str(), expected);
                }
                assert!(view
                    .write(QUICKSAVE_VAULT_SERVICE, "authority.fixture", "forbidden")
                    .is_err());
                Ok(())
            })?;
            let log = vault.access_log()?;
            assert_eq!(log["reads"].as_array().unwrap().len() - before, 2);
            assert_eq!(log["writes"], json!([]));
        }
        seed(&old)?;
        assert!(
            with_locked_grant_reads(&document, &vault, &binding, |view| {
                assert_eq!(read(view)?.unwrap().as_str(), "old");
                seed(&new)?;
                Ok(())
            })
            .is_err()
        );
        assert!(with_locked_grant_reads(&document, &vault, &binding, |_| {
            vault.deny_access(true)?;
            Ok(())
        })
        .is_err());
        Ok(())
    }
}

#[cfg(all(test, unix))]
#[path = "secret_store_tests.rs"]
mod tests;
