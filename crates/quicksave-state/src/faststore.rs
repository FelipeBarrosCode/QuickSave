// SPDX-License-Identifier: GPL-3.0-only
//! Native FastStore profile persistence, adapted from No Land (see PROVENANCE.md).

use super::*;
use quicksave_faststore::{Binding, Grant};

/// Native-only, single-use probe authority. Never send this or the access to IPC.
pub struct FastStoreKeyCandidate {
    workspace: [u8; 32],
    target: ProviderRecord,
    binding: Binding,
    source: ProviderRecord,
    key: Zeroizing<[u8; 32]>,
}

fn exact_profile<'a>(
    document: &'a WorkspaceDocument,
    profile: &Value,
) -> Result<&'a ProviderRecord> {
    let id = required_str(profile, "id")?;
    let saved = document
        .providers
        .iter()
        .find(|p| p.id == id)
        .context("Unknown provider")?;
    ensure!(
        saved.status != "disconnected" && serde_json::to_value(saved)? == *profile,
        "Approved provider profile changed or disconnected"
    );
    Ok(saved)
}

impl WorkspaceStore {
    /// Probe with an exact saved connection-token profile after native consent.
    pub fn prepare_faststore_key(
        &self,
        profile: &Value,
        source: &Value,
        operation_id: &str,
    ) -> Result<(ProviderAccess, FastStoreKeyCandidate)> {
        self.prepare_faststore_key_inner(profile, source, operation_id, quicksave_faststore::grant)
    }

    fn token_repository_key(
        &self,
        vault: &dyn SecretAccess,
        source: &ProviderRecord,
    ) -> Result<Zeroizing<[u8; 32]>> {
        ensure!(
            source.origin == "token"
                && source.source_profile_id.is_some()
                && source.repository_key_ref == format!("repository.import.{}", source.id),
            "Select a saved connection-token profile"
        );
        self.read_secret_with_access(vault, source)?;
        decode_key(
            &vault
                .read(QUICKSAVE_VAULT_SERVICE, &source.repository_key_ref)?
                .context("Imported repository key unavailable")?,
        )
    }

    pub(super) fn prepare_faststore_key_inner(
        &self,
        profile: &Value,
        source: &Value,
        operation_id: &str,
        grant: impl FnOnce(&Binding, bool) -> Result<Grant>,
    ) -> Result<(ProviderAccess, FastStoreKeyCandidate)> {
        validate_id(operation_id)?;
        let candidate = self.transaction_with_secrets(|document, vault| {
            let target = exact_profile(document, profile)?;
            ensure!(
                target.kind == "faststore" && target.repository_key_ref == REPOSITORY_KEY_ACCOUNT,
                "FastStore requires an unbound recovery slot"
            );
            let mut secret = self.read_secret_with_access(vault, target)?;
            let binding = secret
                .faststore
                .take()
                .context("Missing FastStore binding")?;
            let source = exact_profile(document, source)?;
            let key = self.token_repository_key(vault, source)?;
            Ok(FastStoreKeyCandidate {
                workspace: self.encrypted_workspace_binding()?,
                target: target.clone(),
                binding,
                source: source.clone(),
                key,
            })
        })?;
        let authorization = grant(&candidate.binding, true)?;
        let access = self.transaction_with_secrets(|document, vault| {
            let secret = self.check_faststore_candidate(document, vault, &candidate)?;
            Ok(ProviderAccess {
                provider_id: candidate.target.id.clone(),
                session: secret.faststore_session(operation_id, authorization, true)?,
                repository_key: *candidate.key,
                read_only: true,
            })
        })?;
        Ok((access, candidate))
    }

    fn check_faststore_candidate(
        &self,
        document: &WorkspaceDocument,
        vault: &dyn SecretAccess,
        candidate: &FastStoreKeyCandidate,
    ) -> Result<SecretProfile> {
        ensure!(
            self.encrypted_workspace_binding()? == candidate.workspace
                && document.providers.contains(&candidate.target),
            "FastStore profile changed"
        );
        let secret = self.read_secret_with_access(vault, &candidate.target)?;
        ensure!(
            secret.faststore.as_ref() == Some(&candidate.binding),
            "FastStore binding changed"
        );
        ensure!(
            document.providers.contains(&candidate.source)
                && *self.token_repository_key(vault, &candidate.source)? == *candidate.key,
            "Connection-token key authority changed"
        );
        Ok(secret)
    }

    /// Only pass the native health probe result for this candidate's access.
    pub fn commit_faststore_key(
        &self,
        candidate: FastStoreKeyCandidate,
        report: &Value,
    ) -> Result<()> {
        bounded_json(report, 16 * 1024)?;
        let id = &candidate.target.id;
        ensure!(
            report["providerId"].as_str() == Some(id.as_str())
                && report["canList"] == true
                && report["canRead"] == true
                && report["repositoryAccessible"] == true
                && report["repositoryEmpty"] == false
                && report["keyVerified"] == true
                && report["error"].is_null()
                && matches!(
                    report["evidence"].as_str(),
                    Some("authenticated_live_catalog" | "authenticated_committed_bundle_recovery")
                ),
            "FastStore requires authenticated nonempty repository evidence for this provider"
        );
        self.transaction_with_secrets(|document, vault| {
            let mut secret = self.check_faststore_candidate(document, vault, &candidate)?;
            let revision = secret
                .authority_revision
                .checked_add(1)
                .context("FastStore authority revision exhausted")?;
            let account = format!("repository.import.{id}");
            ensure!(
                vault.read(QUICKSAVE_VAULT_SERVICE, &account)?.is_none(),
                "FastStore recovery key already exists"
            );
            self.revoke_provider_autosave(document, vault, id)?;
            let encoded = Zeroizing::new(hex::encode(candidate.key.as_ref()));
            vault.write(QUICKSAVE_VAULT_SERVICE, &account, &encoded)?;
            ensure!(
                vault.read(QUICKSAVE_VAULT_SERVICE, &account)?.as_deref() == Some(&*encoded),
                "FastStore recovery key persistence failed verification"
            );
            let provider = document
                .providers
                .iter_mut()
                .find(|p| p.id == *id)
                .context("Missing FastStore profile")?;
            provider.repository_key_ref = account.clone();
            provider.read_only = true;
            provider.authority_revision = revision;
            provider.status = "connected".into();
            provider.error = None;
            secret.repository_key_ref = account;
            secret.read_only = true;
            secret.authority_revision = revision;
            self.write_secret(vault, &provider.credential_ref, &secret)
        })
    }
}

impl WorkspaceStore {
    /// Save only the binding returned by native browser authorization. As with
    /// other connections, a separate live probe must establish repository health.
    pub fn connect_faststore(&self, binding: &Binding) -> Result<String> {
        binding.validate()?;
        let id = binding.profile_id();
        self.transaction_with_secrets(|document, vault| {
            ensure!(
                !document
                    .providers
                    .iter()
                    .any(|p| { p.kind == "faststore" && p.status != "disconnected" && p.id != id }),
                "Disconnect the current FastStore account before switching accounts"
            );
            let position = document.providers.iter().position(|p| p.id == id);
            let mut repository_key_ref = REPOSITORY_KEY_ACCOUNT.to_owned();
            let mut read_only = false;
            let revision = if let Some(index) = position {
                let previous = &document.providers[index];
                ensure!(
                    previous.kind == "faststore",
                    "FastStore profile ID conflict"
                );
                if previous.status != "disconnected" {
                    let secret = self.read_secret_with_access(vault, previous)?;
                    let saved = secret
                        .faststore
                        .as_ref()
                        .context("missing FastStore binding")?;
                    // Explicit sign-in may register a new device, not redirect an
                    // existing account to a different repository.
                    ensure!(
                        saved.account_id == binding.account_id
                            && saved.endpoint == binding.endpoint
                            && saved.bucket == binding.bucket
                            && saved.prefix == binding.prefix,
                        "FastStore repository changed; disconnect before reconnecting"
                    );
                }
                repository_key_ref.clone_from(&previous.repository_key_ref);
                read_only = previous.read_only
                    || (previous.status == "disconnected"
                        && repository_key_ref != REPOSITORY_KEY_ACCOUNT);
                previous
                    .authority_revision
                    .checked_add(1)
                    .context("FastStore authority revision exhausted")?
            } else {
                ensure!(
                    document.providers.len() < model::MAX_PROVIDERS,
                    "too many provider profiles"
                );
                0
            };
            let record = ProviderRecord {
                id: id.clone(),
                name: "FastStore".into(),
                kind: "faststore".into(),
                status: "connecting".into(),
                origin: "quicksave".into(),
                read_only,
                bucket: None,
                prefix: None,
                public_scope: BTreeMap::new(),
                credential_ref: format!("provider.{id}"),
                repository_key_ref,
                source_profile_id: None,
                authority_revision: revision,
                error: None,
            };
            record.validate()?;
            let secret = SecretProfile {
                version: 1,
                credential_generation: revision,
                authority_revision: revision,
                provider_id: id.clone(),
                kind: record.kind.clone(),
                bucket: None,
                prefix: None,
                read_only,
                repository_key_ref: record.repository_key_ref.clone(),
                credentials: Value::Null,
                provider_fields: BTreeMap::new(),
                verified_drive: None,
                faststore: Some(binding.clone()),
            };
            if record.repository_key_ref == REPOSITORY_KEY_ACCOUNT {
                self.ensure_repository_key(document, vault)?;
            } else {
                let key = vault
                    .read(QUICKSAVE_VAULT_SERVICE, &record.repository_key_ref)?
                    .context("FastStore recovery key missing")?;
                decode_key(&key)?;
            }
            if position.is_some() {
                self.revoke_provider_autosave(document, vault, &id)?;
            }
            self.write_secret(vault, &record.credential_ref, &secret)?;
            // Preserve provider order, app assignments and the tracking default.
            if let Some(index) = position {
                document.providers[index] = record;
            } else {
                document.providers.push(record);
            }
            Ok(id)
        })
    }
}
