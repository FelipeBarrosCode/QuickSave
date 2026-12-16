// SPDX-License-Identifier: GPL-3.0-only
//! Desktop-only transfer of standalone storage connections, after native consent.
use super::*;
use connection_token::{portable_id, Connection};

pub(super) fn profile_identity(profile: &ProviderRecord) -> String {
    portable_id(profile.source_profile_id.as_deref().unwrap_or(&profile.id))
}

fn portable_profiles(document: &WorkspaceDocument) -> impl Iterator<Item = &ProviderRecord> {
    document
        .providers
        .iter()
        .filter(|p| p.status != "disconnected" && p.kind != "faststore")
}

impl WorkspaceStore {
    /// Bind approval to this workspace and every profile, not unrelated file events.
    pub fn connection_transfer_scope(&self) -> Result<Value> {
        self.transfer_scope_for(&self.document()?)
    }

    pub(super) fn transfer_scope_for(&self, document: &WorkspaceDocument) -> Result<Value> {
        Ok(json!({
            "workspaceIdentity": hex::encode(self.encrypted_workspace_binding()?),
            "providersDigest": hex::encode(Sha256::digest(serde_json::to_vec(&document.providers)?)),
            "connectionCount": portable_profiles(document).count(),
        }))
    }

    pub fn export_connection_token(
        &self,
        scope: &Value,
        passphrase: &str,
    ) -> Result<(String, usize)> {
        let connections = self.transaction_with_secrets(|document, vault| {
            ensure!(
                self.transfer_scope_for(document)? == *scope,
                "Connection transfer scope changed"
            );
            let mut profiles = Vec::new();
            for profile in portable_profiles(document) {
                let mut secret = self.read_secret_with_access(vault, profile)?;
                let key = vault
                    .read(QUICKSAVE_VAULT_SERVICE, &secret.repository_key_ref)?
                    .context("The saved repository key is missing")?;
                let provider = match profile.kind.as_str() {
                    "digitalocean_spaces" => "digital_ocean_spaces",
                    "microsoft_onedrive" => "microsoft_one_drive",
                    other => other,
                };
                profiles.push(Connection {
                    id: profile_identity(profile),
                    name: profile.name.clone(),
                    provider: provider.into(),
                    bucket: profile.bucket.clone(),
                    prefix: profile.prefix.clone(),
                    fields: std::mem::take(&mut secret.provider_fields),
                    credentials: secret.credentials.take(),
                    repository_key_hex: hex::encode(decode_key(&key)?.as_ref()),
                });
            }
            Ok(profiles)
        })?;
        let count = connections.len();
        let token = connection_token::seal(connections, passphrase).map_err(anyhow::Error::msg)?;
        Ok((token, count))
    }

    pub fn import_connection_token(
        &self,
        scope: &Value,
        token: &str,
        passphrase: &str,
    ) -> Result<usize> {
        let imports = connection_token::open(token, passphrase)
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .map(import::from_token)
            .collect::<Result<Vec<_>>>()?;
        self.commit_imports(imports, scope)
    }
}
