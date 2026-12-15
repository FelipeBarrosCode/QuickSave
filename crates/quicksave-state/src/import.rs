// SPDX-License-Identifier: GPL-3.0-only
//! Explicit runtime-only No Land import. Never calls its migrating vault getter.

use crate::{
    bounded_json, decode_key,
    provider::{parse_kind, validate_credentials, validate_fields},
    validate_id, validate_text, zeroize_json, CredentialVault, LimitedWriter,
};
use anyhow::{bail, ensure, Context, Result};
use noland_rclone_adapter::ProviderKind;
use quicksave_platform::{FileStamp, RootIdentity, SafeRoot};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

pub const NOLAND_DOCUMENT_SERVICE: &str = "noland-connect.desktop-secrets.v2";
pub const NOLAND_DOCUMENT_ACCOUNT: &str = "vault";
pub const NOLAND_STATE_SERVICE: &str = "noland-connect.state-secrets.v1.desktop";
const NOLAND_LEGACY_SERVICE: &str = "noland-connect.state-secrets.v1";
const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceReference {
    id: String,
    display_name: String,
    #[serde(default)]
    provider_label: String,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceProfileSecret {
    #[serde(default)]
    credentials: Value,
    #[serde(default)]
    provider_fields: BTreeMap<String, String>,
    #[serde(default)]
    repository_key_hex: String,
}

impl Drop for SourceProfileSecret {
    fn drop(&mut self) {
        zeroize_json(&mut self.credentials);
        for value in self.provider_fields.values_mut() {
            value.zeroize();
        }
        self.repository_key_hex.zeroize();
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceSecrets {
    #[serde(default)]
    profiles: BTreeMap<String, SourceProfileSecret>,
    #[serde(default)]
    repository_key_hex: String,
    // No oauthSessions, app passwords, SSH, Vast or network state projection.
}

impl Drop for SourceSecrets {
    fn drop(&mut self) {
        self.repository_key_hex.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceProjection {
    #[serde(default)]
    shared_storage_profiles: Vec<SourceReference>,
    #[serde(default)]
    shared_storage_credentials: SourceSecrets,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovedImportFile {
    path: String,
    kind: String,
    identity: RootIdentity,
    // FileStamp's wire format deliberately remains the platform's snake_case.
    stamp: FileStamp,
    parent_identity: RootIdentity,
}

fn approved_import_file(
    path: &Path,
    handoff: Option<&Value>,
) -> Result<Option<ApprovedImportFile>> {
    let Some(handoff) = handoff else {
        // Compatibility for trusted native standalone callers/tests. The gateway
        // always provides its server-held proof; presence never permits fallback.
        return Ok(None);
    };
    let entries = handoff
        .as_array()
        .context("native import path handoff must be an array")?;
    ensure!(
        entries.len() <= 4096,
        "native import path handoff exceeds limit"
    );
    let path = path.to_str().context("native import path must be UTF-8")?;
    let mut matching = entries
        .iter()
        .filter(|entry| entry.get("path").and_then(Value::as_str) == Some(path));
    let entry = matching
        .next()
        .context("native import handoff has no matching selected file")?;
    ensure!(
        matching.next().is_none(),
        "native import handoff has duplicate matching paths"
    );
    let approved: ApprovedImportFile = serde_json::from_value(entry.clone())
        .map_err(|_| anyhow::anyhow!("native import file handoff is invalid"))?;
    ensure!(
        approved.path == path && Path::new(&approved.path).is_absolute() && approved.kind == "file",
        "native import handoff does not approve this exact file"
    );
    ensure!(
        approved.identity.device == approved.stamp.device
            && approved.identity.file_id == approved.stamp.file_id,
        "native import handoff contains inconsistent file identities"
    );
    Ok(Some(approved))
}

fn read_projection(path: &Path, handoff: Option<&Value>) -> Result<SourceProjection> {
    ensure!(
        path.is_absolute(),
        "choose an absolute No Land state file path"
    );
    let parent = path.parent().context("No Land state path has no parent")?;
    let filename = path
        .file_name()
        .and_then(|value| value.to_str())
        .context("invalid state filename")?;
    // Select/validate the private proof before opening any new source path.
    let approved = approved_import_file(path, handoff)?;
    let root = SafeRoot::open(parent)?;
    if let Some(approved) = &approved {
        ensure!(
            root.identity()? == approved.parent_identity,
            "native-approved No Land state parent identity changed"
        );
    }
    let (mut file, stamp) = root.read_file(filename)?;
    if let Some(approved) = &approved {
        // This is before read_to_end, JSON parsing, and every source-vault access.
        // Never silently repin a different file at the gateway-approved name.
        ensure!(
            stamp == approved.stamp
                && stamp.device == approved.identity.device
                && stamp.file_id == approved.identity.file_id,
            "native-approved No Land state file identity or contents changed"
        );
    }
    ensure!(
        stamp.size <= MAX_SOURCE_BYTES as u64,
        "selected No Land state exceeds 8 MiB"
    );
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut file)
        .take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_SOURCE_BYTES,
        "selected No Land state exceeds 8 MiB"
    );
    // Detect changes during the read before interpreting any source JSON.
    root.verify_file(filename, &stamp)?;
    // Deserialize an allowlisted projection instead of retaining unrelated secrets.
    let projection: SourceProjection = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("selected No Land state has an invalid storage projection"))?;
    ensure!(
        projection.shared_storage_profiles.len() <= 256,
        "too many source storage profiles"
    );
    ensure!(
        projection.shared_storage_credentials.profiles.len() <= 256,
        "too many source profile credentials"
    );
    let mut ids = BTreeSet::new();
    for profile in &projection.shared_storage_profiles {
        validate_id(&profile.id)?;
        validate_text(&profile.display_name, 512, "source profile name")?;
        ensure!(ids.insert(&profile.id), "duplicate source profile ID");
    }
    Ok(projection)
}

#[derive(Default, Deserialize)]
struct SourceVaultDocument {
    entries: BTreeMap<String, Option<String>>,
}

impl Drop for SourceVaultDocument {
    fn drop(&mut self) {
        for value in self.entries.values_mut().flatten() {
            value.zeroize();
        }
    }
}

enum Lookup {
    Present(Zeroizing<String>),
    Deleted,
    Missing,
}

struct SourceReader<'a> {
    vault: &'a dyn CredentialVault,
    document: SourceVaultDocument,
}

impl<'a> SourceReader<'a> {
    fn open(vault: &'a dyn CredentialVault) -> Result<Self> {
        let document = match vault.read(NOLAND_DOCUMENT_SERVICE, NOLAND_DOCUMENT_ACCOUNT)? {
            Some(serialized) => {
                ensure!(
                    serialized.len() <= MAX_SOURCE_BYTES,
                    "source protected vault exceeds limit"
                );
                let document: SourceVaultDocument =
                    serde_json::from_str(&serialized).map_err(|_| {
                        anyhow::anyhow!(
                            "No Land protected vault is invalid; no legacy fallback attempted"
                        )
                    })?;
                ensure!(
                    document.entries.len() <= 100_000,
                    "source vault entry count exceeds limit"
                );
                document
            }
            None => SourceVaultDocument::default(),
        };
        Ok(Self { vault, document })
    }

    fn lookup_in(&self, service: &str, account: &str) -> Result<Lookup> {
        let key = serde_json::to_string(&(service, account))?;
        if let Some(value) = self.document.entries.get(&key) {
            return Ok(match value {
                Some(value) => Lookup::Present(Zeroizing::new(value.clone())),
                None => Lookup::Deleted,
            });
        }
        // Read-only legacy fallback ONLY for an absent key, never null/denied.
        Ok(match self.vault.read(service, account)? {
            Some(value) => Lookup::Present(value),
            None => Lookup::Missing,
        })
    }

    fn lookup(&self, account: &str) -> Result<Lookup> {
        match self.lookup_in(NOLAND_STATE_SERVICE, account)? {
            Lookup::Missing => self.lookup_in(NOLAND_LEGACY_SERVICE, account),
            other => Ok(other),
        }
    }
}

pub fn dynamic_profile_account(id: &str) -> String {
    format!(
        "shared-storage.profile.{}",
        hex::encode(Sha256::digest(id.as_bytes()))
    )
}

pub(crate) struct ImportedProfile {
    pub source_id: String,
    pub name: String,
    pub kind: String,
    pub bucket: Option<String>,
    pub prefix: Option<String>,
    pub credentials: Value,
    pub fields: BTreeMap<String, String>,
    pub key: Zeroizing<[u8; 32]>,
}

impl Drop for ImportedProfile {
    fn drop(&mut self) {
        zeroize_json(&mut self.credentials);
        for value in self.fields.values_mut() {
            value.zeroize();
        }
    }
}

fn discard_legacy_credential_fields(
    kind: ProviderKind,
    typed: &Value,
    fields: &mut BTreeMap<String, String>,
) -> Result<()> {
    // No Land saved its static form alongside the already-normalized typed
    // credential. Only that provider's known form fields may be redundant.
    let mut discard = |raw_key: &str, typed_key: &str, trimmed_by_writer: bool| -> Result<()> {
        if let Some(raw) = fields.remove(raw_key).map(Zeroizing::new) {
            let agrees = match typed.get(typed_key).and_then(Value::as_str) {
                Some(expected) => {
                    raw.as_str() == expected || (trimmed_by_writer && raw.trim() == expected)
                }
                // No Land omits blank optional credentials, including fields
                // from the unselected SFTP authentication mode.
                None => raw.trim().is_empty(),
            };
            ensure!(
                agrees,
                "legacy provider field {raw_key} conflicts with typed credentials"
            );
        }
        Ok(())
    };
    use ProviderKind::*;
    let trimmed: &[(&str, &str)] = match kind {
        AmazonS3 | CloudflareR2 | Wasabi | DigitalOceanSpaces | GenericS3 => &[
            ("access_key_id", "access_key_id"),
            ("secret_access_key", "secret_access_key"),
            ("session_token", "session_token"),
        ],
        BackblazeB2 => &[("key_id", "key_id"), ("application_key", "application_key")],
        GoogleCloudStorage => &[("service_account_json", "json")],
        AzureBlob => &[("account_name", "username"), ("account_key", "password")],
        Sftp | Webdav => &[("username", "username"), ("password", "password")],
        _ => &[],
    };
    for &(raw_key, typed_key) in trimmed {
        discard(raw_key, typed_key, true)?;
    }
    if kind == Sftp {
        for key in ["private_key", "passphrase"] {
            discard(key, key, false)?;
        }
    }
    Ok(())
}

fn resolve_source_aliases<'a>(
    reference: Option<&'a str>,
    fields: &'a BTreeMap<String, String>,
    keys: &[&str],
    label: &str,
    trim_to_reference: bool,
) -> Result<Option<&'a str>> {
    let mut aliases = keys
        .iter()
        .filter_map(|key| fields.get(*key).map(String::as_str));
    let selected = reference.or_else(|| aliases.next());
    ensure!(
        aliases.all(
            |raw| Some(raw) == selected || (trim_to_reference && Some(raw.trim()) == reference)
        ),
        "conflicting source storage {label} fields"
    );
    Ok(selected)
}

fn project_legacy_fields(
    kind: ProviderKind,
    reference: &SourceReference,
    secret: &mut SourceProfileSecret,
) -> Result<(Option<String>, Option<String>)> {
    validate_credentials(kind, &secret.credentials)?;
    let fields = &mut secret.provider_fields;
    // Apply the original field bounds before discarding any input. Size the
    // string-only map directly rather than cloning its values into JSON.
    ensure!(fields.len() <= 64, "too many provider fields");
    for (key, value) in fields.iter() {
        validate_text(key, 128, "provider field name")?;
        ensure!(
            value.len() <= 512 * 1024 && !value.contains('\0'),
            "provider field exceeds limit"
        );
    }
    serde_json::to_writer(
        &mut LimitedWriter {
            bytes: Vec::new(),
            limit: 1024 * 1024,
        },
        &*fields,
    )
    .context("JSON exceeds bounded document size")?;
    discard_legacy_credential_fields(kind, &secret.credentials["value"], fields)?;

    // No Land uses this only when creating a GCS bucket, never when accessing
    // an existing one. Do not carry creation settings into the imported session.
    if kind == ProviderKind::GoogleCloudStorage {
        if let Some(mut project_number) = fields.remove("project_number") {
            project_number.zeroize();
        }
    }

    // Keep No Land's effective root and alias precedence. Its static save
    // trims the reference bucket even when the duplicate form value is raw.
    let bucket = resolve_source_aliases(
        reference.bucket.as_deref(),
        fields,
        &["bucket", "space_name", "container"],
        "bucket/container",
        true,
    )?
    .map(str::to_owned);
    if kind.uses_bucket_root() {
        ensure!(
            bucket
                .as_ref()
                .is_some_and(|value| !value.trim().is_empty()),
            "source storage bucket/container is missing"
        );
    }
    let prefix = resolve_source_aliases(
        reference.prefix.as_deref(),
        fields,
        &["folder", "remote_path"],
        "prefix/folder/remote path",
        false,
    )?
    .map(str::to_owned);
    if let Some(raw) = fields.remove("prefix").map(Zeroizing::new) {
        // The source adapter never uses the raw static form prefix. It must
        // corroborate a real destination, not introduce a new fallback root.
        let agrees = match prefix.as_deref() {
            Some(expected) => raw.as_str() == expected || raw.trim() == expected,
            None => raw.trim().is_empty(),
        };
        ensure!(
            agrees,
            "source form prefix conflicts with the saved destination"
        );
    }
    validate_fields(kind, fields, false)?;
    Ok((bucket, prefix))
}

/// Metadata-only preview: no source vault or provider accesses.
pub(crate) fn preview(input: &Value) -> Result<Value> {
    bounded_json(input, 128 * 1024)?;
    // The gateway must native-select/confirm first. In particular, an approval
    // scope query must not open an attacker-provided new local state file.
    Ok(
        json!({"requiresStateFile":false, "nativeSelectionRequired":true,
            "automaticSourceDiscovery":true,"manualFilePickerRequired":false,
            "nativeDiscoveryConsentRequired":true,"advancedManualFallback":true,
            "credentialReads":false, "profiles":[]}),
    )
}

pub(crate) fn prepare(input: &Value, vault: &dyn CredentialVault) -> Result<Vec<ImportedProfile>> {
    bounded_json(input, 128 * 1024)?;
    let path = input
        .get("stateFile")
        .and_then(Value::as_str)
        .context("native-selected No Land state file is required")?;
    let mut projection = read_projection(Path::new(path), input.get("_approvedPaths"))?;
    let selected: BTreeSet<String> = match input.get("profileIds") {
        Some(Value::Array(ids)) => {
            ensure!(
                !ids.is_empty() && ids.len() <= 256,
                "invalid source profile selection"
            );
            ids.iter()
                .map(|id| {
                    let id = id.as_str().context("source profile IDs must be strings")?;
                    validate_id(id)?;
                    Ok(id.to_owned())
                })
                .collect::<Result<_>>()?
        }
        None | Some(Value::Null) => projection
            .shared_storage_profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect(),
        _ => bail!("source profile selection must be an array"),
    };
    ensure!(
        !selected.is_empty(),
        "selected state contains no storage profiles"
    );
    ensure!(
        selected.iter().all(|id| projection
            .shared_storage_profiles
            .iter()
            .any(|profile| &profile.id == id)),
        "selected source profile was not found"
    );
    // Native consent has already occurred at the gateway before this method.
    let source = SourceReader::open(vault)?;
    let shared_key = match source.lookup("shared-storage.repository-key")? {
        Lookup::Present(value) => Some(value),
        Lookup::Deleted => None, // Never resurrect from the plaintext/legacy slot.
        Lookup::Missing
            if !projection
                .shared_storage_credentials
                .repository_key_hex
                .is_empty() =>
        {
            Some(Zeroizing::new(std::mem::take(
                &mut projection.shared_storage_credentials.repository_key_hex,
            )))
        }
        Lookup::Missing => None,
    };
    let mut imported = Vec::new();
    for reference in &projection.shared_storage_profiles {
        if !selected.contains(&reference.id) {
            continue;
        }
        let kind = match reference.provider.as_deref() {
            Some(provider) => parse_kind(provider)?,
            None => crate::provider::ALL_PROVIDER_KINDS
                .iter()
                .copied()
                .find(|kind| kind.label() == reference.provider_label)
                .context("source profile has no recognized storage provider kind")?,
        };
        let mut secret = match source.lookup(&dynamic_profile_account(&reference.id))? {
            Lookup::Present(value) => serde_json::from_str::<SourceProfileSecret>(&value)
                .map_err(|_| anyhow::anyhow!("selected source profile secret is invalid"))?,
            Lookup::Deleted => bail!("selected source profile is deleted in the source vault"),
            Lookup::Missing => projection
                .shared_storage_credentials
                .profiles
                .remove(&reference.id)
                .context("selected source profile credentials are unavailable")?,
        };
        let (bucket, prefix) = project_legacy_fields(kind, reference, &mut secret)?;
        // No Land token profiles have independent keys, never the local default.
        let key_hex = shared_key
            .as_deref()
            .filter(|_| !crate::connection_token::is_portable_id(&reference.id))
            .map(String::as_str)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                (!secret.repository_key_hex.is_empty())
                    .then_some(secret.repository_key_hex.as_str())
            })
            .context("selected source profile has no repository key")?;
        let key = decode_key(key_hex)?;
        imported.push(ImportedProfile {
            source_id: reference.id.clone(),
            name: reference.display_name.clone(),
            kind: kind.as_str().into(),
            bucket,
            prefix,
            credentials: std::mem::take(&mut secret.credentials),
            fields: std::mem::take(&mut secret.provider_fields),
            key,
        });
    }
    Ok(imported)
}

pub(crate) fn from_token(
    mut entry: crate::connection_token::Connection,
) -> Result<ImportedProfile> {
    let kind = parse_kind(&entry.provider)?;
    let reference = SourceReference {
        id: std::mem::take(&mut entry.id),
        display_name: std::mem::take(&mut entry.name),
        provider_label: String::new(),
        provider: Some(entry.provider.clone()),
        bucket: entry.bucket.take(),
        prefix: entry.prefix.take(),
    };
    let mut secret = SourceProfileSecret {
        credentials: entry.credentials.take(),
        provider_fields: std::mem::take(&mut entry.fields),
        repository_key_hex: std::mem::take(&mut entry.repository_key_hex),
    };
    let (bucket, prefix) = project_legacy_fields(kind, &reference, &mut secret)?;
    Ok(ImportedProfile {
        source_id: reference.id,
        name: reference.display_name,
        kind: kind.as_str().into(),
        bucket,
        prefix,
        credentials: secret.credentials.take(),
        fields: std::mem::take(&mut secret.provider_fields),
        key: decode_key(&secret.repository_key_hex)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProviderKind::*;

    fn reference(bucket: Option<&str>, prefix: Option<&str>) -> SourceReference {
        SourceReference {
            id: "synthetic-profile".into(),
            display_name: "Fixture".into(),
            provider_label: String::new(),
            provider: None,
            bucket: bucket.map(str::to_owned),
            prefix: prefix.map(str::to_owned),
        }
    }

    fn secret(credentials: Value, fields: Value) -> SourceProfileSecret {
        serde_json::from_value(json!({"credentials":credentials, "providerFields":fields})).unwrap()
    }

    fn b2_credentials() -> Value {
        json!({"type":"backblaze_b2","value":{"key_id":"fixture-id","application_key":"fixture-key"}})
    }

    fn s3_credentials(session_token: Option<&str>) -> Value {
        json!({"type":"s3","value":{"access_key_id":"fixture-id","secret_access_key":"fixture-key","session_token":session_token}})
    }

    fn password_credentials() -> Value {
        json!({"type":"username_password","value":{"username":"fixture-user","password":"fixture-pass"}})
    }

    #[test]
    fn static_forms_discard_matching_credentials_and_preserve_routing() {
        let cases = [
            (
                BackblazeB2,
                reference(Some("fixture-bucket"), Some("repos/main")),
                b2_credentials(),
                json!({"key_id":"fixture-id","application_key":" fixture-key ","bucket":" fixture-bucket ","prefix":" repos/main "}),
                json!({"bucket":" fixture-bucket "}),
                (Some("fixture-bucket"), Some("repos/main")),
            ),
            (
                GenericS3,
                reference(Some("fixture-bucket"), None),
                s3_credentials(Some("fixture-session")),
                json!({"access_key_id":"fixture-id","secret_access_key":"fixture-key","session_token":"fixture-session","endpoint":"https://s3.example.invalid","region":"fixture-region","force_path_style":"true"}),
                json!({"endpoint":"https://s3.example.invalid","region":"fixture-region","force_path_style":"true"}),
                (Some("fixture-bucket"), None),
            ),
            (
                DigitalOceanSpaces,
                reference(None, None),
                s3_credentials(None),
                json!({"bucket":"fixture-space","space_name":"fixture-space","region":"nyc3","session_token":"  "}),
                json!({"bucket":"fixture-space","space_name":"fixture-space","region":"nyc3"}),
                (Some("fixture-space"), None),
            ),
            (
                AzureBlob,
                reference(None, None),
                password_credentials(),
                json!({"account_name":"fixture-user","account_key":"fixture-pass","container":"fixture-container"}),
                json!({"container":"fixture-container"}),
                (Some("fixture-container"), None),
            ),
            (
                Webdav,
                reference(None, None),
                password_credentials(),
                json!({"username":"fixture-user","password":"fixture-pass","url":"https://dav.example.invalid","vendor":"nextcloud","prefix":" "}),
                json!({"url":"https://dav.example.invalid","vendor":"nextcloud"}),
                (None, None),
            ),
        ];
        for (kind, reference, credentials, fields, retained, expected) in cases {
            let mut secret = secret(credentials.clone(), fields);
            let (bucket, prefix) = project_legacy_fields(kind, &reference, &mut secret).unwrap();
            assert_eq!((bucket.as_deref(), prefix.as_deref()), expected);
            assert_eq!(secret.credentials, credentials);
            assert_eq!(
                serde_json::to_value(&secret.provider_fields).unwrap(),
                retained
            );
        }
    }

    #[test]
    fn gcs_discards_matching_multiline_json_and_creation_only_project_number() {
        let document = serde_json::to_string_pretty(&json!({
            "type":"service_account", "private_key":"fixture-key", "client_email":"fixture@example.invalid",
        }))
        .unwrap();
        let credentials = json!({"type":"service_account","value":{"json":&document}});
        let mut secret = secret(
            credentials.clone(),
            json!({"service_account_json":format!(" {document}\n"),"project_number":" 12345678 "}),
        );
        let target = reference(Some("fixture-bucket"), None);
        assert_eq!(
            project_legacy_fields(GoogleCloudStorage, &target, &mut secret).unwrap(),
            (target.bucket, None)
        );
        assert!(secret.provider_fields.is_empty());
        assert_eq!(secret.credentials, credentials);
    }

    #[test]
    fn sftp_preserves_the_selected_auth_method_and_absolute_path() {
        let pem = "fixture key\nsecond line";
        let credentials = json!({"type":"ssh_key","value":{
            "username":"fixture-user","private_key":pem,"passphrase":" spaced fixture phrase ",
        }});
        let fields = json!({
            "username":" fixture-user ","password":"","private_key":pem,"passphrase":" spaced fixture phrase ",
            "host":"sftp.example.invalid","host_keys":"ssh-ed25519 SYNTHETIC","remote_path":"/srv/repos/",
        });
        let mut matched = secret(credentials.clone(), fields.clone());
        assert_eq!(
            project_legacy_fields(Sftp, &reference(None, None), &mut matched).unwrap(),
            (None, Some("/srv/repos/".into()))
        );
        assert_eq!(matched.credentials, credentials);
        assert_eq!(
            serde_json::to_value(&matched.provider_fields).unwrap(),
            json!({"host":"sftp.example.invalid","host_keys":"ssh-ed25519 SYNTHETIC","remote_path":"/srv/repos/"})
        );
        for (key, value) in [
            ("password", "other auth mode"),
            ("passphrase", "spaced fixture phrase"),
        ] {
            let mut conflicting = fields.clone();
            conflicting[key] = json!(value);
            let mut conflicting = secret(credentials.clone(), conflicting);
            let error =
                project_legacy_fields(Sftp, &reference(None, None), &mut conflicting).unwrap_err();
            assert!(error
                .to_string()
                .contains("conflicts with typed credentials"));
        }
    }

    fn drive_credentials() -> Value {
        json!({"type":"o_auth2","value":{"access_token":"fixture-access","refresh_token":"fixture-refresh","expires_at":1}})
    }

    #[test]
    fn keeps_oauth_registration_and_folder_fallback() {
        let fields = json!({"folder":"existing/folder","client_id":"fixture-client","client_secret":"fixture-client-secret"});
        let mut secret = secret(drive_credentials(), fields.clone());
        assert_eq!(
            project_legacy_fields(GoogleDrive, &reference(None, None), &mut secret).unwrap(),
            (None, Some("existing/folder".into()))
        );
        assert_eq!(
            serde_json::to_value(&secret.provider_fields).unwrap(),
            fields
        );
    }

    #[test]
    fn rejects_conflicting_bucket_aliases_and_prefixes_without_inventing_roots() {
        for (reference, fields, error) in [
            (
                reference(Some("fixture-bucket"), None),
                json!({"space_name":"different-bucket"}),
                "conflicting source storage bucket/container",
            ),
            (
                reference(None, None),
                json!({"bucket":"fixture-bucket","container":"different-bucket"}),
                "conflicting source storage bucket/container",
            ),
            (
                reference(Some("fixture-bucket"), Some("repos/current")),
                json!({"prefix":"repos/different"}),
                "source form prefix conflicts",
            ),
            (
                reference(Some("fixture-bucket"), None),
                json!({"prefix":"repos/orphaned"}),
                "source form prefix conflicts",
            ),
        ] {
            let mut secret = secret(b2_credentials(), fields);
            assert!(project_legacy_fields(BackblazeB2, &reference, &mut secret)
                .unwrap_err()
                .to_string()
                .contains(error));
        }
        let mut drive = secret(drive_credentials(), json!({"folder":"other"}));
        assert!(
            project_legacy_fields(GoogleDrive, &reference(None, Some("")), &mut drive)
                .unwrap_err()
                .to_string()
                .contains("conflicting source storage prefix/folder/remote path")
        );
        let mut sftp = secret(
            password_credentials(),
            json!({"host":"sftp.example.invalid","host_keys":"ssh-ed25519 SYNTHETIC","remote_path":"srv/repos"}),
        );
        assert!(
            project_legacy_fields(Sftp, &reference(None, Some("/srv/repos")), &mut sftp)
                .unwrap_err()
                .to_string()
                .contains("conflicting source storage prefix/folder/remote path")
        );
    }

    #[test]
    fn rejects_unsupported_credentials_unknown_fields_and_out_of_bounds_duplicates() {
        for (kind, credentials, fields, error) in [
            (
                BackblazeB2,
                b2_credentials(),
                json!({"application_key":"different-key"}),
                "conflicts with typed credentials",
            ),
            (
                AmazonS3,
                s3_credentials(None),
                json!({"session_token":"absent-from-typed-credential"}),
                "conflicts with typed credentials",
            ),
            (
                BackblazeB2,
                json!({"type":"legacy_token","value":{}}),
                json!({"key_id":"fixture-id","application_key":"fixture-key"}),
                "unsupported credential type",
            ),
            (
                BackblazeB2,
                b2_credentials(),
                json!({"key_id":"fixture-id","project_number":"12345678"}),
                "outside the approved schema",
            ),
            (
                Sftp,
                password_credentials(),
                json!({"host":"sftp.example.invalid","host_key":"SHA256:SYNTHETIC"}),
                "outside the approved schema",
            ),
            (
                BackblazeB2,
                b2_credentials(),
                json!({"application_key":format!("fixture-key{}", " ".repeat(512 * 1024))}),
                "provider field exceeds limit",
            ),
        ] {
            let mut secret = secret(credentials, fields);
            assert!(project_legacy_fields(
                kind,
                &reference(Some("fixture-bucket"), None),
                &mut secret
            )
            .unwrap_err()
            .to_string()
            .contains(error));
        }
    }
}
