// SPDX-License-Identifier: GPL-3.0-only
//! Validate portable connection fields before committing token imports.

use crate::{
    decode_key,
    provider::{parse_kind, validate_credentials, validate_fields},
    validate_text, zeroize_json, LimitedWriter,
};
use anyhow::{ensure, Context, Result};
use noland_rclone_adapter::ProviderKind;
use serde_json::Value;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

struct SourceReference {
    bucket: Option<String>,
    prefix: Option<String>,
}

struct SourceProfileSecret {
    credentials: Value,
    provider_fields: BTreeMap<String, String>,
}

impl Drop for SourceProfileSecret {
    fn drop(&mut self) {
        zeroize_json(&mut self.credentials);
        for value in self.provider_fields.values_mut() {
            value.zeroize();
        }
    }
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

pub(crate) fn from_token(
    mut entry: crate::connection_token::Connection,
) -> Result<ImportedProfile> {
    let kind = parse_kind(&entry.provider)?;
    let reference = SourceReference {
        bucket: entry.bucket.take(),
        prefix: entry.prefix.take(),
    };
    let mut secret = SourceProfileSecret {
        credentials: entry.credentials.take(),
        provider_fields: std::mem::take(&mut entry.fields),
    };
    let (bucket, prefix) = project_legacy_fields(kind, &reference, &mut secret)?;
    Ok(ImportedProfile {
        source_id: std::mem::take(&mut entry.id),
        name: std::mem::take(&mut entry.name),
        kind: kind.as_str().into(),
        bucket,
        prefix,
        credentials: secret.credentials.take(),
        fields: std::mem::take(&mut secret.provider_fields),
        key: decode_key(&entry.repository_key_hex)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use ProviderKind::*;

    fn reference(bucket: Option<&str>, prefix: Option<&str>) -> SourceReference {
        SourceReference {
            bucket: bucket.map(str::to_owned),
            prefix: prefix.map(str::to_owned),
        }
    }

    fn secret(credentials: Value, fields: Value) -> SourceProfileSecret {
        SourceProfileSecret {
            credentials,
            provider_fields: serde_json::from_value(fields).unwrap(),
        }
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
