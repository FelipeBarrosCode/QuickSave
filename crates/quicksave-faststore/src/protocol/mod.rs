// SPDX-License-Identifier: GPL-3.0-only
// Adapted from No Land quicksave_account.rs and shared_storage/faststore.rs; see PROVENANCE.md.
#[cfg(all(target_os = "macos", feature = "staging", debug_assertions))]
use crate::GrantFailure;
use crate::{
    freshness::Freshness, valid_id, Binding, Capabilities, Credentials, Grant, Operation, MAX_SAFE,
};
use anyhow::{anyhow, ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use url::{form_urlencoded, Url};
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub(crate) use crate::ISSUER;
pub(crate) const RESOURCE: &str = "https://quicksave-api-staging.no-land.net/api/v1";
pub(crate) const CLIENT_ID: &str = "quicksave-native-staging";
pub(crate) const SCOPES: &str =
    "account:read account:write storage:read storage:write storage:cleanup encryption:manage offline_access";
pub(crate) const CALLBACK_PATH: &str = "/callback";
const CALLBACK_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CALLBACK_HEADERS: usize = 8 * 1024;
const ACCESS_TTL_LIMIT: u64 = 900;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccountView {
    pub id: String,
    pub email: String,
    #[serde(skip_serializing)]
    pub email_verified: bool,
    #[serde(skip_serializing)]
    pub account_status: String,
    pub display_name: String,
    pub device_id: String,
}

impl AccountView {
    pub(crate) fn matches_binding(&self, device_id: Option<&str>, user_id: Option<&str>) -> bool {
        valid_id(&self.id)
            && valid_id(&self.device_id)
            && self.email_verified
            && self.account_status == "active"
            && !self.email.trim().is_empty()
            && device_id.is_none_or(|expected| self.device_id == expected)
            && user_id.is_none_or(|expected| self.id == expected)
    }
}

#[derive(Deserialize, ZeroizeOnDrop)]
pub(crate) struct Tokens {
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    token_type: String,
    pub(crate) expires_in: u64,
    scope: String,
}

impl Tokens {
    pub(crate) fn valid(&self, previous_refresh_token: Option<&str>) -> bool {
        let scopes: Vec<_> = self.scope.split(' ').collect();
        let mut jwt_parts = self.access_token.split('.');
        self.token_type == "Bearer"
            && (1..=ACCESS_TTL_LIMIT).contains(&self.expires_in)
            && scopes.len() == SCOPES.split(' ').count()
            && SCOPES.split(' ').all(|scope| scopes.contains(&scope))
            && self.access_token.len() <= 8192 - "Bearer ".len()
            && (0..3).all(|_| {
                jwt_parts.next().is_some_and(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            })
            && jwt_parts.next().is_none()
            && valid_refresh_token(&self.refresh_token)
            && previous_refresh_token != Some(self.refresh_token.as_str())
    }
}

pub(crate) fn valid_refresh_token(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_alphabetic())
}

pub(crate) fn authorize_url(redirect_uri: &str, verifier: &str, state: &str) -> Result<Url> {
    let mut url = Url::parse(&format!("{ISSUER}/oauth2/authorize"))
        .map_err(|_| anyhow!("Invalid FastStore authorization endpoint"))?;
    url.query_pairs_mut().extend_pairs([
        ("client_id", CLIENT_ID),
        ("resource", RESOURCE),
        ("response_type", "code"),
        ("redirect_uri", redirect_uri),
        ("scope", SCOPES),
        ("state", state),
        (
            "code_challenge",
            &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        ),
        ("code_challenge_method", "S256"),
        // The server permits only one native family per browser session.
        ("prompt", "login"),
    ]);
    Ok(url)
}

#[derive(PartialEq, Eq)]
pub(crate) enum Callback {
    Code(String),
    Denied,
}

fn parse_callback(headers: &[u8], authority: &str, state: &str) -> Option<Callback> {
    let mut lines = std::str::from_utf8(headers).ok()?.split("\r\n");
    let mut request = lines.next()?.split(' ');
    if request.next()? != "GET" {
        return None;
    }
    let (path, query) = request.next()?.split_once('?')?;
    if path != CALLBACK_PATH
        || request.next()? != "HTTP/1.1"
        || request.next().is_some()
        || !query.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
    {
        return None;
    }
    let mut host = None;
    for header in lines {
        let (name, value) = header.split_once(':')?;
        if name.eq_ignore_ascii_case("host") && host.replace(value.trim()).is_some() {
            return None;
        }
    }
    if host != Some(authority) {
        return None;
    }
    let (mut code, mut error, mut description, mut returned_state, mut issuer) =
        (None, None, None, None, None);
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        let field = match key.as_ref() {
            "code" => &mut code,
            "error" => &mut error,
            "error_description" => &mut description,
            "state" => &mut returned_state,
            "iss" => &mut issuer,
            _ => return None,
        };
        if field.replace(value).is_some() {
            return None;
        }
    }
    if returned_state.as_deref() != Some(state) || issuer.as_deref() != Some(ISSUER) {
        return None;
    }
    match (code, error, description) {
        (Some(code), None, None)
            if code.len() == 32 && code.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            Some(Callback::Code(code.into_owned()))
        }
        (None, Some(error), _)
            if !error.is_empty()
                && error.len() <= 64
                && error.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
        {
            Some(Callback::Denied)
        }
        _ => None,
    }
}

async fn read_callback(
    socket: &mut (impl AsyncRead + Unpin),
    authority: &str,
    state: &str,
) -> Option<Callback> {
    let mut bytes = Zeroizing::new([0u8; MAX_CALLBACK_HEADERS]);
    let mut len = 0;
    while len < bytes.len() {
        let count = socket.read(&mut bytes[len..]).await.ok()?;
        if count == 0 {
            break;
        }
        let start = len.saturating_sub(3);
        len += count;
        if let Some(end) = bytes[start..len]
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
        {
            return parse_callback(&bytes[..start + end], authority, state);
        }
    }
    None
}

pub(crate) async fn handle_callback(
    mut socket: impl AsyncRead + AsyncWrite + Unpin,
    authority: &str,
    state: &str,
) -> Option<Callback> {
    let callback = timeout(
        CALLBACK_IO_TIMEOUT,
        read_callback(&mut socket, authority, state),
    )
    .await
    .ok()
    .flatten();
    let (status, message) = match &callback {
        Some(Callback::Code(_)) => (
            "200 OK",
            "FastStore authorization received. Return to QuickSave to finish connecting.",
        ),
        Some(Callback::Denied) => (
            "200 OK",
            "FastStore authorization did not complete. Return to QuickSave.",
        ),
        None => ("400 Bad Request", "Invalid FastStore callback."),
    };
    let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{message}",
                message.len()
            );
    let _ = timeout(CALLBACK_IO_TIMEOUT, socket.write_all(response.as_bytes())).await;
    callback
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Repository {
    #[serde(
        default,
        rename = "prefix",
        alias = "repositoryId",
        deserialize_with = "reject_legacy"
    )]
    _legacy: (),
    provider: String,
    region: String,
    storage_class: String,
    bucket_name: String,
    bucket_id: String,
    generation: u64,
    s3_endpoint: String,
    configuration_version: u64,
    #[serde(deserialize_with = "object")]
    capabilities: Capabilities,
    #[serde(rename = "localUploadsEnabled")]
    local_uploads_enabled: bool,
    #[serde(rename = "cdnEnabled")]
    _cdn_enabled: bool,
    #[serde(rename = "cdnEndpoint", deserialize_with = "nullable")]
    _cdn_endpoint: Option<String>,
}
// Ignore unrelated additive fields, but never accept mixed pilot/managed authority.
fn reject_legacy<'de, D: serde::Deserializer<'de>>(_: D) -> std::result::Result<(), D::Error> {
    Err(serde::de::Error::custom("legacy repository field"))
}
fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    Option::deserialize(d)
}
pub(crate) fn object<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<T, D::Error> {
    use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
    struct Object<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("named object")
        }
        fn visit_map<M: MapAccess<'de>>(self, map: M) -> std::result::Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }
    d.deserialize_map(Object(std::marker::PhantomData))
}
impl Repository {
    pub(crate) fn bind(self, account: &AccountView) -> Result<Binding> {
        ensure!(
            account.matches_binding(None, None),
            "Invalid managed account"
        );
        self.target(&account.id, &account.device_id)
    }
    pub(crate) fn target(self, account: &str, device: &str) -> Result<Binding> {
        ensure!(
            self.provider == "cloudflare-r2"
                && self.local_uploads_enabled
                && self.region == "auto"
                && self.storage_class == "standard",
            "Invalid managed storage config"
        );
        let binding = Binding {
            account_id: account.into(),
            device_id: device.into(),
            bucket: self.bucket_name,
            bucket_id: self.bucket_id,
            generation: self.generation,
            endpoint: self.s3_endpoint,
            configuration_version: self.configuration_version,
            capabilities: self.capabilities,
        };
        binding.validate()?;
        Ok(binding)
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GrantRequest<'a> {
    intent: &'static str,
    requested_operations: &'a [Operation],
}
impl<'a> GrantRequest<'a> {
    pub(crate) fn requires_approval(&self) -> bool {
        self.intent == "backup"
    }
    pub(crate) fn new(binding: &Binding, operations: &'a [Operation]) -> Result<Self> {
        use Operation::*;
        binding.validate()?;
        let read = |op: &Operation| matches!(op, Get | Head | List);
        let is_read = operations.iter().all(read);
        ensure!(
            !operations.is_empty()
                && operations.len() <= 10
                && (is_read || operations.iter().all(|op| !read(op) && *op != Delete) ||
                    (operations.len() == 10 && binding.capabilities.multipart && binding.capabilities.cleanup))
                && operations
                    .iter()
                    .enumerate()
                    .all(|(i, op)| !operations[..i].contains(op)
                        && (is_read || *op == Put || binding.capabilities.multipart)),
            "Invalid managed operation set"
        );
        Ok(Self {
            intent: if is_read { "read" } else { "backup" },
            requested_operations: operations,
        })
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GrantResponse {
    #[serde(
        default,
        rename = "prefix",
        alias = "repositoryId",
        alias = "intent",
        deserialize_with = "reject_legacy"
    )]
    _legacy: (),
    grant_id: String,
    provider: String,
    region: String,
    bucket: String,
    bucket_id: String,
    generation: u64,
    endpoint: String,
    configuration_version: u64,
    allowed_operations: Vec<Operation>,
    server_time: String,
    #[serde(deserialize_with = "object")]
    credentials: CredentialWire,
    #[serde(deserialize_with = "object")]
    storage: Usage,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Usage {
    entitled_bytes: u64,
    completed_bytes: u64,
    completed_bytes_known: Option<bool>,
    #[serde(rename = "warning")]
    _warning: Option<bool>,
    #[serde(deserialize_with = "nullable")]
    incomplete_multipart_bytes: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pending_estimate_bytes: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    remaining_bytes: Option<u64>,
    accounting_status: String,
    #[serde(deserialize_with = "nullable")]
    observed_at: Option<String>,
    warning_threshold_percent: u64,
    over_quota: bool,
    version: u64,
}
#[cfg(all(feature = "staging", debug_assertions))]
#[derive(Deserialize)]
pub(crate) struct EnrollmentStorage {
    status: String,
    #[serde(deserialize_with = "object")]
    config: Repository,
    #[serde(deserialize_with = "object")]
    usage: Usage,
    access: serde_json::Value,
    lifecycle: serde_json::Value,
}
#[cfg(all(feature = "staging", debug_assertions))]
impl EnrollmentStorage {
    pub(crate) fn check(self, binding: &Binding, now: std::time::SystemTime) -> Result<()> {
        let u = self.usage;
        ensure!(
            self.status == "ready"
                && self.config.local_uploads_enabled
                && self
                    .config
                    .target(&binding.account_id, &binding.device_id)?
                    == *binding
                && self.lifecycle["state"] == "active"
                && self.lifecycle["deletionInProgress"] == false
                && self.access["canList"] == true
                && self.access["canRead"] == true
                // The API denies backup grants until the first envelope exists.
                && self.access["canUpload"] == false
                && u.valid(true)
                && u.accounting_status == "observed"
                && u.completed_bytes_known == Some(true)
                && u.completed_bytes == 0
                && u.incomplete_multipart_bytes == Some(0)
                && u.pending_estimate_bytes.is_none()
                && u.entitled_bytes > 0
                && u.remaining_bytes == Some(u.entitled_bytes)
                && u.observed_at
                    .as_deref()
                    .and_then(crate::freshness::timestamp)
                    .and_then(|at| now.duration_since(at).ok())
                    .is_some_and(|age| age.as_secs() < 300),
            "Fresh empty managed storage evidence required"
        );
        Ok(())
    }
}
impl Usage {
    fn valid(&self, backup: bool) -> bool {
        [
            Some(self.entitled_bytes),
            Some(self.completed_bytes),
            self.incomplete_multipart_bytes,
            self.pending_estimate_bytes,
            self.remaining_bytes,
        ]
        .into_iter()
        .flatten()
        .all(|n| n <= MAX_SAFE)
            && (1..=MAX_SAFE).contains(&self.version)
            && self.warning_threshold_percent == 85
            && matches!(
                self.accounting_status.as_str(),
                "unknown" | "observed" | "estimated" | "stale" | "error"
            )
            && self
                .observed_at
                .as_deref()
                .is_none_or(|t| crate::freshness::timestamp(t).is_some())
            && (!backup
                || (!self.over_quota
                    && self.remaining_bytes.is_some()
                    && self.completed_bytes_known != Some(false)))
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialWire {
    #[serde(deserialize_with = "secret")]
    access_key_id: Zeroizing<String>,
    #[serde(deserialize_with = "secret")]
    secret_access_key: Zeroizing<String>,
    #[serde(deserialize_with = "secret")]
    session_token: Zeroizing<String>,
    expires_at: String,
}

fn secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

impl CredentialWire {
    fn valid(&self) -> bool {
        crate::is_lower_hex(&self.access_key_id, 32)
            && crate::is_lower_hex(&self.secret_access_key, 64)
            && valid_session_token(&self.session_token)
    }
}

fn valid_session_token(token: &str) -> bool {
    // The server emits btoa("jwt/" + signed token). Check the bounded Base64 wire shape,
    // including canonical padding, without decoding or treating any token claims as authority.
    let text = token.trim_end_matches('=');
    (16..=8192).contains(&token.len())
        && token.len() % 4 == 0
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && match token.len() - text.len() {
            0 => true,
            1 => text
                .as_bytes()
                .last()
                .is_some_and(|b| b"AEIMQUYcgkosw048".contains(b)),
            2 => text.as_bytes().last().is_some_and(|b| b"AQgw".contains(b)),
            _ => false,
        }
}

impl GrantResponse {
    pub(crate) fn validate(
        self,
        binding: &Binding,
        request: &GrantRequest<'_>,
        started: std::time::Instant,
        wall: std::time::SystemTime,
    ) -> Result<Grant> {
        let backup = request.requires_approval();
        ensure!(
            valid_id(&self.grant_id)
                && self.provider == "cloudflare-r2"
                && self.region == "auto"
                && self.bucket == binding.bucket
                && self.bucket_id == binding.bucket_id
                && self.generation == binding.generation
                && self.endpoint == binding.endpoint
                && self.configuration_version == binding.configuration_version
                && self.allowed_operations.len() == request.requested_operations.len()
                && request
                    .requested_operations
                    .iter()
                    .all(|op| self.allowed_operations.contains(op))
                && self.credentials.valid()
                && self.storage.valid(backup),
            crate::GrantFailure::TemporaryAccess
        );
        let freshness = Freshness::new(
            &self.server_time,
            &self.credentials.expires_at,
            Duration::from_secs(if backup { 300 } else { 900 }),
            wall,
            started,
            std::time::Instant::now(),
        )?;
        let CredentialWire {
            access_key_id,
            secret_access_key,
            session_token,
            ..
        } = self.credentials;
        Ok(Grant {
            session: std::sync::Weak::new(),
            binding: binding.clone(),
            operations: self.allowed_operations,
            credentials: Credentials {
                access_key_id,
                secret_access_key,
                session_token,
            },
            freshness,
        })
    }
}
#[cfg(test)]
pub(crate) mod tests;
