// SPDX-License-Identifier: GPL-3.0-only
// Adapted from No Land quicksave_account.rs and shared_storage/faststore.rs; see PROVENANCE.md.
use crate::{valid_id, validate_repository, Binding, Grant};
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

pub(crate) const ISSUER: &str = "https://quicksave-api-staging.no-land.net/auth";
pub(crate) const RESOURCE: &str = "https://quicksave-api-staging.no-land.net/api/v1";
pub(crate) const CLIENT_ID: &str = "quicksave-native-staging";
pub(crate) const SCOPES: &str = "account:read account:write offline_access";
pub(crate) const CALLBACK_PATH: &str = "/callback";
const CALLBACK_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CALLBACK_HEADERS: usize = 8 * 1024;
const ACCESS_TTL_LIMIT: u64 = 900;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccountView {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub device_id: String,
}

impl AccountView {
    pub(crate) fn matches_binding(&self, device_id: Option<&str>, user_id: Option<&str>) -> bool {
        valid_id(&self.id)
            && valid_id(&self.device_id)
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
            && scopes.len() == 3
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
    provider: String,
    bucket: String,
    prefix: String,
    endpoint: String,
    region: String,
    repository_id: String,
    generation: u64,
}

impl Repository {
    fn validate(&self, account: &str) -> Result<()> {
        validate_repository(account, &self.bucket, &self.prefix, &self.endpoint)?;
        ensure!(
            self.provider == "cloudflare-r2"
                && self.repository_id == self.prefix
                && self.generation == 1
                && self.region == "auto",
            "FastStore repository identity did not match this account."
        );
        Ok(())
    }

    pub(crate) fn bind(self, account: &AccountView) -> Result<Binding> {
        self.validate(&account.id)?;
        ensure!(
            valid_id(&account.device_id),
            "Invalid FastStore device binding"
        );
        Ok(Binding {
            account_id: account.id.clone(),
            device_id: account.device_id.clone(),
            bucket: self.bucket,
            prefix: self.prefix,
            endpoint: self.endpoint,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GrantResponse {
    #[serde(flatten)]
    repository: Repository,
    intent: String,
    server_time: String,
    credentials: Credentials,
}

#[derive(Deserialize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
struct Credentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    expires_at: String,
}

pub(crate) fn intent(read_only: bool) -> &'static str {
    if read_only {
        "read"
    } else {
        "transfer"
    }
}

impl GrantResponse {
    pub(crate) fn validate(
        mut self,
        binding: &Binding,
        read_only: bool,
        now: i64,
    ) -> Result<Grant> {
        self.repository.validate(&binding.account_id)?;
        let invalid = || anyhow!("FastStore returned invalid or expired repository credentials.");
        let expires = chrono::DateTime::parse_from_rfc3339(&self.credentials.expires_at)
            .map_err(|_| invalid())?
            .timestamp();
        let server = chrono::DateTime::parse_from_rfc3339(&self.server_time)
            .map_err(|_| invalid())?
            .timestamp();

        if self.repository.bucket != binding.bucket
            || self.repository.prefix != binding.prefix
            || self.repository.endpoint != binding.endpoint
            || self.intent != intent(read_only)
            || server.abs_diff(now) > 60
            || expires <= now.saturating_add(60)
            || expires > server + 900
            || [
                &self.credentials.access_key_id,
                &self.credentials.secret_access_key,
                &self.credentials.session_token,
            ]
            .iter()
            .any(|value| value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(invalid());
        }

        Ok(Grant {
            access_key_id: std::mem::take(&mut self.credentials.access_key_id),
            secret_access_key: std::mem::take(&mut self.credentials.secret_access_key),
            session_token: std::mem::take(&mut self.credentials.session_token),
            expires_at: expires,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
