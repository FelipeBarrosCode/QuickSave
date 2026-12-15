// SPDX-License-Identifier: GPL-3.0-only
//! Adapted from No Land quicksave_account.rs; see PROVENANCE.md.
use super::reconnect_error;
use crate::{protocol::*, valid_id, Binding};
use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::{rngs::OsRng, RngCore};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, time::timeout};
use uuid::Uuid;
use zeroize::Zeroizing;

const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_RESPONSE_BODY: usize = 16 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeviceRegistration<'a> {
    installation_id: &'a str,
    label: &'static str,
}

#[derive(Deserialize)]
struct Device {
    id: String,
    status: String,
}

pub(super) async fn sign_in(
    client: &Client,
    installation_id: &str,
    open: impl FnOnce(&str) -> Result<()>,
) -> Result<(Tokens, Instant, Binding)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    if port < 1024 {
        return Err(anyhow!("Invalid FastStore callback port"));
    }
    let authority = format!("127.0.0.1:{port}");
    let redirect_uri = format!("http://{authority}{CALLBACK_PATH}");
    let verifier = Zeroizing::new(random_parameter()?);
    let oauth_state = Zeroizing::new(random_parameter()?);
    let url = authorize_url(&redirect_uri, &verifier, &oauth_state)?;

    open(url.as_str()).map_err(|_| anyhow!("Could not open FastStore sign-in in the browser"))?;
    let code = wait_for_code(listener, &authority, &oauth_state).await?;

    let started = Instant::now();
    let response = send(
        token_request(client).form(&[
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT_ID),
            ("resource", RESOURCE),
            ("code", code.as_str()),
            ("code_verifier", verifier.as_str()),
            ("redirect_uri", &redirect_uri),
        ]),
        "authorization code exchange",
    )
    .await?;
    let tokens = read_tokens(response, None).await?;
    // Receipts include the server's token family; a new sign-in uses a new
    // key even when it is for the same installation. Do not replay this POST.
    let response = send(
        client
            .post(format!("{RESOURCE}/devices"))
            .bearer_auth(&tokens.access_token)
            .header("Idempotency-Key", Uuid::new_v4().to_string())
            .json(&DeviceRegistration {
                installation_id,
                label: "QuickSave Desktop",
            }),
        "device registration",
    )
    .await?;
    require_status(
        &response,
        &[StatusCode::OK, StatusCode::CREATED],
        "device registration",
    )?;
    let device: Device = read_json(response, "device registration").await?;
    if device.status != "active" || !valid_id(&device.id) {
        return Err(binding_error());
    }
    // The original access token resolves to the bound device on this GET.
    // There is no need to spend a refresh token during connect.
    let view = read_account(client, &tokens.access_token)
        .await?
        .filter(|view| view.matches_binding(Some(&device.id), None))
        .ok_or_else(binding_error)?;

    let response = repository_request(
        client,
        &tokens.access_token,
        RepositoryRequest::Configuration,
    )
    .await?;
    let repository: Repository = read_json(response, "repository").await?;
    Ok((tokens, started, repository.bind(&view)?))
}

pub(super) async fn rotate(
    client: &Client,
    binding: &Binding,
    refresh_token: Zeroizing<String>,
) -> Result<(Tokens, Instant)> {
    let started = Instant::now();
    let response = send(
        token_request(client).form(&[
            ("grant_type", "refresh_token"),
            ("client_id", CLIENT_ID),
            ("resource", RESOURCE),
            ("refresh_token", refresh_token.as_str()),
        ]),
        "token refresh",
    )
    .await
    .map_err(|_| reconnect_error())?;
    let tokens = read_tokens(response, Some(&refresh_token))
        .await
        .map_err(|_| reconnect_error())?;

    read_account(client, &tokens.access_token)
        .await
        .map_err(|_| reconnect_error())?
        .filter(|view| view.matches_binding(Some(&binding.device_id), Some(&binding.account_id)))
        .ok_or_else(reconnect_error)?;
    Ok((tokens, started))
}

enum RepositoryRequest {
    Configuration,
    Credentials { read_only: bool },
}

async fn repository_request(
    client: &Client,
    access_token: &str,
    request: RepositoryRequest,
) -> Result<Response> {
    let base = format!("{RESOURCE}/staging/repository");
    let builder = match request {
        RepositoryRequest::Configuration => client.get(base),
        RepositoryRequest::Credentials { read_only } => client
            .post(format!("{base}/credentials"))
            .json(&serde_json::json!({
                "intent": intent(read_only)
            })),
    };
    let response = send(
        builder.bearer_auth(access_token),
        "repository authorization",
    )
    .await?;
    require_status(&response, &[StatusCode::OK], "repository authorization")?;

    Ok(response)
}

pub(super) async fn credentials(
    client: &Client,
    access_token: &str,
    read_only: bool,
) -> Result<GrantResponse> {
    let response = repository_request(
        client,
        access_token,
        RepositoryRequest::Credentials { read_only },
    )
    .await?;
    read_json(response, "repository credentials").await
}

pub(super) fn native_client() -> Result<Client> {
    Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| anyhow!("Could not initialize the FastStore HTTP client"))
}

fn token_request(client: &Client) -> RequestBuilder {
    client.post(format!("{ISSUER}/oauth2/token"))
}

async fn send(request: RequestBuilder, operation: &str) -> Result<Response> {
    request
        .send()
        .await
        .map_err(|_| anyhow!("FastStore {operation} request failed"))
}

fn require_status(response: &Response, statuses: &[StatusCode], operation: &str) -> Result<()> {
    if statuses.contains(&response.status()) {
        Ok(())
    } else {
        Err(anyhow!(
            "FastStore {operation} returned HTTP {}",
            response.status().as_u16()
        ))
    }
}

async fn read_json<T: DeserializeOwned>(mut response: Response, operation: &str) -> Result<T> {
    // Never include the response body, URL, or raw parser errors in app errors.
    let invalid = || anyhow!("Invalid FastStore {operation} response");
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE_BODY));
    while let Some(chunk) = response.chunk().await.map_err(|_| invalid())? {
        if chunk.len() > MAX_RESPONSE_BODY - bytes.len() {
            return Err(invalid());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid())
}

async fn read_tokens(response: Response, previous_refresh_token: Option<&str>) -> Result<Tokens> {
    require_status(&response, &[StatusCode::OK], "token exchange")?;
    let tokens: Tokens = read_json(response, "token exchange").await?;
    if !tokens.valid(previous_refresh_token) {
        return Err(anyhow!("Invalid FastStore token exchange response",));
    }
    Ok(tokens)
}

async fn read_account(client: &Client, access_token: &str) -> Result<Option<AccountView>> {
    let response = send(
        client
            .get(format!("{RESOURCE}/me"))
            .bearer_auth(access_token),
        "account lookup",
    )
    .await?;
    if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Ok(None);
    }
    require_status(&response, &[StatusCode::OK], "account lookup")?;
    read_json(response, "account lookup").await.map(Some)
}

fn binding_error() -> anyhow::Error {
    anyhow!("FastStore could not confirm the account's device binding")
}

fn random_parameter() -> Result<String> {
    let mut random = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| anyhow!("Could not generate FastStore OAuth parameters"))?;
    Ok(URL_SAFE_NO_PAD.encode(random))
}

async fn wait_for_code(
    listener: TcpListener,
    authority: &str,
    state: &str,
) -> Result<Zeroizing<String>> {
    timeout(SIGN_IN_TIMEOUT, async {
        loop {
            let (socket, _) = listener.accept().await?;
            match handle_callback(socket, authority, state).await {
                Some(Callback::Code(code)) => return Ok(Zeroizing::new(code)),
                Some(Callback::Denied) => {
                    return Err(anyhow!("FastStore authorization did not complete"))
                }
                None => continue,
            }
        }
    })
    .await
    .map_err(|_| anyhow!("FastStore browser sign-in expired"))?
}
