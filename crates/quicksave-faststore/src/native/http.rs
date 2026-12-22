// SPDX-License-Identifier: GPL-3.0-only
//! Adapted from No Land quicksave_account.rs; see PROVENANCE.md.
use super::reconnect_error;
use crate::{protocol::*, valid_id, Binding, GrantFailure};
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

    let repository = config(&mut Api(client), &tokens.access_token).await?;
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
    check_config(&mut Api(client), &tokens.access_token, binding)
        .await
        .map_err(|_| reconnect_error())?;
    Ok((tokens, started))
}
trait Transport {
    fn client(&self) -> &Client;
    async fn execute(&mut self, request: RequestBuilder) -> Result<Response>;
}
struct Api<'a>(&'a Client);
impl Transport for Api<'_> {
    fn client(&self) -> &Client {
        self.0
    }
    async fn execute(&mut self, request: RequestBuilder) -> Result<Response> {
        send(request, "managed storage").await
    }
}
async fn config(api: &mut impl Transport, token: &str) -> Result<Repository> {
    let request = api
        .client()
        .get(format!("{RESOURCE}/storage/config"))
        .bearer_auth(token);
    let response = api.execute(request).await?;
    check_grant_status(response.status())?;
    read_json(response, "storage config").await
}
async fn check_config(api: &mut impl Transport, token: &str, binding: &Binding) -> Result<()> {
    let actual = config(api, token)
        .await?
        .target(&binding.account_id, &binding.device_id)?;
    anyhow::ensure!(actual == *binding, GrantFailure::TemporaryAccess);
    Ok(())
}
use super::envelope::{Envelope, PendingWrite};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Problem {
    #[serde(rename = "type")]
    kind: String,
    title: String,
    status: u16,
    code: String,
    request_id: String,
}

async fn envelope(
    api: &mut impl Transport,
    token: &str,
    binding: &Binding,
) -> Result<Option<Envelope>> {
    check_config(api, token, binding).await?;
    let request = api
        .client()
        .get(format!("{RESOURCE}/storage/encryption/envelope"))
        .bearer_auth(token);
    let response = api.execute(request).await?;
    let result = match response.status() {
        StatusCode::OK => Some(read_json(response, "envelope").await?),
        StatusCode::NOT_FOUND => {
            let p: Problem =
                typed_json(response, "envelope problem", "application/problem+json").await?;
            anyhow::ensure!(
                p.status == 404
                    && p.kind == "about:blank"
                    && p.code == "NOT_FOUND"
                    && !p.title.trim().is_empty()
                    && !p.request_id.trim().is_empty(),
                "Unrecognized envelope response"
            );
            None
        }
        _ => anyhow::bail!("Cannot check managed envelope"),
    };
    check_config(api, token, binding).await?;
    Ok(result)
}

pub(super) async fn fetch_envelope(
    client: &Client,
    token: &str,
    binding: &Binding,
) -> Result<Option<Envelope>> {
    envelope(&mut Api(client), token, binding).await
}

async fn check_empty_storage(
    api: &mut impl Transport,
    token: &str,
    binding: &Binding,
) -> Result<()> {
    storage_state(api,token).await?.check(binding,std::time::SystemTime::now())
}
async fn storage_state(api:&mut impl Transport,token:&str)->Result<EnrollmentStorage>{
    let request = api
        .client()
        .get(format!("{RESOURCE}/storage"))
        .bearer_auth(token);
    let response = api.execute(request).await?;
    require_status(&response, &[StatusCode::OK], "storage")?;
    read_json(response, "storage").await
}

pub(super) async fn check_new(client: &Client, token: &str, binding: &Binding) -> Result<()> {
    let api = &mut Api(client);
    anyhow::ensure!(
        envelope(api, token, binding).await?.is_none(),
        "An envelope already exists"
    );
    check_empty_storage(api, token, binding).await
}

async fn create(
    api: &mut impl Transport,
    token: &str,
    binding: &Binding,
    pending: &PendingWrite,
) -> Result<Envelope> {
    let request = api
        .client()
        .put(format!("{RESOURCE}/storage/encryption/envelope"))
        .bearer_auth(token)
        .header("Idempotency-Key", pending.idempotency_key())
        .header("Content-Type", "application/json")
        .body(pending.body()?);
    // A lost response is not permission for a second PUT. The caller checks the
    // exact pending ciphertext, version and proof key even after reconciliation.
    let result = match api.execute(request).await {
        Ok(response) if response.status() == StatusCode::CREATED => {
            read_json(response, "enrollment").await
        }
        Ok(response) if !response.status().is_server_error() => {
            anyhow::bail!("Enrollment rejected")
        }
        _ => Err(anyhow!("Unconfirmed enrollment")),
    };
    if let Ok(value) = result {
        check_config(api, token, binding).await?;
        return Ok(value);
    }
    envelope(api, token, binding)
        .await?
        .ok_or_else(|| anyhow!("Enrollment not confirmed"))
}

pub(super) async fn enroll(
    client: &Client,
    token: &str,
    binding: &Binding,
    pending: &PendingWrite,
) -> Result<Envelope> {
    check_new(client, token, binding).await?;
    create(&mut Api(client), token, binding, pending).await
}

async fn issue(
    api: &mut impl Transport,
    token: &str,
    binding: &Binding,
    ops: &[crate::Operation],
    restore: bool,
) -> Result<crate::Grant> {
    let scope = GrantRequest::new(binding, ops)?;
    let mut body = serde_json::to_value(&scope)?;
    if restore {
        body["repositoryAccess"] = serde_json::json!("restore");
    }
    check_config(api, token, binding).await?;
    let started = Instant::now();
    let request = api
        .client()
        .post(format!("{RESOURCE}/storage/credentials"))
        .bearer_auth(token)
        .json(&body);
    let response = api.execute(request).await?;
    check_grant_status(response.status())?;
    let response: GrantResponse = read_json(response, "storage credentials").await?;
    let grant = response.validate(binding, &scope, started, std::time::SystemTime::now())?;
    check_config(api, token, binding).await?;
    grant
        .freshness
        .remaining(std::time::SystemTime::now(), Instant::now())?;
    Ok(grant)
}
pub(super) async fn credentials(
    client: &Client,
    token: &str,
    binding: &Binding,
    ops: &[crate::Operation],
    restore: bool,
) -> Result<crate::Grant> {
    issue(&mut Api(client), token, binding, ops, restore).await
}

fn check_grant_status(status: StatusCode) -> Result<()> {
    // A 403 can be tester or intent policy, not a lost sign-in. Never replay a POST.
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::UNAUTHORIZED => Err(GrantFailure::SignIn.into()),
        _ => Err(GrantFailure::TemporaryAccess.into()),
    }
}

#[test]
fn only_unauthorized_grants_require_sign_in() {
    assert!(check_grant_status(StatusCode::OK).is_ok());
    for (status, failure) in [
        (StatusCode::UNAUTHORIZED, GrantFailure::SignIn),
        (StatusCode::FORBIDDEN, GrantFailure::TemporaryAccess),
        (StatusCode::NOT_FOUND, GrantFailure::TemporaryAccess),
        (StatusCode::TOO_MANY_REQUESTS, GrantFailure::TemporaryAccess),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            GrantFailure::TemporaryAccess,
        ),
    ] {
        let error = check_grant_status(status).unwrap_err();
        assert_eq!(error.downcast_ref::<GrantFailure>(), Some(&failure));
    }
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

async fn read_json<T: DeserializeOwned>(response: Response, operation: &str) -> Result<T> {
    typed_json(response, operation, "application/json").await
}
async fn typed_json<T: DeserializeOwned>(
    mut response: Response,
    operation: &str,
    expected: &str,
) -> Result<T> {
    // Never include the response body, URL, or raw parser errors in app errors.
    let invalid = || anyhow!("Invalid FastStore {operation} response");
    let mut types = response
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter();
    let media = types.next().and_then(|v| v.to_str().ok()).and_then(|t| {
        let mut parts = t.split(';');
        let essence = parts.next()?;
        if let Some(parameter) = parts.next() {
            let (name, value) = parameter.split_once('=')?;
            if !name.trim().eq_ignore_ascii_case("charset")
                || !(value.trim().eq_ignore_ascii_case("utf-8")
                    || value.trim().eq_ignore_ascii_case("\"utf-8\""))
                || parts.next().is_some()
            {
                return None;
            }
        }
        Some(essence)
    });
    if types.next().is_some() || !media.is_some_and(|m| m.trim().eq_ignore_ascii_case(expected)) {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE_BODY));
    while let Some(chunk) = response.chunk().await.map_err(|_| invalid())? {
        if chunk.len() > MAX_RESPONSE_BODY - bytes.len() {
            return Err(invalid());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid());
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

#[cfg(test)]
mod managed_tests {
    use super::*;
    use crate::{
        protocol::tests::{binding, body, config_body},
        Operation::*,
    };
    use serde_json::json;
    struct Mock {
        client: Client,
        calls: Vec<reqwest::Request>,
        responses: std::collections::VecDeque<Response>,
    }
    impl Transport for Mock {
        fn client(&self) -> &Client {
            &self.client
        }
        async fn execute(&mut self, r: RequestBuilder) -> Result<Response> {
            self.calls.push(r.build()?);
            Ok(self.responses.pop_front().expect("unexpected retry"))
        }
    }
    fn response(v: serde_json::Value) -> Response {
        ::http::Response::builder()
            .header("content-type", "application/json; charset=utf-8")
            .body(v.to_string())
            .unwrap()
            .into()
    }
    fn mock(responses: Vec<Response>) -> Mock {
        Mock {
            client: native_client().unwrap(),
            calls: vec![],
            responses: responses.into(),
        }
    }
    fn reply(status: u16, media: &str, value: serde_json::Value) -> Response {
        ::http::Response::builder()
            .status(status)
            .header("content-type", media)
            .body(value.to_string())
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn absence_requires_recognized_problem_and_stable_config() {
        let problem = json!({"type":"about:blank","title":"Missing","status":404,"requestId":"req","code":"NOT_FOUND"});
        let media = "application/problem+json";
        let mut api = mock(vec![
            response(config_body()),
            reply(404, media, problem.clone()),
            response(config_body()),
        ]);
        assert!(envelope(&mut api, "test", &binding())
            .await
            .unwrap()
            .is_none());
        let mut changed = config_body();
        changed["generation"] = json!(4);
        let mut api = mock(vec![
            response(config_body()),
            reply(404, media, problem.clone()),
            response(changed),
        ]);
        assert!(envelope(&mut api, "test", &binding()).await.is_err());
        let mut other = problem.clone();
        other["code"] = json!("FORBIDDEN");
        for r in [
            reply(404, "text/html", problem.clone()),
            reply(
                404,
                "application/problem+json; charset=latin1",
                problem.clone(),
            ),
            reply(403, media, problem),
            reply(404, media, other),
            reply(404, media, json!({})),
        ] {
            let mut api = mock(vec![response(config_body()), r]);
            assert!(envelope(&mut api, "test", &binding()).await.is_err());
        }
    }

    #[tokio::test]
    async fn enrollment_requires_current_verified_zero_usage_before_upload_is_available() {
        let mut storage = json!({"status":"ready","config":config_body(),"access":{"canRead":true,"canList":true,"canUpload":false},"lifecycle":{"state":"active","deletionInProgress":false},"usage":body(&[Get],900)["storage"]});
        storage["usage"]["completedBytesKnown"] = json!(true);
        storage["usage"]["completedBytes"] = json!(0);
        storage["usage"]["remainingBytes"] = json!(100);
        let mut api = mock(vec![response(storage.clone())]);
        check_empty_storage(&mut api, "test", &binding())
            .await
            .unwrap();
        assert_eq!(api.calls[0].url().path(), "/api/v1/storage");
        for (parent, name, value) in [
            ("config", "generation", json!(9)),
            ("access", "canUpload", json!(true)),
            ("access", "canList", json!(false)),
            ("lifecycle", "deletionInProgress", json!(true)),
            ("usage", "completedBytesKnown", json!(false)),
            ("usage", "completedBytes", json!(1)),
            ("usage", "incompleteMultipartBytes", json!(null)),
            ("usage", "pendingEstimateBytes", json!(0)),
            ("usage", "accountingStatus", json!("unknown")),
            ("usage", "observedAt", json!("2020-01-01T00:00:00.000Z")),
        ] {
            let mut bad = storage.clone();
            bad[parent][name] = value;
            let mut api = mock(vec![response(bad)]);
            assert!(
                check_empty_storage(&mut api, "test", &binding())
                    .await
                    .is_err(),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn create_once_and_accept_only_exact_commit() {
        use crate::native::envelope::{
            enrollment, Error, KeyVault, MasterKey, RecoverySecret, Repository,
        };
        #[derive(Default)]
        struct Vault {
            writes: usize,
            locked: bool,
        }
        impl KeyVault for Vault {
            fn load(&self, _: &Repository) -> Result<Option<MasterKey>, Error> {
                Ok(None)
            }
            fn store(&mut self, _: &Repository, _: &MasterKey) -> Result<(), Error> {
                if self.locked {
                    return Err(Error::VaultUnavailable);
                }
                self.writes += 1;
                Ok(())
            }
        }
        let b = binding();
        let repo = Repository::new(&b.bucket_id, b.generation).unwrap();
        let draft = enrollment(repo.clone()).unwrap();
        assert!(draft.confirm(&RecoverySecret::generate().unwrap()).is_err());
        let code = draft.with_local_code(RecoverySecret::from_code).unwrap();
        let pending = draft.confirm(&code).unwrap();
        let mut committed: serde_json::Value =
            serde_json::from_slice(&pending.body().unwrap()).unwrap();
        assert_eq!(committed["expectedVersion"], 0);
        let fields = committed.as_object_mut().unwrap();
        fields.remove("expectedVersion");
        assert!(fields.remove("proofSignatureBase64").is_some());
        committed["version"] = json!(1);
        let mut invalid = committed.clone();
        invalid["kdfParams"] = json!([]);
        assert!(serde_json::from_value::<Envelope>(invalid).is_err());
        for status in [200, 302, 403, 409] {
            let mut api = mock(vec![reply(status, "application/json", committed.clone())]);
            assert!(create(&mut api, "test", &b, &pending).await.is_err());
            assert_eq!(api.calls.len(), 1);
        }
        for responses in [
            vec![
                reply(201, "application/json", committed.clone()),
                response(config_body()),
            ],
            vec![
                reply(503, "text/plain", json!(null)),
                response(config_body()),
                response(committed.clone()),
                response(config_body()),
            ],
            vec![
                reply(201, "application/json", json!({})),
                response(config_body()),
                response(committed.clone()),
                response(config_body()),
            ],
        ] {
            let mut api = mock(responses);
            let result = create(&mut api, "test", &b, &pending).await.unwrap();
            let req = &api.calls[0];
            assert_eq!(req.method(), "PUT");
            assert_eq!(req.url().path(), "/api/v1/storage/encryption/envelope");
            assert!(req.headers()["idempotency-key"] == pending.idempotency_key());
            assert!(req.body().unwrap().as_bytes().unwrap() == pending.body().unwrap());
            assert!(api.calls.iter().skip(1).all(|c| c.method() == "GET"));
            let mut vault = Vault::default();
            let other = enrollment(repo.clone()).unwrap();
            let other_code = other.with_local_code(RecoverySecret::from_code).unwrap();
            assert!(other
                .confirm(&other_code)
                .unwrap()
                .accept(&result, &other_code, &mut vault)
                .is_err());
            assert_eq!(vault.writes, 0);
            vault.locked = true;
            assert!(pending.accept(&result, &code, &mut vault).is_err());
            assert_eq!(vault.writes, 0);
            vault.locked = false;
            assert!(pending.accept(&result, &code, &mut vault).is_ok());
            assert_eq!(vault.writes, 1);
        }
    }

    #[tokio::test]
    async fn managed_routes_and_requests() {
        for (ops, expected) in [
            (
                &[Get, Head, List][..],
                json!({"intent":"read","requestedOperations":["get","head","list"]}),
            ),
            (
                &[
                    Put,
                    CreateMultipart,
                    UploadPart,
                    CompleteMultipart,
                    ListParts,
                ],
                json!({"intent":"backup","requestedOperations":["put","createMultipart","uploadPart","completeMultipart","listParts"]}),
            ),
        ] {
            let mut api = mock(vec![
                response(config_body()),
                response(body(ops, 180)),
                response(config_body()),
            ]);
            let _grant = issue(&mut api, "synthetic", &binding(), ops, false).await.unwrap();
            assert_eq!(api.calls.len(), 3);
            for (i, r) in api.calls.iter().enumerate() {
                assert_eq!(r.headers()["authorization"], "Bearer synthetic");
                assert!(!r.headers().contains_key("idempotency-key"));
                if i == 1 {
                    assert_eq!(r.url().as_str(), format!("{RESOURCE}/storage/credentials"));
                    assert_eq!(r.method(), "POST");
                    assert_eq!(
                        serde_json::from_slice::<serde_json::Value>(
                            r.body().unwrap().as_bytes().unwrap()
                        )
                        .unwrap(),
                        expected
                    );
                } else {
                    assert_eq!(r.method(), "GET");
                    assert_eq!(r.url().as_str(), format!("{RESOURCE}/storage/config"));
                }
            }
        }
    }
    #[tokio::test]
    async fn drift_denial_and_malformed_responses_never_replay() {
        let mut drift = config_body();
        drift["generation"] = json!(4);
        for responses in [
            vec![response(drift.clone())],
            vec![
                response(config_body()),
                response(body(&[Get], 180)),
                response(drift),
            ],
            vec![
                response(config_body()),
                ::http::Response::builder()
                    .status(403)
                    .body("denied")
                    .unwrap()
                    .into(),
            ],
            vec![
                response(config_body()),
                ::http::Response::builder()
                    .header("content-type", "text/plain")
                    .body(body(&[Get], 180).to_string())
                    .unwrap()
                    .into(),
            ],
            vec![
                response(config_body()),
                response(json!({"secret":"synthetic"})),
            ],
        ] {
            let mut api = mock(responses);
            assert!(issue(&mut api, "synthetic", &binding(), &[Get], false)
                .await
                .is_err());
            assert!(api.responses.is_empty());
        }
    }
}
