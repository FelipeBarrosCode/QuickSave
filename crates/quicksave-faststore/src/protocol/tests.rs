// SPDX-License-Identifier: GPL-3.0-only
// Adapted from No Land quicksave_account.rs and shared_storage/faststore.rs; see PROVENANCE.md.
use super::*;

const AUTHORITY: &str = "127.0.0.1:12345";
const CODE: &str = "0123456789abcdefghijklmnopqrstuv";
const STATE: &str = "test-state";

fn request(target: &str, authority: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: {authority}")
}

fn callback(target: &str) -> Option<Callback> {
    parse_callback(request(target, AUTHORITY).as_bytes(), AUTHORITY, STATE)
}

#[test]
fn authorize_uses_staging_resource_and_rfc7636_s256() {
    let redirect = format!("http://{AUTHORITY}/callback");
    let url = authorize_url(
        &redirect,
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        STATE,
    )
    .unwrap();
    assert_eq!(
        url.as_str().split('?').next(),
        Some("https://quicksave-api-staging.no-land.net/auth/oauth2/authorize")
    );
    let fields: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(fields["resource"], RESOURCE);
    assert_eq!(fields["client_id"], CLIENT_ID);
    assert_eq!(fields["redirect_uri"], redirect);
    assert_eq!(fields["scope"], SCOPES);
    assert_eq!(fields["state"], STATE);
    assert_eq!(fields["code_challenge_method"], "S256");
    assert_eq!(
        fields["code_challenge"],
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
    assert!(!fields.contains_key("code_verifier"));
}

#[test]
fn callback_requires_exact_target_host_issuer_state_and_unambiguous_response() {
    let query = format!(
        "code={CODE}&state={STATE}&iss=https%3A%2F%2Fquicksave-api-staging.no-land.net%2Fauth"
    );
    let target = format!("/callback?{query}");
    assert!(callback(&target) == Some(Callback::Code(CODE.into())));
    for bad in [
        format!("/wrong?{query}"),
        format!("http://{AUTHORITY}{target}"),
        format!("{target}&state={STATE}"),
        format!("{target}&iss={ISSUER}"),
        format!("{target}&code={CODE}"),
        format!("{target}&error=access_denied"),
        target.replace(STATE, "wrong-state"),
        target.replace("%2Fauth", "%2Fauth%2F"),
        format!("/callback?code={CODE}&state={STATE}"),
    ] {
        assert!(callback(&bad).is_none());
    }
    assert!(parse_callback(
        request(&target, "localhost:12345").as_bytes(),
        AUTHORITY,
        STATE
    )
    .is_none());
    assert!(parse_callback(
        format!("{}\r\nhost: {AUTHORITY}", request(&target, AUTHORITY)).as_bytes(),
        AUTHORITY,
        STATE
    )
    .is_none());
    assert!(
        callback(&format!(
            "/callback?error=access_denied&state={STATE}&iss={ISSUER}"
        )) == Some(Callback::Denied)
    );
    assert!(callback(&format!("/callback?error=access_denied&state={STATE}")).is_none());
}

#[tokio::test]
async fn loopback_ignores_unrelated_requests_and_reads_split_headers() {
    let authority = AUTHORITY.to_string();
    let (mut first, server1) = tokio::io::duplex(1024);
    let (mut second, server2) = tokio::io::duplex(1024);
    let server = async {
        assert!(handle_callback(server1, &authority, STATE).await.is_none());
        handle_callback(server2, &authority, STATE).await
    };
    let client = async {
        let socket = &mut first;
        socket
            .write_all(format!("{}\r\n\r\n", request("/favicon.ico", &authority)).as_bytes())
            .await
            .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 400"));

        let socket = &mut second;
        let target = format!("/callback?code={CODE}&state={STATE}&iss={ISSUER}");
        socket
            .write_all(format!("{}\r\n\r", request(&target, &authority)).as_bytes())
            .await
            .unwrap();
        tokio::task::yield_now().await;
        socket.write_all(b"\n").await.unwrap();
        response.clear();
        socket.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        assert!(!response.contains(CODE));
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert!(result == Some(Callback::Code(CODE.into())));
}

#[test]
fn account_view_has_only_the_public_fields_and_checks_binding() {
    let view: AccountView = serde_json::from_value(serde_json::json!({
        "id": "user-1", "email": "pilot@example.test", "displayName": "Pilot",
        "deviceId": "device-1", "extra": "not forwarded"
    }))
    .unwrap();
    assert!(view.matches_binding(Some("device-1"), Some("user-1")));
    assert!(!view.matches_binding(Some("device-2"), None));
    assert!(!view.matches_binding(Some("device-1"), Some("user-2")));
    assert_eq!(
        serde_json::to_value(view).unwrap(),
        serde_json::json!({
            "id": "user-1", "email": "pilot@example.test", "displayName": "Pilot", "deviceId": "device-1"
        })
    );
    assert!(serde_json::from_value::<AccountView>(serde_json::json!({
        "id": "user-1", "email": "pilot@example.test", "displayName": "Pilot"
    }))
    .is_err());
}

#[test]
fn tokens_require_all_and_only_the_requested_scopes_and_a_new_refresh_token() {
    let mut tokens = Tokens {
        access_token: "aaa.bbb.ccc".into(),
        refresh_token: "abcdefghijklmnopqrstuvwxyzABCDEF".into(),
        token_type: "Bearer".into(),
        expires_in: 900,
        scope: "offline_access account:write account:read".into(),
    };
    assert!(tokens.valid(None));
    assert!(!tokens.valid(Some(&tokens.refresh_token)));
    tokens.scope = "account:read account:read offline_access".into();
    assert!(!tokens.valid(None));
    tokens.scope = format!("{SCOPES} billing:read");
    assert!(!tokens.valid(None));
}

fn repository(account: &str) -> Repository {
    let prefix = format!(
        "repositories/{}/v1",
        hex::encode(Sha256::digest(account.as_bytes()))
    );
    Repository {
        provider: "cloudflare-r2".into(),
        bucket: "faststore-staging-transfers".into(),
        repository_id: prefix.clone(),
        prefix,
        endpoint: format!("https://{}.r2.cloudflarestorage.com", "a".repeat(32)),
        region: "auto".into(),
        generation: 1,
    }
}

#[test]
fn repository_binding_rejects_other_accounts_and_endpoint_substitution() {
    let mut config = repository("account-a");
    assert!(config.validate("account-a").is_ok());
    assert!(config.validate("account-b").is_err());
    config.endpoint.push_str(".example.invalid");
    assert!(config.validate("account-a").is_err());
    config = repository("account-a");
    config.prefix = config.prefix.replace("/v1", "/v10");
    assert!(config.validate("account-a").is_err());
    config = repository("account-a");
    config.bucket = "another-bucket".into();
    assert!(config.validate("account-a").is_err());
}

pub(crate) fn binding() -> Binding {
    repository("account-a")
        .bind(&AccountView {
            id: "account-a".into(),
            device_id: "device-1".into(),
            email: "pilot@example.test".into(),
            display_name: "Pilot".into(),
        })
        .unwrap()
}

#[test]
fn binding_round_trip_and_profile_identity() {
    let expected = binding();
    expected.validate().unwrap();
    let mut fields = serde_json::to_value(&expected).unwrap();
    assert_eq!(fields.as_object().unwrap().len(), 5);
    assert_eq!(fields["accountId"], "account-a");
    assert_eq!(fields["deviceId"], "device-1");
    assert_eq!(
        serde_json::from_value::<Binding>(fields.clone()).unwrap(),
        expected
    );
    fields["refreshToken"] = "not allowed".into();
    assert!(serde_json::from_value::<Binding>(fields).is_err());
    assert_eq!(
        expected.profile_id(),
        format!("faststore-{}", expected.prefix.split('/').nth(1).unwrap())
    );
    for id in [
        "",
        "../escape",
        "name with spaces",
        "trailing\n",
        &"x".repeat(129),
    ] {
        assert!(Binding {
            device_id: id.into(),
            ..expected.clone()
        }
        .validate()
        .is_err());
        assert!(repository(id).validate(id).is_err());
    }
    assert!(Binding {
        account_id: "account-b".into(),
        ..expected.clone()
    }
    .validate()
    .is_err());
    for endpoint in [
        expected.endpoint.to_uppercase(),
        format!("{}/", expected.endpoint),
        format!("{}:443", expected.endpoint),
        expected.endpoint.replace("https:", "http:"),
    ] {
        assert!(Binding {
            endpoint,
            ..expected.clone()
        }
        .validate()
        .is_err());
    }
    if !crate::available() {
        assert!(crate::grant(&expected, true).is_err());
    }
}

const NOW: i64 = 1_700_000_000;
fn timestamp(delta: i64) -> String {
    chrono::DateTime::from_timestamp(NOW + delta, 0)
        .unwrap()
        .to_rfc3339()
}
fn response() -> serde_json::Value {
    let expected = binding();
    serde_json::json!({
        "provider": "cloudflare-r2", "region": "auto", "generation": 1,
        "bucket": expected.bucket, "prefix": expected.prefix,
        "repositoryId": expected.prefix, "endpoint": expected.endpoint,
        "intent": "read", "serverTime": timestamp(0),
        "credentials": {
            "accessKeyId": "synthetic-id", "secretAccessKey": "synthetic-key",
            "sessionToken": "synthetic-token", "expiresAt": timestamp(900)
        }
    })
}
fn validate(body: serde_json::Value, read_only: bool) -> Result<Grant> {
    serde_json::from_value::<GrantResponse>(body)
        .unwrap()
        .validate(&binding(), read_only, NOW)
}

#[test]
fn grant_is_scoped_to_exact_repository_and_requested_intent() {
    let grant = validate(response(), true).unwrap();
    assert_eq!(grant.expires_at, NOW + 900);
    assert!(
        grant.access_key_id == "synthetic-id"
            && grant.secret_access_key == "synthetic-key"
            && grant.session_token == "synthetic-token"
    );
    assert!(validate(response(), false).is_err());
    let mut transfer = response();
    transfer["intent"] = "transfer".into();
    assert!(validate(transfer.clone(), true).is_err());
    assert!(validate(transfer, false).is_ok());
    for (key, value) in [
        (
            "endpoint",
            format!("https://{}.r2.cloudflarestorage.com", "b".repeat(32)),
        ),
        ("provider", "s3".into()),
        ("region", "elsewhere".into()),
        ("repositoryId", "different".into()),
        ("bucket", "other-bucket".into()),
        ("prefix", repository("account-b").prefix),
        ("intent", "write".into()),
    ] {
        let mut body = response();
        body[key] = value.into();
        assert!(validate(body, true).is_err());
    }
    let mut body = response();
    body["generation"] = 2.into();
    assert!(validate(body, true).is_err());
}

#[test]
fn reject_malformed_times_clock_skew_and_invalid_lifetimes() {
    for (server, expiry, valid) in [
        (0, -1, false),
        (0, 60, false),
        (0, 61, true),
        (0, 901, false),
        (-60, 840, true),
        (-60, 841, false),
        (-61, 300, false),
        (60, 960, true),
        (61, 300, false),
    ] {
        let mut body = response();
        body["serverTime"] = timestamp(server).into();
        body["credentials"]["expiresAt"] = timestamp(expiry).into();
        assert_eq!(validate(body, true).is_ok(), valid);
    }
    for path in ["/serverTime", "/credentials/expiresAt"] {
        let mut body = response();
        *body.pointer_mut(path).unwrap() = "not-a-date".into();
        assert!(validate(body, true).is_err());
    }
}

#[test]
fn reject_invalid_credentials_without_echoing_secrets() {
    for field in ["accessKeyId", "secretAccessKey", "sessionToken"] {
        for bad in [
            "",
            " ",
            "synthetic\r\nInjected: header",
            "synthetic\0",
            "synthetic\u{7f}",
        ] {
            let mut body = response();
            body["credentials"][field] = bad.into();
            let error = validate(body, true).err().unwrap();
            assert!(!format!("{error:#}").contains("synthetic"));
        }
        let mut body = response();
        body["credentials"].as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<GrantResponse>(body).is_err());
    }
}
