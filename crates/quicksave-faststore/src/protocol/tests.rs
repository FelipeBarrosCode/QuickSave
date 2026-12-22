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
        "deviceId": "device-1", "extra": "not forwarded",
        "emailVerified": true, "accountStatus": "active", "mfaSatisfied": false
    }))
    .unwrap();
    assert!(view.matches_binding(Some("device-1"), Some("user-1")));
    let config: Repository = serde_json::from_value(config_body()).unwrap();
    assert_eq!(config.bind(&view).unwrap().account_id, "user-1");
    assert!(!view.matches_binding(Some("device-2"), None));
    assert!(!view.matches_binding(Some("device-1"), Some("user-2")));
    assert_eq!(
        serde_json::to_value(view).unwrap(),
        serde_json::json!({
            "id": "user-1", "email": "pilot@example.test", "displayName": "Pilot", "deviceId": "device-1"
        })
    );
    assert!(serde_json::from_value::<AccountView>(serde_json::json!({
        "id": "user-1", "email": "pilot@example.test", "displayName": "Pilot",
        "emailVerified": true, "accountStatus": "active"
    }))
    .is_err());
}

#[test]
fn staging_requires_verified_active_account_on_connect_and_refresh() {
    let account = serde_json::json!({
        "id": "user-1", "email": "pilot@example.test", "displayName": "Pilot",
        "deviceId": "device-1", "emailVerified": true, "accountStatus": "active"
    });
    for key in ["emailVerified", "accountStatus"] {
        let mut missing = account.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(serde_json::from_value::<AccountView>(missing).is_err());
    }
    for (verified, status) in [
        (false, "active"),
        (true, "suspended"),
        (true, "deletion_requested"),
        (true, "deleted"),
        (true, "unknown"),
    ] {
        let mut body = account.clone();
        body["emailVerified"] = verified.into();
        body["accountStatus"] = status.into();
        let view: AccountView = serde_json::from_value(body).unwrap();
        assert!(!view.matches_binding(Some("device-1"), None));
        assert!(!view.matches_binding(Some("device-1"), Some("user-1")));
    }
}

#[test]
fn tokens_require_all_and_only_the_requested_scopes_and_a_new_refresh_token() {
    let mut tokens = Tokens {
        access_token: "aaa.bbb.ccc".into(),
        refresh_token: "abcdefghijklmnopqrstuvwxyzABCDEF".into(),
        token_type: "Bearer".into(),
        expires_in: 900,
        scope:
            "offline_access encryption:manage storage:write storage:cleanup account:write storage:read account:read"
                .into(),
    };
    assert!(tokens.valid(None));
    assert!(!tokens.valid(Some(&tokens.refresh_token)));
    tokens.scope = "account:read account:write storage:read storage:write offline_access".into();
    assert!(!tokens.valid(None));
    assert!(!tokens.valid(Some("previous-refresh-token")));
    tokens.scope =
        "account:read account:read storage:read storage:write encryption:manage offline_access"
            .into();
    assert!(!tokens.valid(None));
    tokens.scope = "account:read account:write offline_access".into();
    assert!(!tokens.valid(None));
    tokens.scope = format!("{SCOPES} billing:read");
    assert!(!tokens.valid(None));
}

use crate::Operation::*;
use serde_json::{json, Value};
use std::time::{Instant, SystemTime};

pub(crate) fn config_body() -> Value {
    json!({
        "bucketName":"managed-bucket",
        "bucketId": "opaque-id",
        "generation": 3,
        "configurationVersion": 7,"s3Endpoint":format!("https://{}.r2.cloudflarestorage.com","a".repeat(32)),
        "provider": "cloudflare-r2",
        "region": "auto",
        "storageClass": "standard",
        "localUploadsEnabled": true,
        "cdnEndpoint": null,
        "cdnEnabled": false,
        "capabilities": {"multipart":true,
        "rangeGet": true,
        "cleanup": false,
        "conditionalWrites": false}})
}
fn target(body: Value) -> Result<Binding> {
    serde_json::from_value::<Repository>(body)?.target("account-a", "device-a")
}
pub(crate) fn binding() -> Binding {
    target(config_body()).unwrap()
}
#[test]
fn managed_binding() {
    let b = binding();
    assert_eq!(
        b.master_slot(),
        "68b8f918ca97de1aad8f26e68caba7b7785727bafa81e0834fcc894286983aeb"
    );
    let mut extended = config_body();
    extended["extra"] = json!(42);
    assert_eq!(target(extended).unwrap(), b);
    assert_eq!(
        serde_json::from_value::<Binding>(serde_json::to_value(&b).unwrap()).unwrap(),
        b
    );
    for (name, value) in [
        ("generation", json!(0)),
        ("configurationVersion", json!(9007199254740992u64)),
        ("localUploadsEnabled", json!(false)),
        ("bucketName", json!("Upper")),
        ("bucketName", json!("a-")),
        ("bucketId", json!("/id")),
        ("s3Endpoint", json!(format!("{}/", b.endpoint))),
        ("provider", json!("s3")),
        ("region", json!("us")),
        ("prefix", json!("legacy")),
    ] {
        let mut body = config_body();
        body[name] = value;
        assert!(target(body).is_err());
    }
    let mut other = b.clone();
    other.device_id.push('2');
    assert_eq!(other.profile_id(), b.profile_id());
    other.generation += 1;
    assert_ne!(other.master_slot(), b.master_slot());
    assert_ne!(other.profile_id(), b.profile_id());
}
pub(crate) fn body(ops: &[Operation], ttl: i64) -> Value {
    let b = binding();
    let now = chrono::Utc::now();
    let stamp = |seconds| {
        (now + chrono::Duration::seconds(seconds))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    };
    json!({
        "grantId":"grant-1",
        "bucket": b.bucket,
        "bucketId": b.bucket_id,
        "generation": b.generation,
        "configurationVersion": b.configuration_version,
        "endpoint": b.endpoint,
        "region": "auto",
        "provider": "cloudflare-r2",
        "serverTime": stamp(0),
        "allowedOperations": ops,
        "credentials": {"accessKeyId":"a".repeat(32),
        "secretAccessKey": "b".repeat(64),
        "sessionToken": "A".repeat(16),
        "expiresAt": stamp(ttl)},
        "storage": {"entitledBytes":100,
        "completedBytes": 10,
        "remainingBytes": 90,
        "incompleteMultipartBytes": 0,
        "pendingEstimateBytes": null,
        "accountingStatus": "observed",
        "observedAt": stamp(0),
        "warningThresholdPercent": 85,
        "overQuota": false,
        "version": 1}})
}
pub(crate) fn validate(v: Value, ops: &[Operation]) -> Result<Grant> {
    let b = binding();
    let r = GrantRequest::new(&b, ops)?;
    serde_json::from_value::<GrantResponse>(v)?.validate(&b, &r, Instant::now(), SystemTime::now())
}
#[test]
fn exact_operation_lending() {
    for ops in [
        &[Get, List, Head][..],
        &[
            Put,
            CreateMultipart,
            UploadPart,
            CompleteMultipart,
            ListParts,
        ],
        &[Head],
        &[Put],
    ] {
        let mut g = validate(body(ops, 300), ops).unwrap();
        let session = std::sync::Arc::new(());
        g.session = std::sync::Arc::downgrade(&session);
        let mut wrong = binding();
        wrong.device_id.push('x');
        for op in [
            Get,
            List,
            Head,
            Put,
            CreateMultipart,
            UploadPart,
            CompleteMultipart,
            ListParts,
        ] {
            assert!(g.with_credentials(&wrong, op, |_| panic!()).is_err());
            assert_eq!(
                g.with_credentials(&binding(), op, |s| {
                    assert_eq!(s.bucket, "managed-bucket");
                    assert_eq!(s.session_token.len(), 16);
                })
                .is_ok(),
                ops.contains(&op)
            );
        }
    }
    for ops in [&[][..], &[Get, Get], &[Get, Put]] {
        assert!(GrantRequest::new(&binding(), ops).is_err());
    }
    let mut b = binding();
    let transfer = [Get, Head, List, Put, CreateMultipart, UploadPart, CompleteMultipart,
        ListParts, AbortMultipart, Delete];
    assert!(GrantRequest::new(&b, &transfer).is_err());
    b.capabilities.cleanup = true;
    assert!(GrantRequest::new(&b, &transfer).is_ok());
    assert!(GrantRequest::new(&b, &transfer[..9]).is_err());
    b.capabilities.multipart = false;
    assert!(GrantRequest::new(&b, &[UploadPart]).is_err());
    assert!(GrantRequest::new(&b, &[Put]).is_ok());
}
#[test]
fn wrong_target_permissions_or_credentials() {
    for (k, v) in [
        ("grantId", json!("")),
        (
            "endpoint",
            json!(binding().endpoint.replace(&"a".repeat(32), &"b".repeat(32))),
        ),
        ("generation", json!(2)),
        ("configurationVersion", json!(8)),
        ("bucket", json!("other")),
        ("bucketId", json!("other")),
        ("region", json!("eu")),
        ("intent", json!("transfer")),
        ("storage", json!({})),
        ("allowedOperations", json!(["get", "head", "list"])),
        ("allowedOperations", json!(["get"])),
        ("allowedOperations", json!(["head", "head"])),
        ("allowedOperations", json!(["put", "head"])),
        ("allowedOperations", json!(["delete", "abortMultipart"])),
    ] {
        let mut v0 = body(&[Get, Head], 200);
        v0[k] = v;
        assert!(validate(v0, &[Get, Head]).is_err());
    }
    for (k, value) in [
        ("accessKeyId", "A".repeat(32)),
        ("secretAccessKey", "z".repeat(64)),
        ("sessionToken", "A".repeat(14) + "B="),
        ("sessionToken", "a".repeat(8196)),
        ("expiresAt", "2026-01-01T00:00:00+00:00".into()),
    ] {
        let mut b = body(&[Get], 100);
        b["credentials"][k] = json!(value);
        assert!(validate(b, &[Get]).is_err());
    }
}
#[test]
fn intent_specific_expiry() {
    for (op, ttl) in [(Get, 900), (Put, 300)] {
        assert!(validate(body(&[op], ttl), &[op]).is_ok());
        for bad in [ttl + 1, 60, 0, -1] {
            assert!(validate(body(&[op], bad), &[op]).is_err());
        }
    }
}

#[test]
fn sign_out_invalidates_issued_credentials() {
    let mut g = validate(body(&[Get], 180), &[Get]).unwrap();
    let session = std::sync::Arc::new(());
    g.session = std::sync::Arc::downgrade(&session);
    assert!(g.with_credentials(&binding(), Get, |_| ()).is_ok());
    drop(session);
    assert!(g.with_credentials(&binding(), Get, |_| panic!()).is_err());
}
