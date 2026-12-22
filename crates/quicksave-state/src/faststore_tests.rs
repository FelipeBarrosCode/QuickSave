// SPDX-License-Identifier: GPL-3.0-only
//! Isolated workspace and MemoryVault only; all FastStore grants are synthetic.

use super::*;
use crate::faststore::Authorization;
use quicksave_faststore::{Binding, Capabilities};

fn binding(account: &str) -> Binding {
    Binding {
        account_id: account.into(),
        device_id: "synthetic-device".into(),
        bucket: "managed-bucket".into(),
        bucket_id: "opaque-id".into(),
        generation: 2,
        configuration_version: 3,
        capabilities: Capabilities {
            multipart: true,
            range_get: true,
            cleanup: false,
            conditional_writes: false,
        },
        endpoint: format!("https://{}.r2.cloudflarestorage.com", "a".repeat(32)),
    }
}

fn grant() -> Authorization {
    Authorization {
        key: Zeroizing::new([0xbc; 32]),
        access: None,
    }
}

fn token_source(store: &WorkspaceStore) -> Result<Value> {
    let (_temp, vault, original) = fixture();
    vault.seed(
        QUICKSAVE_VAULT_SERVICE,
        REPOSITORY_KEY_ACCOUNT,
        &"bc".repeat(32),
    )?;
    connected(&original);
    let pass = "synthetic recovery passphrase";
    let (token, _) =
        original.export_connection_token(&original.connection_transfer_scope()?, pass)?;
    assert_eq!(
        store.import_connection_token(&store.connection_transfer_scope()?, &token, pass)?,
        1
    );
    let imported = store.document()?.providers.pop().unwrap();
    assert_eq!(imported.origin, "token");
    store.provider_record(&imported.id)
}

fn probe(id: &str) -> Value {
    json!({"providerId":id, "canList":true, "canRead":true, "repositoryAccessible":true,
        "repositoryEmpty":false, "keyVerified":true, "evidence":"authenticated_live_catalog", "error":null})
}

fn prepare(
    store: &WorkspaceStore,
    profile: &Value,
    source: &Value,
) -> Result<(ProviderAccess, FastStoreKeyCandidate)> {
    store.prepare_faststore_key_inner(profile, source, "probe", |_, read, expected| {
        assert!(read && store.inner.operation.try_lock().is_ok());
        Ok(Authorization {
            key: Zeroizing::new(*expected.unwrap()),
            access: None,
        })
    })
}

#[test]
fn recovery_binds_read_only_revokes_autosave_and_round_trips() -> Result<()> {
    let (temp, vault, store) = fixture();
    let mut account = binding("recovery");
    let id = store.connect_faststore(&account)?;
    let health = probe(&id);
    store.record_provider_health(&id, &health)?;
    tracked(&store, &id);
    assert!(store.set_autosave("software-1", &id, true).is_err());
    let profile = store.provider_record(&id)?;
    assert!(vault
        .read(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT)?
        .is_none());
    let source = token_source(&store)?;
    let (access, candidate) = prepare(&store, &profile, &source)?;
    assert!(access.read_only && access.repository_key == [0xbc; 32]);
    assert_eq!(access.session["native_faststore_read_only"], true);
    assert_eq!(store.provider_record(&id)?, profile);
    assert!(!store.verify_autosave_grant("software-1", &id)?);
    store.commit_faststore_key(candidate, &health)?;
    assert!(!store.verify_autosave_grant("software-1", &id)?);
    assert!(!store.document()?.software[0].autosave);
    assert_eq!(store.provider_record(&id)?["authorityRevision"], 1);
    assert!(vault
        .read(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT)?
        .is_none());
    assert!(prepare(&store, &store.provider_record(&id)?, &source).is_err());
    let stale = store.provider_record(&id)?;
    store.migrate_to_encrypted_state()?;
    account.device_id = "replacement".into();
    store.connect_faststore(&account)?;
    assert!(store
        .grant_provider_write_for_profile(&id, &store.provider_record(&id)?)
        .is_err());
    store.record_provider_health(&id, &health)?;
    assert!(!store.provider_writable(&id)?);
    for read in [false, true] {
        let access = store.provider_access_inner(&id, "renew", None, read, |_, intent, _| {
            assert!(intent);
            Ok(grant())
        })?;
        assert!(access.read_only && access.repository_key == [0xbc; 32]);
        assert_eq!(access.session["native_faststore_read_only"], true);
    }
    let approved = store.provider_record(&id)?;
    assert!(store.grant_provider_writes(&id).is_err());
    assert!(store.grant_provider_write_for_profile(&id, &stale).is_err());
    assert_eq!(store.provider_record(&id)?, approved);
    store.grant_provider_write_for_profile(&id, &approved)?;
    assert!(store
        .grant_provider_write_for_profile(&id, &store.provider_record(&id)?)
        .is_err());
    assert!(store.provider_writable(&id)?);
    store.provider_access_inner(&id, "write", None, false, |_, read, _| {
        assert!(!read);
        Ok(grant())
    })?;
    store.disconnect_provider(&id)?;
    let path = temp.path().join("export.key");
    store.export_recovery_key(&NativeRecoveryExport {
        provider_id: Some(id.clone()),
        destination: path.clone(),
        parent_identity: quicksave_platform::SafeRoot::open(temp.path())?.identity()?,
    })?;
    store.connect_faststore(&account)?;
    assert_eq!(store.provider_record(&id)?["readOnly"], true);
    store.disconnect_provider(&id)?;
    let other = store.connect_faststore(&binding("other"))?;
    let target = store.provider_record(&other)?;
    assert!(fs::read(&path)? == [0xbc; 32]);
    let (access, candidate) = prepare(&store, &target, &source)?;
    assert!(access.repository_key == [0xbc; 32]);
    let mut report = probe(&other);
    report["evidence"] = json!("authenticated_committed_bundle_recovery");
    store.commit_faststore_key(candidate, &report)?;
    assert_eq!(store.provider_record(&other)?["readOnly"], true);
    Ok(())
}

#[test]
fn recovery_rejects_bad_evidence_stale_authority_and_occupied_key() -> Result<()> {
    let (_temp, vault, store) = fixture();
    let account = binding("reject");
    let id = store.connect_faststore(&account)?;
    let profile = store.provider_record(&id)?;
    let slot = format!("repository.import.{id}");
    let source = token_source(&store)?;
    for (field, value) in [
        ("providerId", json!("other")),
        ("repositoryEmpty", json!(true)),
        ("repositoryEmpty", Value::Null),
        ("keyVerified", json!(false)),
        ("error", json!("failed")),
        ("evidence", json!("connection_verified")),
        ("evidence", Value::Null),
    ] {
        let (_, candidate) = prepare(&store, &profile, &source)?;
        let mut report = probe(&id);
        report[field] = value;
        assert!(store.commit_faststore_key(candidate, &report).is_err());
    }
    let (_, stale) = prepare(&store, &profile, &source)?;
    store.connect_faststore(&account)?;
    assert!(store.commit_faststore_key(stale, &probe(&id)).is_err());
    assert!(prepare(&store, &profile, &source).is_err());
    let profile = store.provider_record(&id)?;
    let (_, changed) = prepare(&store, &profile, &source)?;
    let record = store.document()?.providers[0].clone();
    let mut secret = store.read_secret(&record)?;
    secret.faststore.as_mut().unwrap().device_id = "different".into();
    vault.seed(
        QUICKSAVE_VAULT_SERVICE,
        &record.credential_ref,
        &serde_json::to_string(&secret)?,
    )?;
    assert!(store.commit_faststore_key(changed, &probe(&id)).is_err());
    assert!(vault.read(QUICKSAVE_VAULT_SERVICE, &slot)?.is_none());
    let (_, occupied) = prepare(&store, &profile, &source)?;
    vault.seed(QUICKSAVE_VAULT_SERVICE, &slot, &"ab".repeat(32))?;
    assert!(store.commit_faststore_key(occupied, &probe(&id)).is_err());
    assert!(
        vault
            .read(QUICKSAVE_VAULT_SERVICE, &slot)?
            .unwrap()
            .as_str()
            == "ab".repeat(32)
    );
    assert_eq!(store.provider_record(&id)?, profile);
    Ok(())
}

#[test]
fn recovery_requires_exact_saved_import_and_rechecks_it() -> Result<()> {
    let (_temp, vault, store) = fixture();
    assert_eq!(import_one(&store, b2_connection()), 1);
    simulate_legacy_token_import(&store);
    store.transaction(|document| {
        let saved = &mut document.providers[0];
        saved.origin = "noland".into();
        saved.source_profile_id = Some("source-profile".into());
        Ok(())
    })?;
    let imported = store.document()?.providers[0].id.clone();
    let legacy = store.provider_record(&imported)?;
    assert_eq!(import_one(&store, b2_connection()), 0);
    assert_eq!(store.provider_record(&imported)?, legacy);
    let access = store.provider_access(&imported, "legacy-read")?;
    assert!(access.read_only);
    assert_eq!(access.repository_key, [0xcc; 32]);
    let source = token_source(&store)?;
    let ordinary = store.provider_record(&connected(&store))?;
    let id = store.connect_faststore(&binding("import"))?;
    let profile = store.provider_record(&id)?;
    let mut altered = source.clone();
    altered["name"] = json!("other");
    let mut forged = legacy.clone();
    forged["origin"] = json!("token");
    let reject = |invalid: &Value| {
        assert!(store
            .prepare_faststore_key_inner(&profile, invalid, "probe", |_, _, _| {
                panic!("invalid source reached authorization")
            })
            .is_err());
    };
    for invalid in [
        &ordinary,
        &legacy,
        &forged,
        &altered,
        &profile,
        &Value::Null,
    ] {
        reject(invalid);
    }
    let slot = format!("repository.import.{}", required_str(&source, "id")?);
    assert!(store
        .prepare_faststore_key_inner(&profile, &source, "probe", |_, _, _| {
            vault.seed(QUICKSAVE_VAULT_SERVICE, &slot, &"cd".repeat(32))?;
            Ok(grant())
        })
        .is_err());
    let (access, candidate) = prepare(&store, &profile, &source)?;
    assert!(access.repository_key == [0xcd; 32]);
    store.disconnect_provider(required_str(&source, "id")?)?;
    reject(&source);
    reject(&store.provider_record(required_str(&source, "id")?)?);
    assert!(store.commit_faststore_key(candidate, &probe(&id)).is_err());
    Ok(())
}

#[test]
fn recovery_copies_token_key_without_aliasing_import() -> Result<()> {
    let (_temp, vault, store) = fixture();
    let source = token_source(&store)?;
    let imported = store.document()?.providers[0].clone();
    let id = store.connect_faststore(&binding("token"))?;
    let target = store.provider_record(&id)?;
    let (access, candidate) = prepare(&store, &target, &source)?;
    assert!(access.repository_key == [0xbc; 32]);
    store.commit_faststore_key(candidate, &probe(&id))?;
    assert_eq!(store.provider_record(&imported.id)?, source);
    vault.delete(QUICKSAVE_VAULT_SERVICE, &imported.repository_key_ref)?;
    let fresh = store.provider_access_inner(&id, "renew", None, false, |_, read, _| {
        assert!(read);
        Ok(grant())
    })?;
    assert!(fresh.repository_key == [0xbc; 32]);
    Ok(())
}

#[test]
fn encrypted_workspace_recovers_from_saved_token_after_restart() -> Result<()> {
    let (temp, vault, store) = fixture();
    let id = store.connect_faststore(&binding("encrypted"))?;
    let source = token_source(&store)?;
    store.migrate_to_encrypted_state()?;
    drop(store);
    let store =
        WorkspaceStore::open_with_vault(&temp.path().join("workspace"), Arc::new(vault.clone()))?;
    let profile = store.provider_record(&id)?;
    let (access, candidate) = prepare(&store, &profile, &source)?;
    assert!(access.repository_key == [0xbc; 32]);
    store.commit_faststore_key(candidate, &probe(&id))?;
    let approved = store.provider_record(&id)?;
    store.grant_provider_write_for_profile(&id, &approved)?;
    assert!(store.provider_writable(&id)?);
    Ok(())
}

#[test]
fn faststore_grant_requires_separate_present_key_and_exact_profile() -> Result<()> {
    let (_temp, vault, store) = fixture();
    let id = store.connect_faststore(&binding("checked"))?;
    store.record_provider_health(&id, &probe(&id))?;
    let profile = store.provider_record(&id)?;
    assert!(store
        .grant_provider_write_for_profile(&id, &profile)
        .is_err());
    let source = token_source(&store)?;
    let (_, candidate) = prepare(&store, &profile, &source)?;
    store.commit_faststore_key(candidate, &probe(&id))?;
    let approved = store.provider_record(&id)?;
    let mut altered = approved.clone();
    altered["name"] = json!("changed");
    assert!(store
        .grant_provider_write_for_profile(&id, &altered)
        .is_err());
    vault.delete(QUICKSAVE_VAULT_SERVICE, &format!("repository.import.{id}"))?;
    assert!(store
        .grant_provider_write_for_profile(&id, &approved)
        .is_err());
    assert_eq!(store.provider_record(&id)?, approved);
    Ok(())
}

#[test]
fn native_only_binding_survives_restart_without_setup_or_export() -> Result<()> {
    let (temp, vault, store) = fixture();
    let other = connected(&store);
    let local = store.provider_read_access(&other, "ordinary")?;
    assert_eq!(
        local.session,
        store.provider_access(&other, "ordinary")?.session
    );
    assert!(local.session.get("native_faststore_read_only").is_none());
    let expected = binding("synthetic-user");
    let id = store.connect_faststore(&expected)?;
    assert_eq!(id, expected.profile_id());
    assert_eq!(store.document()?.providers[0].id, other);
    let profile = store.provider_record(&id)?;
    assert_eq!(profile["status"], "connecting");
    assert_eq!(profile["kind"], "faststore");
    assert!(!store.provider_writable(&id)?);
    assert!(ProviderSetup::from_saved_profile(&profile)?.is_none());
    assert!(store
        .provider_access_inner(&id, "setup", Some(&profile), false, |_, _, _| panic!(
            "requested setup grant"
        ))
        .is_err());
    store.record_provider_health(&id, &json!({"canList":false}))?;
    assert!(ProviderSetup::from_saved_profile(&store.provider_record(&id)?)?.is_none());
    let mut input = b2_input("not a static profile");
    input["kind"] = json!("faststore");
    assert!(ProviderSetup::from_connection(&input, false).is_err());
    assert!(store.connect_provider_id(&input).is_err());
    assert!(store
        .complete_provider_reauthorization(&id, 0, &input["credentials"])
        .is_err());
    assert_eq!(store.provider_types().as_array().unwrap().len(), 14);
    let scope = store.connection_transfer_scope()?;
    assert_eq!(scope["connectionCount"], 1);
    let (_, count) = store.export_connection_token(&scope, "synthetic passphrase")?;
    assert_eq!(count, 1);
    let state = fs::read_to_string(temp.path().join("workspace/state.json"))?;
    for private in [
        &expected.account_id,
        &expected.device_id,
        &expected.endpoint,
        &expected.bucket,
        &expected.bucket_id,
    ] {
        assert!(!state.contains(private.as_str()));
        assert!(!store.sanitized()?.to_string().contains(private.as_str()));
    }
    let record = store.document()?.providers[1].clone();
    let secret = store.read_secret(&record)?;
    assert_eq!(secret.faststore.as_ref(), Some(&expected));
    assert!(secret.credentials.is_null());
    assert!(secret.provider_fields.is_empty());
    store.migrate_to_encrypted_state()?;
    let restarted =
        WorkspaceStore::open_with_vault(&temp.path().join("workspace"), Arc::new(vault))?;
    let access =
        restarted.provider_access_inner(&id, "restart", None, true, |saved, read, _| {
            assert_eq!(saved, &expected);
            assert!(read);
            Ok(grant())
        })?;
    assert_eq!(access.repository_key, [0xbc; 32]);
    assert_ne!(local.repository_key, access.repository_key);
    restarted.disconnect_provider_with_result(&id)?;
    assert!(restarted.read_secret(&record).is_err());
    assert_eq!(restarted.connect_faststore(&expected)?, id);
    assert_eq!(restarted.document()?.providers[1].authority_revision, 1);
    assert!(
        restarted
            .provider_access_inner(&id, "again", None, false, |_, _, _| Ok(grant()))?
            .repository_key
            == [0xbc; 32]
    );
    Ok(())
}

#[test]
fn unbound_signin_never_authorizes_backup_or_serializes_a_session() -> Result<()> {
    let (temp, vault, store) = fixture();
    let expected = binding("synthetic-user");
    let id = store.connect_faststore(&expected)?;
    let state = temp.path().join("workspace/state.json");
    let before = fs::read(&state)?;
    for requested in [true, false] {
        let access = store.provider_access_inner(
            &id,
            "operation",
            None,
            requested,
            |actual, read, key| {
                assert!(store.inner.operation.try_lock().is_ok());
                assert_eq!(actual, &expected);
                assert!(read && key.is_none());
                Ok(grant())
            },
        )?;
        assert!(access.read_only);
        assert_eq!(
            access.session,
            json!({"native_faststore_read_only":true,"native_authority_revision":0,"operation_id":"operation"})
        );
        assert!(serde_json::from_value::<EphemeralRcloneSession>(access.session.clone()).is_err());
    }
    assert!(store
        .provider_access_inner(&id, "failed", None, true, |_, _, _| bail!("denied"))
        .is_err());
    assert_eq!(fs::read(state)?, before);
    assert!(vault
        .read(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT)?
        .is_none());
    Ok(())
}

#[test]
fn reconnect_reuses_identity_but_revokes_previous_authority() -> Result<()> {
    let (_temp, vault, store) = fixture();
    let mut first = binding("first-user");
    let second = binding("second-user");
    let id = store.connect_faststore(&first)?;
    let source = token_source(&store)?;
    let other = required_str(&source, "id")?.to_string();
    let health = probe(&id);
    let (_, candidate) = prepare(&store, &store.provider_record(&id)?, &source)?;
    store.commit_faststore_key(candidate, &health)?;
    store.grant_provider_write_for_profile(&id, &store.provider_record(&id)?)?;
    assert!(store.provider_writable(&id)?);
    tracked(&store, &id);
    store.set_autosave("software-1", &id, true)?;
    let scope = json!({"providerId":id,"operationId":"before"});
    let old_grant = store.issue_grant("native_upload", &scope)?;
    let before = store.provider_record(&id)?;
    let mut redirected = first.clone();
    redirected.endpoint = format!("https://{}.r2.cloudflarestorage.com", "b".repeat(32));
    assert!(store.connect_faststore(&redirected).is_err());
    assert!(store.connect_faststore(&second).is_err());
    assert!(store.verify_autosave_grant("software-1", &id)?);
    first.device_id = "new-device".into();
    assert_eq!(store.connect_faststore(&first)?, id);
    let doc = store.document()?;
    assert_eq!(doc.providers.len(), 2);
    assert_eq!(doc.providers[0].id, id);
    assert_eq!(doc.providers[1].id, other);
    assert_eq!(doc.providers[0].status, "connecting");
    assert_eq!(doc.providers[0].authority_revision, 2);
    assert!(doc.providers[0].read_only);
    assert_eq!(doc.software[0].provider_id.as_deref(), Some(id.as_str()));
    assert!(!doc.software[0].autosave && doc.software[0].autosave_grant.is_none());
    assert!(!store.verify_grant("native_upload", &scope, &old_grant)?);
    assert!(store
        .record_provider_health_for_profile(&id, &before, &health)
        .is_err());
    let access = store.provider_access_inner(&id, "new", None, false, |saved, _, _| {
        assert_eq!(saved, &first);
        Ok(grant())
    })?;
    assert_eq!(access.session["native_authority_revision"], 2);
    store.disconnect_provider_with_result(&id)?;
    assert!(vault
        .read(QUICKSAVE_VAULT_SERVICE, &format!("provider.{id}"))?
        .is_none());
    assert!(vault
        .read(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT)?
        .is_none());
    let next = store.connect_faststore(&second)?;
    assert_ne!(next, id);
    assert_eq!(store.provider_record(&id)?["status"], "disconnected");
    assert_eq!(
        store.document()?.software[0].provider_id.as_deref(),
        Some(id.as_str())
    );
    Ok(())
}

#[test]
fn invalid_or_substituted_bindings_cannot_authorize() -> Result<()> {
    let (_temp, vault, store) = fixture();
    let mut invalid = binding("synthetic-user");
    invalid.bucket_id.push_str("/other");
    assert!(store.connect_faststore(&invalid).is_err());
    assert!(store.document()?.providers.is_empty());
    assert!(vault
        .read(QUICKSAVE_VAULT_SERVICE, REPOSITORY_KEY_ACCOUNT)?
        .is_none());
    let id = store.connect_faststore(&binding("synthetic-user"))?;
    let record = store.document()?.providers[0].clone();
    let mut secret = store.read_secret(&record)?;
    for replacement in [Some(invalid), Some(binding("another-user")), None] {
        secret.faststore = replacement;
        vault.seed(
            QUICKSAVE_VAULT_SERVICE,
            &record.credential_ref,
            &serde_json::to_string(&secret)?,
        )?;
        assert!(store
            .provider_access_inner(&id, "invalid", None, true, |_, _, _| panic!(
                "requested a grant for an unbound profile"
            ))
            .is_err());
    }
    Ok(())
}

#[test]
fn enrollment_mismatch_and_missing_import_never_fall_back() -> Result<()> {
    let (_temp, vault, store) = fixture();
    let account = binding("synthetic-user");
    let id = store.connect_faststore(&account)?;
    let profile = store.provider_record(&id)?;
    let source = token_source(&store)?;
    assert!(store
        .prepare_faststore_key_inner(&profile, &source, "probe", |_, _, _| Ok(Authorization {
            key: Zeroizing::new([0x11; 32]),
            access: None
        }))
        .is_err());
    let (_, candidate) = prepare(&store, &profile, &source)?;
    store.commit_faststore_key(candidate, &probe(&id))?;
    store.grant_provider_write_for_profile(&id, &store.provider_record(&id)?)?;
    vault.delete(QUICKSAVE_VAULT_SERVICE, &format!("repository.import.{id}"))?;
    assert!(!store.provider_writable(&id)?);
    assert!(store
        .provider_access_inner(&id, "missing", None, false, |_, _, _| panic!())
        .is_err());
    assert!(store.connect_faststore(&account).is_err());
    Ok(())
}
#[test]
fn in_flight_grants_cannot_cross_authority_changes() -> Result<()> {
    for change in ["disconnect", "reconnect", "device", "key"] {
        let (_temp, vault, store) = fixture();
        let expected = binding("synthetic-user");
        let id = store.connect_faststore(&expected)?;
        let source = token_source(&store)?;
        let (_, candidate) = prepare(&store, &store.provider_record(&id)?, &source)?;
        store.commit_faststore_key(candidate, &probe(&id))?;
        let mut called = false;
        let result = store.provider_access_inner(&id, "racing", None, true, |_, _, _| {
            assert!(store.inner.operation.try_lock().is_ok());
            called = true;
            match change {
                "disconnect" => store.disconnect_provider(&id)?,
                "reconnect" => assert_eq!(store.connect_faststore(&expected)?, id),
                "device" => {
                    let record = store.document()?.providers[0].clone();
                    let mut secret = store.read_secret(&record)?;
                    secret.faststore.as_mut().unwrap().device_id = "another-device".into();
                    vault.seed(
                        QUICKSAVE_VAULT_SERVICE,
                        &record.credential_ref,
                        &serde_json::to_string(&secret)?,
                    )?;
                }
                "key" => vault.seed(
                    QUICKSAVE_VAULT_SERVICE,
                    &format!("repository.import.{id}"),
                    &"12".repeat(32),
                )?,
                _ => unreachable!(),
            }
            Ok(grant())
        });
        assert!(called && result.is_err(), "accepted {change} during grant");
    }
    Ok(())
}

#[test]
fn backup_cannot_substitute_cleanup_or_conditionals_for_claim_authority() {
    let mut account = binding("no-admission");
    for conditional in [false, true] {
        account.capabilities.conditional_writes = conditional;
        account.capabilities.cleanup = true;
        let error = faststore::authorize(&account, false, Some(&[0xbc; 32]))
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "Managed repository admission is unavailable"
        );
    }
}

#[test]
fn enrollment_binding_requires_current_read_only_managed_profile() -> Result<()> {
    let (_temp, _vault, store) = fixture();
    let binding = binding("enrollment");
    let id = store.connect_faststore(&binding)?;
    let profile = store.provider_record(&id)?;
    assert_eq!(store.faststore_enrollment_binding(&profile)?, binding);
    store.connect_faststore(&binding)?;
    assert!(store.faststore_enrollment_binding(&profile).is_err());
    let current = store.provider_record(&id)?;
    let source = token_source(&store)?;
    let (_, candidate) = prepare(&store, &current, &source)?;
    store.commit_faststore_key(candidate, &probe(&id))?;
    assert!(store
        .faststore_enrollment_binding(&store.provider_record(&id)?)
        .is_err());
    Ok(())
}

#[test]
fn renewal_requires_unchanged_protected_profile_and_import() -> Result<()> {
    let (_tmp, _vault, store) = fixture();
    let binding = binding("read-renewal");
    let id = store.connect_faststore(&binding)?;
    let key = [0xbc; 32];
    store.validate_faststore_read(&binding, 0, true, &key)?;
    let mut changed = binding.clone();
    changed.device_id.push('x');
    assert!(store
        .validate_faststore_read(&changed, 0, true, &key)
        .is_err());
    changed = binding.clone();
    changed.capabilities.range_get = false;
    assert!(store
        .validate_faststore_read(&changed, 0, true, &key)
        .is_err());
    let source = token_source(&store)?;
    let (_, candidate) = prepare(&store, &store.provider_record(&id)?, &source)?;
    store.commit_faststore_key(candidate, &probe(&id))?;
    assert!(store
        .validate_faststore_read(&binding, 0, true, &key)
        .is_err());
    assert!(store
        .validate_faststore_read(&binding, 1, false, &key)
        .is_err());
    assert!(store
        .validate_faststore_read(&binding, 1, true, &[0; 32])
        .is_err());
    store.validate_faststore_read(&binding, 1, true, &key)?;
    store.migrate_to_encrypted_state()?;
    store.validate_faststore_read(&binding, 1, true, &key)?;
    Ok(())
}
