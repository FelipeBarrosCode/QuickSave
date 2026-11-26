// SPDX-License-Identifier: GPL-3.0-only
use super::{authorize_scope, create_missing_root, ProviderRootCreationFailure as Creation};
use crate::{
    provider_probe::probe_repository, ProviderProbeClass as Class, ProviderProbeFailure as Probe,
};
use noland_crypto::MasterKey;
use noland_state_core::{Result as StorageResult, StateError};
use noland_storage::LocalStorage;
use quicksave_state::{MemoryVault, WorkspaceStore};
use serde_json::json;
use std::{
    future::{ready, Future},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
};

#[test]
fn drive_folder_scope_requires_named_writable_workspace_drive() {
    let temp = tempfile::tempdir().unwrap();
    let store = WorkspaceStore::open_with_vault(
        &temp.path().canonicalize().unwrap().join("state"),
        Arc::new(MemoryVault::default()),
    )
    .unwrap();
    let result = store
        .connect_oauth(&json!({
            "kind":"google_drive","name":"Fixture","prefix":"synthetic/nested folder",
            "fields":{"client_id":"synthetic-client"},
            "credentials":{"type":"o_auth2","value":{"access_token":"synthetic-access",
                "refresh_token":"synthetic-refresh","expires_at":2_000_000_000}},
        }))
        .unwrap();
    let provider = result["providers"][0]["id"].as_str().unwrap();
    let mut access = store
        .provider_access(provider, "synthetic-creation")
        .unwrap();
    assert!(authorize_scope(Some(&store), &access, &|| Ok(())).is_ok());
    let reject = |workspace: Option<&WorkspaceStore>, access: &quicksave_state::ProviderAccess| {
        assert_eq!(
            authorize_scope(workspace, access, &|| Ok(()))
                .unwrap_err()
                .downcast_ref(),
            Some(&Creation::InvalidScope),
        );
    };
    reject(None, &access);
    access.read_only = true;
    reject(Some(&store), &access);
    access.read_only = false;
    let root = access.session["root"].clone();
    for invalid in ["", "/", " / / "] {
        access.session["root"] = json!(invalid);
        reject(Some(&store), &access);
    }
    access.session["root"] = root;
    access.session["provider"] = json!("microsoft_onedrive");
    reject(Some(&store), &access);
    access.session["provider"] = json!("google_drive");
    let private = "synthetic-private-guard-cause";
    let denied = authorize_scope(Some(&store), &access, &|| anyhow::bail!(private)).unwrap_err();
    assert_eq!(denied.downcast_ref(), Some(&Creation::AuthorityChanged));
    assert!(!format!("{denied:#}").contains(private));
    store.disconnect_provider(provider).unwrap();
    reject(Some(&store), &access);
}

#[tokio::test]
async fn drive_folder_never_writes_when_absence_is_not_authoritative() {
    for failure in [
        Probe::RootListing(Class::Authentication),
        Probe::RootListing(Class::Retryable),
        Probe::RootListing(Class::Unknown),
        Probe::CatalogHead(Class::NotFound),
        Probe::NamespaceInventory(Class::NotFound),
        Probe::TransportFinalization,
    ] {
        let err = create_missing_root(&|| Ok(()), || ready(Err(failure)), forbidden_mkdir)
            .await
            .unwrap_err();
        assert_eq!(err.downcast_ref(), Some(&failure));
    }
}

#[tokio::test]
async fn drive_folder_verifies_an_existing_empty_root_without_writes() {
    let temp = tempfile::tempdir().unwrap();
    let storage = LocalStorage::new(temp.path());
    let master = MasterKey::from_bytes([7; 32]);
    let report = create_missing_root(
        &|| Ok(()),
        || probe_repository(&storage, &master, "fixture"),
        forbidden_mkdir,
    )
    .await
    .unwrap();
    assert_eq!(report["providerId"], "fixture");
    assert_eq!(report["canList"], true);
    assert_eq!(report["repositoryAccessible"], true);
    assert_eq!(report["repositoryEmpty"], true);
    assert_eq!(report["canRead"], false);
    assert_eq!(report["keyVerified"], false);
    assert!(report["error"].is_null());
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn drive_folder_returns_the_existing_authenticated_report_unchanged() {
    let report = json!({
        "providerId": "fixture",
        "canList": true,
        "canRead": true,
        "repositoryAccessible": true,
        "repositoryEmpty": false,
        "keyVerified": true,
        "observedAt": "2026-01-01T00:00:00Z",
        "evidence": "authenticated_live_catalog",
        "error": null,
    });
    let probes = AtomicUsize::new(0);
    let result = create_missing_root(
        &|| Ok(()),
        || {
            assert_eq!(probes.fetch_add(1, Ordering::SeqCst), 0);
            ready(Ok(report.clone()))
        },
        forbidden_mkdir,
    )
    .await
    .unwrap();
    assert_eq!(result, report);
}

#[tokio::test]
async fn drive_folder_rejects_existing_nonempty_unverified_repositories_without_writes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let storage = LocalStorage::new(root);
    let master = MasterKey::from_bytes([7; 32]);
    std::fs::create_dir(root.join("packs")).unwrap();
    std::fs::write(root.join("packs/unexpected"), b"synthetic").unwrap();
    for failure in [Probe::MissingCatalogHead, Probe::CatalogVerification] {
        if failure == Probe::CatalogVerification {
            std::fs::create_dir(root.join("catalog")).unwrap();
            std::fs::write(
                root.join(noland_state_core::catalog_latest_key()),
                b"invalid catalog pointer",
            )
            .unwrap();
        }
        let err = create_missing_root(
            &|| Ok(()),
            || probe_repository(&storage, &master, "fixture"),
            forbidden_mkdir,
        )
        .await
        .unwrap_err();
        assert_eq!(err.downcast_ref(), Some(&failure));
    }
}

fn forbidden_mkdir() -> impl Future<Output = StorageResult<()>> {
    async { panic!("probe does not authorize mkdir") }
}

#[tokio::test]
async fn drive_folder_mkdir_is_fenced_and_returns_only_fully_verified_repository_evidence() {
    for unexpected_object in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("configured folder");
        let storage = LocalStorage::new(&root);
        let master = MasterKey::from_bytes([8; 32]);
        let writes = AtomicUsize::new(0);
        let result = create_missing_root(
            &|| Ok(()),
            || async {
                if writes.load(Ordering::SeqCst) == 0 {
                    return Err(Probe::RootListing(Class::NotFound));
                }
                probe_repository(&storage, &master, "fixture").await
            },
            || async {
                assert_eq!(writes.fetch_add(1, Ordering::SeqCst), 0);
                std::fs::create_dir(&root)?;
                // Simulate a concurrent repository writer. An accessible listing
                // alone cannot authenticate a repository with missing LATEST.
                if unexpected_object {
                    std::fs::create_dir(root.join("packs"))?;
                    std::fs::write(root.join("packs/unexpected"), b"synthetic")?;
                }
                Ok(())
            },
        )
        .await;
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        if unexpected_object {
            assert_eq!(
                result.unwrap_err().downcast_ref(),
                Some(&Probe::MissingCatalogHead)
            );
        } else {
            let report = result.unwrap();
            assert_eq!(report["providerId"], "fixture");
            assert_eq!(report["repositoryEmpty"], true);
            assert_eq!(report["keyVerified"], false);
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        }
    }
}

#[tokio::test]
async fn drive_folder_rechecks_revocation_and_withholds_failed_mkdir_details() {
    let allowed = AtomicBool::new(true);
    let check = || {
        anyhow::ensure!(allowed.load(Ordering::SeqCst), "private guard detail");
        Ok(())
    };
    let missing = || ready(Err(Probe::RootListing(Class::NotFound)));
    let err = create_missing_root(
        &check,
        || {
            allowed.store(false, Ordering::SeqCst);
            missing()
        },
        forbidden_mkdir,
    )
    .await
    .unwrap_err();
    assert_eq!(err.downcast_ref(), Some(&Creation::AuthorityChanged));

    allowed.store(true, Ordering::SeqCst);
    let probes = AtomicUsize::new(0);
    let probe = || {
        assert_eq!(probes.fetch_add(1, Ordering::SeqCst), 0);
        missing()
    };
    let err = create_missing_root(&check, probe, || async {
        allowed.store(false, Ordering::SeqCst);
        Ok(())
    })
    .await
    .unwrap_err();
    assert_eq!(err.downcast_ref(), Some(&Creation::AuthorityChanged));

    let private = "synthetic-private-provider-error";
    let failure = create_missing_root(&|| Ok(()), missing, || {
        ready(Err(StateError::Storage(private.to_owned())))
    })
    .await
    .unwrap_err();
    assert_eq!(failure.downcast_ref(), Some(&Creation::Mkdir));
    assert!(!format!("{failure:#}").contains(private));
}
