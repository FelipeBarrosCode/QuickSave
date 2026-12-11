// SPDX-License-Identifier: GPL-3.0-only
use super::{authorize_scope, prepare_setup, ProviderRootCreationFailure as Creation};
use crate::{
    provider_probe::probe_repository, ProviderProbeClass as Class, ProviderProbeFailure as Probe,
};
use noland_crypto::MasterKey;
use noland_storage::{DestinationSetupError as Setup, LocalStorage, RemoteErrorClass as Remote};
use quicksave_state::{MemoryVault, WorkspaceStore};
use serde_json::json;
use std::{
    future::ready,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};

#[test]
fn destination_scope_requires_a_native_writable_matching_workspace_profile() {
    let temp = tempfile::tempdir().unwrap();
    let store = WorkspaceStore::open_with_vault(
        &temp.path().canonicalize().unwrap().join("state"),
        Arc::new(MemoryVault::default()),
    )
    .unwrap();
    let result = store
        .connect_oauth(&json!({
            "kind":"google_drive", "name":"Fixture", "prefix":"synthetic/nested folder",
            "fields":{"client_id":"synthetic-client"},
            "credentials":{"type":"o_auth2","value":{"access_token":"synthetic-access",
                "refresh_token":"synthetic-refresh","expires_at":2_000_000_000}},
        }))
        .unwrap();
    let id = result["providers"][0]["id"].as_str().unwrap();
    let mut access = store.provider_access(id, "synthetic-creation").unwrap();
    assert!(authorize_scope(Some(&store), &access, &|| Ok(())).is_ok());
    let rejection = |workspace: Option<&WorkspaceStore>,
                     access: &quicksave_state::ProviderAccess| {
        assert_eq!(
            authorize_scope(workspace, access, &|| Ok(()))
                .err()
                .unwrap()
                .downcast_ref(),
            Some(&Creation::InvalidScope)
        );
    };
    rejection(None, &access);
    access.read_only = true;
    rejection(Some(&store), &access);
    access.read_only = false;
    let root = access.session["root"].clone();
    for path in ["", "/", " / / "] {
        access.session["root"] = json!(path);
        rejection(Some(&store), &access);
    }
    access.session["root"] = root;
    access.session["provider"] = json!("microsoft_onedrive");
    rejection(Some(&store), &access);
    access.session["provider"] = json!("google_drive");
    let private = "synthetic-private-guard-cause";
    let denied = authorize_scope(Some(&store), &access, &|| anyhow::bail!(private))
        .err()
        .unwrap();
    assert_eq!(denied.downcast_ref(), Some(&Creation::AuthorityChanged));
    assert!(!format!("{denied:#}").contains(private));
    store.disconnect_provider(id).unwrap();
    rejection(Some(&store), &access);
}

#[tokio::test]
async fn destination_rejects_ambiguous_scope_and_missing_creation_settings_before_probe() {
    for (source, probe, creation) in [
        (
            Setup::Listing(Remote::Authentication),
            Some(Probe::RootListing(Class::Authentication)),
            None,
        ),
        (
            Setup::Listing(Remote::Retryable),
            Some(Probe::RootListing(Class::Retryable)),
            None,
        ),
        (
            Setup::Listing(Remote::Permanent),
            Some(Probe::RootListing(Class::Permanent)),
            None,
        ),
        (Setup::Unverified, Some(Probe::ReportedUnverified), None),
        (
            Setup::ProjectNumberRequired,
            None,
            Some(Creation::ProjectNumberRequired),
        ),
        (Setup::RegionRequired, None, Some(Creation::RegionRequired)),
        (Setup::Mkdir, None, Some(Creation::Mkdir)),
    ] {
        let failure = prepare_setup(
            &|| Ok(()),
            || ready(Err(source)),
            || async { panic!("unverified destination") },
            || async { panic!("unverified destination") },
        )
        .await
        .unwrap_err();
        assert_eq!(failure.downcast_ref(), probe.as_ref());
        assert_eq!(failure.downcast_ref(), creation.as_ref());
    }
}

#[tokio::test]
async fn destination_keeps_existing_authenticated_evidence_and_does_not_run_empty_setup() {
    let report = json!({
        "providerId":"fixture", "canList":true, "canRead":true, "repositoryAccessible":true,
        "repositoryEmpty":false, "keyVerified":true, "observedAt":"2026-01-01T00:00:00Z",
        "evidence":"authenticated_live_catalog", "error":null,
    });
    let observed = prepare_setup(
        &|| Ok(()),
        || ready(Ok(())),
        || ready(Ok(report.clone())),
        || async { panic!("cannot set up a nonempty authenticated repository") },
    )
    .await
    .unwrap();
    assert_eq!(observed, report);
    let mut unverified = report;
    unverified["keyVerified"] = json!(false);
    let failure = prepare_setup(
        &|| Ok(()),
        || ready(Ok(())),
        || ready(Ok(unverified.clone())),
        || async { panic!("cannot set up an unverified repository") },
    )
    .await
    .unwrap_err();
    assert_eq!(failure.downcast_ref(), Some(&Probe::ReportedUnverified));
}

#[tokio::test]
async fn destination_needs_fresh_repository_evidence_after_folder_setup() {
    for orphan in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let storage = LocalStorage::new(temp.path());
        let master = MasterKey::from_bytes([7; 32]);
        let probes = AtomicUsize::new(0);
        let report = prepare_setup(
            &|| Ok(()),
            || ready(Ok(())),
            || {
                probes.fetch_add(1, Ordering::SeqCst);
                probe_repository(&storage, &master, "fixture")
            },
            || async {
                for folder in ["catalog", "bundles", "packs", "checkpoints", "instances"] {
                    std::fs::create_dir(temp.path().join(folder)).unwrap();
                }
                if orphan {
                    std::fs::write(temp.path().join("packs/orphan"), b"keep").unwrap();
                }
                Ok(true)
            },
        )
        .await;
        assert_eq!(probes.load(Ordering::SeqCst), 2);
        if orphan {
            assert_eq!(
                report.unwrap_err().downcast_ref(),
                Some(&Probe::MissingCatalogHead)
            );
        } else {
            let report = report.unwrap();
            assert_eq!(report["providerId"], "fixture");
            assert_eq!(report["repositoryEmpty"], true);
            assert_eq!(report["canRead"], false);
            assert_eq!(report["keyVerified"], false);
        }
    }
}

#[tokio::test]
async fn revocation_after_read_prevents_setup_and_withholds_guard_detail() {
    let permitted = AtomicBool::new(true);
    let report = json!({"canList":true,"canRead":false,"repositoryAccessible":true,
        "repositoryEmpty":true,"keyVerified":false,"error":null});
    let failure = prepare_setup(
        &|| {
            anyhow::ensure!(permitted.load(Ordering::SeqCst), "private guard detail");
            Ok(())
        },
        || ready(Ok(())),
        || {
            permitted.store(false, Ordering::SeqCst);
            ready(Ok(report.clone()))
        },
        || async { panic!("setup approval revoked") },
    )
    .await
    .unwrap_err();
    assert_eq!(failure.downcast_ref(), Some(&Creation::AuthorityChanged));
    assert!(!format!("{failure:#}").contains("private guard detail"));
}
