// SPDX-License-Identifier: GPL-3.0-only
//! Only isolated filesystem state and an injected synthetic vault.
use super::*;
use quicksave_state::MemoryVault;
use std::time::Duration;

fn save_policy_with_unavailable_discovery_base(
    store: &WorkspaceStore,
    home: &Path,
    data: &Path,
) -> Result<()> {
    let base = home.join("Applications");
    std::fs::create_dir(&base)?;
    let identity = quicksave_platform::SafeRoot::open(&base)?.identity()?;
    crate::enrollment::enrollment_policy(
        store,
        &json!({
            "replacePolicy":true,"roles":["installation"],
            "nativeScope":{"baseDirectories":[base],"installationDirectories":[base],"excludedPaths":[data]},
            "_approvedPaths":[{"path":base,"kind":"directory","identity":identity}]
        }),
    )?;
    // A signed policy remains available for verification. Anything that tries
    // to open its discovery scope fails at the missing native base.
    std::fs::remove_dir(&base)?;
    Ok(())
}

async fn settled_tracking(service: &WorkspaceService) -> Result<Value> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let status = service.query("app_tracking", json!({})).await?;
            if status["scanning"] == false && !service.shutdown_blocked() {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?
}

#[tokio::test]
async fn inspection_rejects_cloud_connections_before_approval_or_queueing() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let home = temporary.path().join("home");
    let data = temporary.path().join("data");
    std::fs::create_dir(&home)?;
    let service = WorkspaceService::open_isolated(&data, &home).await?;
    let before = service.query("dashboard", json!({})).await?;
    assert_eq!(before["cloudConnectionsDisabled"], true);
    let synthetic = json!({"kind":"s3","name":"Synthetic provider"});
    for (action, input) in [
        ("connect_provider", synthetic.clone()),
        ("connect_oauth", synthetic),
        (
            "connect_oauth",
            json!({"kind":"faststore","name":"FastStore (staging)"}),
        ),
        (
            "use_faststore_key",
            json!({"providerId":"fast-1","sourceProviderId":"provider-1"}),
        ),
    ] {
        let approval = service.approval_scope(action, &input).await.unwrap_err();
        assert!(approval.is::<crate::IsolatedProviderConnection>());
        let execution = service.execute_authorized(action, input).await.unwrap_err();
        assert!(execution.is::<crate::IsolatedProviderConnection>());
    }
    let after = service.query("dashboard", json!({})).await?;
    assert_eq!(after["providers"], json!([]));
    assert_eq!(after["activity"], before["activity"]);
    service.shutdown().await
}

#[tokio::test]
async fn startup_with_approved_policy_automatically_attempts_reconciliation_once() -> Result<()> {
    let temporary = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let home = temporary.path().join("home");
    let data = temporary.path().join("data");
    std::fs::create_dir(&home)?;
    let vault = Arc::new(MemoryVault::default());
    let store = WorkspaceStore::open_with_vault(&data, vault.clone())?;
    save_policy_with_unavailable_discovery_base(&store, &home, &data)?;
    drop(store);

    let service = WorkspaceService::open_isolated_with_vault(&data, &home, vault).await?;
    let status = settled_tracking(&service).await?;
    // The missing approved base must be noticed automatically, without a
    // renderer action. Failure remains terminal rather than looping on polls.
    assert_eq!(status["state"], "error", "{status}");
    assert_eq!(status["phase"], "authorizing_policy");
    assert_eq!(status["refreshRecommended"], false);
    assert_eq!(
        service.query("software", json!({})).await?["software"],
        json!([])
    );
    assert_eq!(service.query("app_tracking", json!({})).await?, status);

    // A later explicit retry still uses the same native approval boundary.
    let approval = service
        .approval_scope("refresh_app_tracking", &json!({}))
        .await?;
    service
        .execute_authorized(
            "refresh_app_tracking",
            json!({
                "_scopeFingerprint": approval["scopeFingerprint"],
            }),
        )
        .await?;
    let failure = settled_tracking(&service).await?;
    assert_eq!(failure["state"], "error", "{failure}");
    assert_eq!(failure["phase"], "authorizing_policy");
    assert_eq!(failure["refreshRecommended"], false);
    service.shutdown().await
}

#[tokio::test]
async fn approved_folder_keeps_its_saved_index_until_an_explicit_selected_scan() -> Result<()> {
    let temporary = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
    let home = temporary.path().join("home");
    let data = temporary.path().join("data");
    let folder = home.join("Selected folder");
    std::fs::create_dir_all(folder.join("nested"))?;
    std::fs::write(folder.join("nested/initial.txt"), b"initial")?;
    std::fs::write(home.join("outside.txt"), b"not in scope")?;
    let vault = Arc::new(MemoryVault::default());
    let service = WorkspaceService::open_isolated_with_vault(&data, &home, vault.clone())
        .await
        .context("open the isolated folder-tracking fixture")?;
    let mut request = json!({"roots":[{"path":folder}]});
    assert!(service
        .execute_authorized("add_folder", request.clone())
        .await
        .is_err());
    request["_approvedPaths"] = json!([{"path":folder,"kind":"directory",
        "identity":quicksave_platform::SafeRoot::open(&folder)?.identity()?}]);
    let created = service.execute_authorized("add_folder", request).await?;
    let row = &created["software"][0];
    let software = dto::id(row, "id")?;
    assert_eq!(row["attribution"], "unassigned");
    assert_eq!(row["tracked"], true);
    assert_eq!(row["autosave"], false);
    assert_eq!(row["fullScopeCaptureBlocked"], false);
    assert_eq!(
        service.query("app_tracking", json!({})).await?["refreshRecommended"],
        false
    );
    let read = || service.query("software_files", json!({"softwareId":software}));
    let initial = read().await?;
    assert!(initial["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|file| file["path"] == "nested/initial.txt"));
    assert!(!initial.to_string().contains("outside.txt"));
    std::fs::write(folder.join("nested/later.txt"), b"created after approval")?;
    assert_eq!(read().await?["files"], initial["files"]);
    assert!(service.query("activity", json!({})).await?["activity"]
        .as_array()
        .unwrap()
        .is_empty());
    service.shutdown().await?;
    drop(service);
    std::fs::write(folder.join("nested/offline.txt"), b"created while closed")?;
    {
        let store = WorkspaceStore::open_with_vault(&data, vault.clone())?;
        save_policy_with_unavailable_discovery_base(&store, &home, &data)?;
    }
    let restarted = WorkspaceService::open_isolated_with_vault(&data, &home, vault)
        .await
        .context("reopen the isolated folder-tracking fixture after releasing its owner")?;
    let status = settled_tracking(&restarted).await?;
    // Startup tries the approved application policy automatically, and reports
    // its unavailable base without discarding the independent manual index.
    assert_eq!(status["state"], "error", "{status}");
    assert_eq!(status["phase"], "authorizing_policy");
    assert_eq!(status["refreshRecommended"], false);
    let after = restarted.query("software", json!({})).await?;
    assert_eq!(after["software"][0]["id"], software);
    assert_eq!(after["software"][0]["attribution"], "unassigned");
    assert_eq!(after["software"][0]["autosave"], false);
    let listing = restarted
        .query("software_files", json!({"softwareId":software}))
        .await?;
    let paths = |listing: &Value| {
        listing["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["path"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(paths(&listing), paths(&initial));
    restarted
        .tracking_call("scan_metadata", json!({"softwareId":software}))
        .await?;
    let updated = restarted
        .query("software_files", json!({"softwareId":software}))
        .await?;
    let updated_paths = paths(&updated);
    assert!(updated_paths.iter().any(|path| path == "nested/later.txt"));
    assert!(updated_paths
        .iter()
        .any(|path| path == "nested/offline.txt"));
    restarted.shutdown().await
}

#[tokio::test]
async fn isolated_host_and_service_share_the_migrated_anchor_without_exposing_ciphertext() {
    let base = std::env::temp_dir().canonicalize().unwrap();
    let temporary = tempfile::tempdir_in(base).unwrap();
    let data = temporary.path().join("data");
    let home = temporary.path().join("home");
    quicksave_platform::ensure_private_directory(&home).unwrap();
    let vault = Arc::new(MemoryVault::default());
    let store = WorkspaceStore::open_with_vault(&data, vault.clone()).unwrap();
    store.migrate_to_encrypted_state().unwrap();
    let mac = store.operation_mac(b"isolated original work").unwrap();
    let service = WorkspaceService::open_isolated_with_vault(&data, &home, vault.clone())
        .await
        .unwrap();
    let dashboard = service.query("dashboard", json!({})).await.unwrap();
    assert!(dashboard["software"].as_array().unwrap().is_empty());
    assert!(dashboard.get("encryptedSecrets").is_none());
    let raw = StoreAdapter {
        store: store.clone(),
        isolated: false,
    }
    .snapshot()
    .unwrap();
    assert!(raw.get("encryptedSecrets").is_none());
    assert_eq!(
        store
            .operation_mac_existing(b"isolated original work")
            .unwrap(),
        mac
    );
    service.shutdown().await.unwrap();
    let reopened = WorkspaceStore::open_with_vault(&data, vault.clone()).unwrap();
    assert_eq!(
        reopened
            .operation_mac_existing(b"isolated original work")
            .unwrap(),
        mac
    );
}
