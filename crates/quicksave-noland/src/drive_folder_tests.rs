// SPDX-License-Identifier: GPL-3.0-only
use super::{authorize_scope, ProviderRootCreationFailure as Creation};
use quicksave_state::{MemoryVault, WorkspaceStore};
use serde_json::json;
use std::sync::Arc;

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
