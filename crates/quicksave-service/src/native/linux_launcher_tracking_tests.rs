// SPDX-License-Identifier: GPL-3.0-only
//! Exercise isolated discovery, signed enrollment, file listing and native watch events.
use super::*;
use quicksave_platform::SafeRoot;
use quicksave_state::{MemoryVault, NativeFileStampID};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
    time::Duration,
};

struct Fixture {
    _temporary: tempfile::TempDir,
    home: PathBuf,
    data: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temporary = tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)?;
        let home = temporary.path().join("home");
        fs::create_dir(&home)?;
        let data = temporary.path().join("workspace");
        Ok(Self {
            _temporary: temporary,
            home,
            data,
        })
    }

    fn write(&self, relative: &str, bytes: impl AsRef<[u8]>) -> Result<PathBuf> {
        let path = self.home.join(relative);
        fs::create_dir_all(path.parent().context("fixture file has no parent")?)?;
        fs::write(&path, bytes)?;
        Ok(path)
    }

    fn executable(&self, relative: &str) -> Result<PathBuf> {
        let path = self.write(relative, b"synthetic executable; never run")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(path)
    }

    async fn open(&self) -> Result<Arc<WorkspaceService>> {
        WorkspaceService::open_isolated_with_vault(
            &self.data,
            &self.home,
            Arc::new(MemoryVault::default()),
        )
        .await
    }
}

async fn enable_app_tracking(service: &WorkspaceService, bases: &[PathBuf]) -> Result<Value> {
    approve_tracking_roles(
        service,
        bases,
        &["installation", "runtime", "save", "config"],
    )
    .await
}

async fn approve_tracking_roles(
    service: &WorkspaceService,
    bases: &[PathBuf],
    roles: &[&str],
) -> Result<Value> {
    let proofs = bases
        .iter()
        .map(|path| Ok(json!({"path": path, "kind": "directory", "identity": SafeRoot::open(path)?.identity()?})))
        .collect::<Result<Vec<_>>>()?;
    let mut params = json!({"enabled": true, "roles": roles});
    let approval = service
        .approval_scope("enable_app_tracking", &params)
        .await?;
    params["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
    params["_approvedPaths"] = json!(proofs);
    service
        .execute_authorized("enable_app_tracking", params)
        .await?;
    settled_app_tracking(service).await
}

async fn settled_app_tracking(service: &WorkspaceService) -> Result<Value> {
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let status = service.query("app_tracking", json!({})).await?;
            if status["scanning"] == false && !service.shutdown_blocked() {
                return Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("isolated launcher inventory did not finish")?
}

// Discovery can finish while the tracker ownership lock is still busy.
// Pending dashboard rows intentionally omit app IDs and approved roots.
async fn verified_inventory(service: &WorkspaceService) -> Result<Value> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let inventory = service.query("software", json!({})).await?;
            let rows = inventory["software"]
                .as_array()
                .context("missing software")?;
            if !rows.iter().any(|row| row["verificationPending"] == true) {
                return Ok(inventory);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .context("launcher inventory remained pending verification")?
}

async fn regular_files(
    service: &WorkspaceService,
    source: &Value,
) -> Result<BTreeMap<PathBuf, Value>> {
    let id = dto::id(source, "id")?;
    let roots = source["roots"]
        .as_array()
        .context("missing approved roots")?;
    let page = service
        .query("software_files", json!({"softwareId": id, "limit": 20}))
        .await?;
    assert!(
        page["nextCursor"].is_null(),
        "fixture must fit one page: {page}"
    );
    let mut result = BTreeMap::new();
    for file in page["files"].as_array().context("missing indexed files")? {
        if file["kind"] != "file" || file["status"] == "deleted" {
            continue;
        }
        let root = roots
            .iter()
            .find(|root| root["id"] == file["rootId"])
            .context("file outside approved roots")?;
        let path =
            Path::new(dto::text(root, "path", 32_768)?).join(dto::text(file, "path", 32_768)?);
        assert!(
            result.insert(path.clone(), file.clone()).is_none(),
            "duplicate file: {path:?}"
        );
    }
    Ok(result)
}

async fn pick_files(service: &WorkspaceService, paths: &[&Path]) -> Result<Value> {
    let proofs = paths
        .iter()
        .map(|path| {
            let parent = SafeRoot::open(path.parent().context("fixture file has no parent")?)?;
            let leaf = path
                .file_name()
                .and_then(|name| name.to_str())
                .context("invalid fixture filename")?;
            let stamp = parent.file_metadata(leaf)?;
            Ok(json!({"path": path, "kind": "file", "stamp": stamp,
            "identity": NativeFileStampID::from(&stamp), "parentIdentity": parent.identity()?}))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut params = json!({"paths": paths});
    let approval = service.approval_scope("add_files", &params).await?;
    params["_scopeFingerprint"] = approval["scopeFingerprint"].clone();
    params["_approvedPaths"] = json!(proofs);
    let dashboard = service.execute_authorized("add_files", params).await?;
    dashboard["software"]
        .as_array()
        .context("missing sources")?
        .iter()
        .find(|source| source["attribution"] == "unassigned")
        .cloned()
        .context("no independently tracked selection")
}

#[tokio::test]
async fn linux_launcher_fixture_indexes_desktop_flatpak_and_portable_files_without_guessing(
) -> Result<()> {
    let f = Fixture::new()?;
    let editor = f.executable("Applications/Fixture Tools/editor.bin")?;
    let portable = f.executable("Applications/Fixture Tools/Portable.AppImage")?;
    let launchers = f.home.join(".local/share/applications");
    let native = f.write(
        ".local/share/org.fixture.Editor/slot.sav",
        b"identical slot",
    )?;
    let config = f.write(
        ".config/org.fixture.Editor/settings.ini",
        b"editor settings",
    )?;
    let flatpak = f.write(".var/app/org.fixture.Box/data/slot.sav", b"identical slot")?;
    let flatpak_config = f.write(
        ".var/app/org.fixture.Box/config/options.ini",
        b"flatpak settings",
    )?;
    let title_only = f.write(".local/share/Shared title/slot.sav", b"identical slot")?;
    let wrong_flatpak = f.write(
        ".var/app/org.fixture.Other/data/slot.sav",
        b"identical slot",
    )?;
    f.write(
        "Applications/Fixture Tools/neighbor.dat",
        b"not granted by either executable",
    )?;
    f.write(
        ".local/share/applications/org.fixture.Editor.desktop",
        format!(
            "[Desktop Entry]\nType=Application\nName=Shared title\nExec=\"{}\" %F\n",
            editor.display()
        ),
    )?;
    f.write(".local/share/applications/org.fixture.Box.desktop",
        b"[Desktop Entry]\nType=Application\nName=Shared title\nX-Flatpak=org.fixture.Box\nExec=flatpak run org.fixture.Box\n")?;
    f.write(
        ".local/share/applications/portable-tool.desktop",
        format!(
            "[Desktop Entry]\nType=Application\nName=Portable tool\nExec=\"{}\" %U\n",
            portable.display()
        ),
    )?;
    f.write(".local/share/applications/org.fixture.Mismatch.desktop",
        b"[Desktop Entry]\nType=Application\nName=Mismatched Flatpak\nX-Flatpak=org.fixture.Other\nExec=flatpak run org.fixture.Other\n")?;
    f.write(
        ".local/share/applications/fixture-wrapper.desktop",
        b"[Desktop Entry]\nType=Application\nName=Shell wrapper\nExec=sh -c \"echo not an app\"\n",
    )?;
    let outside = f.write(
        "unapproved/org.fixture.Linked.desktop",
        format!(
            "[Desktop Entry]\nType=Application\nName=Unapproved target\nExec=\"{}\"\n",
            portable.display()
        ),
    )?;
    symlink(outside, launchers.join("org.fixture.Linked.desktop"))?;

    let service = f.open().await?;
    let status = enable_app_tracking(
        &service,
        &[
            launchers,
            f.home.join("Applications"),
            f.home.join(".local/share"),
            f.home.join(".config"),
            f.home.join(".var/app"),
        ],
    )
    .await?;
    assert_eq!(status["indexedApplications"], 3, "{status}");
    let detected = status["detectedApps"]
        .as_array()
        .context("missing detected apps")?;
    assert_eq!(detected.len(), 6, "{detected:?}");
    assert_eq!(
        detected
            .iter()
            .filter(|app| app["name"] == "Shared title" && app["status"] == "indexed")
            .count(),
        2
    );
    for name in [
        "Mismatched Flatpak",
        "Shell wrapper",
        "org.fixture.Linked.desktop",
    ] {
        assert!(
            detected
                .iter()
                .any(|app| app["name"] == name && app["status"] == "unavailable"),
            "{name}: {detected:?}"
        );
    }
    let inventory = verified_inventory(&service).await?;
    let sources = inventory["software"]
        .as_array()
        .context("missing tracked apps")?;
    assert_eq!(sources.len(), 3, "{inventory}");
    for (app_id, expected) in [
        (
            "xdg-desktop:org.fixture.Editor.desktop",
            BTreeSet::from([editor, native.clone(), config]),
        ),
        (
            "xdg-desktop:org.fixture.Box.desktop",
            BTreeSet::from([flatpak.clone(), flatpak_config]),
        ),
        (
            "xdg-desktop:portable-tool.desktop",
            BTreeSet::from([portable]),
        ),
    ] {
        let app = sources
            .iter()
            .find(|source| source["appId"] == app_id)
            .with_context(|| format!("missing indexed {app_id}: {inventory}"))?;
        assert_eq!(app["attribution"], "software", "{app}");
        assert_eq!(
            regular_files(&service, app)
                .await?
                .into_keys()
                .collect::<BTreeSet<_>>(),
            expected,
            "{app_id}"
        );
    }

    let selection = pick_files(&service, &[&native, &flatpak, &title_only, &wrong_flatpak]).await?;
    let files = regular_files(&service, &selection).await?;
    assert_eq!(files.len(), 4);
    for (path, owner) in [
        (
            native,
            json!({"id": "desktop:org.fixture.Editor.desktop", "name": "Shared title"}),
        ),
        (
            flatpak,
            json!({"id": "desktop:org.fixture.Box.desktop", "name": "Shared title"}),
        ),
        (title_only, Value::Null),
        (wrong_flatpak, Value::Null),
    ] {
        assert_eq!(files[&path].get("softwareOwner"), Some(&owner), "{path:?}");
    }
    assert_eq!(selection["fullScopeCaptureBlocked"], true);
    service.shutdown().await
}

#[tokio::test]
async fn linux_steam_shortcut_stays_one_app_when_installation_and_runtime_are_added() -> Result<()>
{
    let f = Fixture::new()?;
    let steam = ".steam/debian-installation";
    let exe = f.write(
        &format!("{steam}/steamapps/common/REPO/REPO.exe"),
        b"synthetic game",
    )?;
    let runtime = f.write(
        &format!("{steam}/steamapps/common/REPO/UnityPlayer.dll"),
        b"synthetic runtime",
    )?;
    let manifest = f.write(
        &format!("{steam}/steamapps/appmanifest_3241660.acf"),
        r#""AppState" { "appid" "3241660" "name" "R.E.P.O." "installdir" "REPO" }"#,
    )?;
    let save = f.write(
        &format!("{steam}/userdata/100/3241660/remote/slot.sav"),
        b"synthetic save",
    )?;
    symlink(f.home.join(steam), f.home.join(".steam/steam"))?;
    f.write(".local/share/applications/R.E.P.O..desktop",
        b"[Desktop Entry]\nType=Application\nName=R.E.P.O.\nExec=steam steam://rungameid/3241660\nIcon=steam_icon_3241660\n")?;
    f.write(
        ".local/share/applications/orphan.desktop",
        b"[Desktop Entry]\nType=Application\nName=Orphan game\nExec=steam steam://rungameid/481\n",
    )?;

    let service = f.open().await?;
    // Compare the two explicitly approved revisions. Background reconciliation
    // can otherwise observe the old grant after policy replacement but before
    // the new discovery result arrives, leaving a paused authorization.
    let _admission = service.tracking.open_for_explicit_scans()?;
    let bases = [
        f.home.join(".local/share/applications"),
        f.home.join(".local/share"),
        f.home.join(steam),
    ];
    let data_only = approve_tracking_roles(&service, &bases, &["save", "config"]).await?;
    let inventory = verified_inventory(&service).await?;
    let app = &inventory["software"][0];
    assert_eq!(app["name"], "R.E.P.O.", "{inventory}");
    assert_eq!(
        regular_files(&service, app)
            .await?
            .into_keys()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([save.clone()])
    );

    let expanded = enable_app_tracking(&service, &bases).await?;
    let inventory = verified_inventory(&service)
        .await
        .with_context(|| format!("Steam policy expansion: {expanded}"))?;
    let sources = inventory["software"]
        .as_array()
        .context("missing tracked sources")?;
    assert_eq!(sources.len(), 1, "{inventory}");
    assert_eq!(sources[0]["appId"], app["appId"]);
    assert_eq!(
        regular_files(&service, &sources[0])
            .await?
            .into_keys()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([exe, runtime, manifest, save])
    );
    for status in [data_only, expanded] {
        let detected = status["detectedApps"]
            .as_array()
            .context("missing detected apps")?;
        let game_rows: Vec<_> = detected
            .iter()
            .filter(|entry| entry["name"] == "R.E.P.O.")
            .collect();
        assert_eq!(
            game_rows.len(),
            1,
            "do not show the shortcut as a second game: {status}"
        );
        assert_eq!(game_rows[0]["status"], "indexed");
        assert!(
            detected.iter().any(|entry| entry["name"] == "Orphan game"
                && entry["status"] == "unavailable"
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("Steam shortcut"))),
            "{status}"
        );
    }
    service.shutdown().await
}

#[tokio::test]
async fn linux_launcher_fixture_refreshes_only_app_owned_flatpak_steam_saves() -> Result<()> {
    let f = Fixture::new()?;
    let steam = ".var/app/com.valvesoftware.Steam/data/Steam";
    let game = f.write(
        &format!("{steam}/steamapps/common/Fixture Game/game.exe"),
        b"synthetic game",
    )?;
    let manifest = f.write(
        &format!("{steam}/steamapps/appmanifest_480.acf"),
        r#""AppState" { "appid" "480" "name" "Fixture Game" "installdir" "Fixture Game" }"#,
    )?;
    let initial = f.write(
        &format!("{steam}/userdata/100/480/remote/campaign/slot.sav"),
        b"initial save",
    )?;
    let other_game = f.write(
        &format!("{steam}/userdata/100/481/remote/campaign/slot.sav"),
        b"initial save",
    )?;
    f.write(
        &format!("{steam}/userdata/NotAnAccount/480/remote/campaign/slot.sav"),
        b"do not inspect this as a Steam account",
    )?;

    let service = f.open().await?;
    let status =
        enable_app_tracking(&service, &[f.home.join(".var/app"), f.home.join(steam)]).await?;
    assert_eq!(status["indexedApplications"], 1, "{status}");
    let inventory = verified_inventory(&service).await?;
    let app = &inventory["software"][0];
    assert_eq!(app["name"], "Fixture Game", "{inventory}");
    assert_eq!(app["attribution"], "software");
    assert_eq!(
        regular_files(&service, app)
            .await?
            .into_keys()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([game.clone(), manifest.clone(), initial.clone()])
    );

    let later = initial.with_file_name("second-slot.sav");
    fs::write(&later, b"new save under the watched game")?;
    fs::write(other_game, b"activity in an unowned game")?;
    let renamed = later.with_file_name("renamed-slot.sav");
    fs::rename(later, &renamed)?;
    assert_eq!(
        regular_files(&service, app)
            .await?
            .into_keys()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([game.clone(), manifest.clone(), initial.clone()])
    );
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
    let refreshed = settled_app_tracking(&service).await?;
    assert_eq!(refreshed["state"], "ready", "{refreshed}");
    assert_eq!(refreshed["indexedApplications"], 1);
    let files = regular_files(&service, app).await?;
    assert_eq!(
        files.into_keys().collect::<BTreeSet<_>>(),
        BTreeSet::from([game, manifest, initial, renamed])
    );
    assert_eq!(
        service.query("app_tracking", json!({})).await?["scanning"],
        false
    );
    assert!(service.query("activity", json!({})).await?["activity"]
        .as_array()
        .context("missing activity")?
        .is_empty());
    service.shutdown().await
}
