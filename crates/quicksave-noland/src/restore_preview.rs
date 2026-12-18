// SPDX-License-Identifier: GPL-3.0-only
//! Desktop projection of the source restore preview on all native hosts.
use anyhow::{Context, Result};
use noland_restore::{
    NativeConflictMode, NativeRestoreAction as Action, NativeRestorePreview, NativeRestoreReadiness,
};
use serde_json::{json, Value};

pub(crate) const PREVIEW_TTL: std::time::Duration = std::time::Duration::from_secs(600);

/// The picker grants the boundary, never the metadata. Learned locations are
/// suggestions for the next review, scoped to this account, root and device
/// directory identity. Only a newly approved preview permits publication.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile(
    job: uuid::Uuid,
    manifest: &noland_state_core::BundleManifest,
    destination: &std::path::Path,
    identity: noland_restore::NativeObjectId,
    mode: NativeConflictMode,
    anchors: &noland_state_core::path_reconciliation::Anchors,
    knowledge: noland_state_core::path_reconciliation::PathKnowledge,
    selection: &Value,
    master: &noland_crypto::MasterKey,
) -> Result<(NativeRestorePreview, Value)> {
    use noland_state_agent::placements::{self, Choice};
    use noland_state_core::{path_reconciliation::Evidence, StateError};
    let mut remember = json!({});
    let folder = selection["restoreSubfolder"].as_str();
    let file = selection["restoreFilePath"].as_str();
    anyhow::ensure!(
        file.is_none()
            || selection["fileIds"]
                .as_array()
                .is_some_and(|ids| ids.len() == 1),
        "Choose exactly one file for a path correction"
    );
    let local = |key: &str| {
        placements::load(master, key, &selection["_knownPlacements"])
            .filter(|c| (c.device, c.directory) == (identity.device, identity.file_id))
    };
    let seal = |key: &str, relative: &str, portable, file_group| {
        placements::seal(
            master,
            key,
            &Choice {
                device: identity.device,
                directory: identity.file_id,
                relative: relative.into(),
                portable,
                file_group,
            },
        )
    };
    let mut renamed = file.map(str::to_owned);
    if selection["fileIds"]
        .as_array()
        .is_some_and(|ids| ids.len() == 1)
        && manifest.files.len() == 1
    {
        let entry = &manifest.files[0];
        let instance = manifest.environment["quicksave_native_root_layouts"]
            ["software_instance_id"]
            .as_str()
            .unwrap_or_default();
        let key = placements::scope(
            master,
            manifest.app.app_id.as_str(),
            instance,
            &entry.logical_root,
            "file",
            Some(&entry.relative_path),
        )?;
        if let Some(name) = file {
            let group = placements::scope(
                master,
                manifest.app.app_id.as_str(),
                instance,
                &entry.logical_root,
                "file",
                None,
            )?;
            remember[&key] = json!(seal(&key, name, None, Some(group))?);
        } else if entry.file_type == "file" {
            renamed = local(&key).map(|c| c.relative).or_else(|| {
                manifest.environment[placements::RENAMES]
                    .get(&key)?
                    .as_str()
                    .filter(|s| {
                        s.len() <= 2048
                            && !s.contains([':', '\\'])
                            && !s.chars().any(char::is_control)
                    })
                    .map(str::to_owned)
            });
        }
    }
    let preview = NativeRestorePreview::prepare_reconciled(
        job,
        manifest,
        destination,
        identity,
        mode,
        anchors,
        knowledge,
        |layout, index| {
            let eligible = layout
                .metadata
                .as_ref()
                .into_iter()
                .flat_map(|frame| frame.roots.iter())
                .filter(|root| root.portable_directory())
                .collect::<Vec<_>>();
            if folder.is_some() && eligible.len() != 1 {
                return Err(StateError::Invalid(
                    "select a single save, configuration or data root to redirect".into(),
                ));
            }
            for root in eligible {
                let key = placements::scope(
                    master,
                    manifest.app.app_id.as_str(),
                    &layout.metadata.as_ref().unwrap().software_instance_id,
                    &root.logical_root,
                    root.role.as_str(),
                    None,
                )?;
                let saved = local(&key);
                if let Some(relative) =
                    folder.or_else(|| saved.as_ref().map(|c| c.relative.as_str()))
                {
                    let path = noland_state_core::join_native_relative(destination, relative)?;
                    if folder.is_some() {
                        remember[&key] =
                            json!(seal(&key, relative, anchors.describe(&path), None)?);
                    }
                    index.observe(&root.logical_root, path, Evidence::Confirmed)?;
                } else if let Some(fact) =
                    manifest.environment[placements::LEARNED].get(&root.logical_root)
                {
                    let source = serde_json::from_value(fact.clone())?;
                    if let Some(path) = anchors
                        .translate(
                            noland_state_core::path_reconciliation::steam_id(manifest),
                            &source,
                        )
                        .filter(|p| p.starts_with(destination) && p != destination)
                    {
                        index.observe(&root.logical_root, path, Evidence::Confirmed)?;
                    }
                }
            }
            Ok(())
        },
        renamed,
    )
    .map_err(|error| anyhow::anyhow!("Restore placement could not be verified: {error}"))?;
    Ok((preview, remember))
}

/// Resolve anchors once at startup. Neither the source user's home nor a
/// directory found by searching for a matching basename is a target binding.
pub(crate) fn session_anchors(
    home: &std::path::Path,
) -> noland_state_core::path_reconciliation::Anchors {
    use noland_state_core::path_reconciliation::{Anchor, Anchors};
    let mut anchors = Anchors::default();
    #[cfg(unix)]
    anchors.bind(Anchor::Documents, home.join("Documents"));
    #[cfg(target_os = "linux")]
    {
        for (key, variable, default) in [
            (Anchor::Config, "XDG_CONFIG_HOME", ".config"),
            (Anchor::Data, "XDG_DATA_HOME", ".local/share"),
        ] {
            let path = std::env::var_os(variable)
                .map(std::path::PathBuf::from)
                .filter(|p| {
                    p.is_absolute() && std::env::var_os("HOME").as_deref() == Some(home.as_os_str())
                })
                .unwrap_or_else(|| home.join(default));
            anchors.bind(key, path);
        }
        anchors.bind(
            Anchor::SteamUserdata,
            home.join(".local/share/Steam/userdata"),
        );
    }
    #[cfg(target_os = "macos")]
    {
        anchors.bind(Anchor::Config, home.join(".config"));
        anchors.bind(
            Anchor::ApplicationSupport,
            home.join("Library/Application Support"),
        );
        anchors.bind(
            Anchor::SteamUserdata,
            home.join("Library/Application Support/Steam/userdata"),
        );
    }
    #[cfg(windows)]
    if quicksave_platform::home_directory().as_deref().ok() == Some(home) {
        use windows_sys::Win32::UI::Shell::*;
        for (key, id) in [
            (Anchor::Documents, FOLDERID_Documents),
            (Anchor::Local, FOLDERID_LocalAppData),
            (Anchor::LocalLow, FOLDERID_LocalAppDataLow),
            (Anchor::Roaming, FOLDERID_RoamingAppData),
            (Anchor::SavedGames, FOLDERID_SavedGames),
        ] {
            if let Ok(path) = quicksave_platform::known_folder(&id) {
                anchors.bind(key, path);
            }
        }
    }
    anchors
}

pub(crate) fn apply_omissions(selection: &Value) -> Result<bool> {
    let apply = selection["applyDeletionState"] == true;
    anyhow::ensure!(
        !apply || (selection["mode"] == "replace" && selection.get("fileIds").is_none()),
        "Deletion state requires an explicit whole-backup replace preview"
    );
    Ok(apply)
}

pub(crate) fn check_removal_ack(preview: &NativeRestorePreview, acknowledged: bool) -> Result<()> {
    anyhow::ensure!(
        !preview
            .tombstones
            .iter()
            .any(|entry| entry.action == Action::Remove)
            || acknowledged,
        "Local removals require separate acknowledgement of the frozen restore preview"
    );
    Ok(())
}

pub(crate) fn needs_ack(preview: &NativeRestorePreview) -> bool {
    preview
        .entries
        .iter()
        .chain(&preview.tombstones)
        .chain(&preview.root_entries)
        .any(|entry| {
            matches!(
                entry.action,
                Action::Replace | Action::Remove | Action::Metadata
            )
        })
}

pub(crate) fn summary(preview: &NativeRestorePreview) -> Result<Value> {
    let bytes = preview.entries.iter().try_fold(0u64, |total, entry| {
        total
            .checked_add(entry.size)
            .context("native restore byte count overflow")
    })?;
    let readiness = if preview.reconstruction_eligible() {
        NativeRestoreReadiness::ReconstructionUnverified
    } else {
        NativeRestoreReadiness::FilesOnly
    };
    Ok(json!({
        "operationId":preview.job_id,"fileCount":preview.entries.len(),
        "logicalBytes":bytes,"tombstoneCount":preview.tombstones.len(),
        "removalCount":preview.tombstones.iter().filter(|entry| entry.action == Action::Remove).count(),
        "conflictCount":preview.entries.iter().chain(&preview.tombstones).chain(&preview.root_entries)
            .filter(|entry| entry.action == Action::Conflict).count(),
        "replacementCount":preview.entries.iter().filter(|entry| entry.action == Action::Replace).count(),
        "metadataChangeCount":preview.entries.iter().chain(&preview.root_entries)
            .filter(|entry| entry.action == Action::Metadata).count(),
        "fileDestination":preview.file_destination.as_ref().map(|_| &preview.entries[0].destination_relative),
        "rootChanges":preview.root_entries.iter().map(|entry| json!({
            "destinationRelative":entry.destination_relative,"kind":"directory",
            "action":entry.action,"requestedMode":entry.mode,"requestedMtimeNs":entry.mtime_ns,
            "requestedUid":entry.uid,"requestedGid":entry.gid,
        })).collect::<Vec<_>>(),
        "mode":match preview.conflict_mode {
            NativeConflictMode::CreateOnly=>"create_new",
            NativeConflictMode::Merge=>"merge", NativeConflictMode::Overwrite=>"replace",
        },
        "selectionKind":if preview.entire_manifest {"full_manifest"} else {"selected_files"},
        "sourceFullScope":preview.source_full_scope,"sourceAppName":preview.source_app_name,
        "rootMappingFingerprint":preview.root_mapping_digest().map_err(|_| anyhow::anyhow!("Invalid native restore mapping"))?,
        "reconstruction":if preview.root_layout.is_some() {"authenticated_native_layout"} else {"legacy_files_only"},
        "sourcePlatform":preview.root_layout.as_ref().map(|layout| layout.platform),
        "platformCompatible":preview.root_layout.as_ref().is_some_and(|layout| layout.platform.is_current()),
        "readiness":readiness,
        "expiresInSeconds":PREVIEW_TTL.as_secs(),
    }))
}
