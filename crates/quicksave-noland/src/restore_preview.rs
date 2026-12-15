// SPDX-License-Identifier: GPL-3.0-only
//! Desktop projection of the source restore preview on all native hosts.
use anyhow::{Context, Result};
use noland_restore::{
    NativeConflictMode, NativeRestoreAction as Action, NativeRestorePreview, NativeRestoreReadiness,
};
use serde_json::{json, Value};

pub(crate) const PREVIEW_TTL: std::time::Duration = std::time::Duration::from_secs(600);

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
