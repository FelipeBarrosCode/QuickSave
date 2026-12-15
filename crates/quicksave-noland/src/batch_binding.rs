// SPDX-License-Identifier: GPL-3.0-only
//! Device-approved group membership and source replay authentication shared by native hosts.
#[cfg(unix)]
use crate::native::public_source_error;
#[cfg(windows)]
use crate::windows::source_error as public_source_error;
use anyhow::{bail, ensure, Context, Result};
use noland_crypto::MasterKey;
use noland_rclone_adapter::EphemeralRcloneSession;
use noland_state_agent::native_host::{
    native_file_id, native_root_token, validate_native_relative, NativeCoverage, NativeSelection,
};
use noland_state_agent::{bound_session_identity, repository_cache_digest, StateAgent};
use noland_state_core::{AppId, OperationRecord};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use uuid::Uuid;

pub(crate) const MAX_BINDING_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_NODES: usize = 250_000;
pub(crate) const MAX_SOURCE_DOCUMENT: usize = noland_storage::MAX_METADATA_BYTES as usize;

pub(crate) struct ExpectedBinding<'a> {
    pub(crate) id: Uuid,
    pub(crate) app: AppId,
    pub(crate) instance: &'a str,
    pub(crate) provider: &'a str,
    pub(crate) mode: &'a str,
    pub(crate) root_authority: &'a str,
    pub(crate) registration: &'a Value,
    pub(crate) roots: &'a [Value],
    pub(crate) native_roots_fingerprint: String,
    pub(crate) capture: Option<&'a Value>,
    pub(crate) capture_digest: Option<&'a str>,
    pub(crate) ordinary: bool,
    pub(crate) digest: String,
}

impl<'a> ExpectedBinding<'a> {
    pub(crate) fn parse(value: &'a Value) -> Result<Self> {
        let binding_digest = digest(value, MAX_BINDING_BYTES)?;
        let ordinary = value["version"] == 2;
        ensure!(
            ordinary || value["version"] == 1,
            "Unsupported native source binding version"
        );
        let id = uuid_field(value, "sourceId")?;
        let app = AppId(text(value, "canonicalAppId", 512)?.into());
        let instance = text(value, "trackerAppId", 512)?;
        let provider = text(value, "providerId", 128)?;
        let mode = value
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("complete_application");
        ensure!(
            matches!(mode, "complete_application" | "custom"),
            "Unsupported original native capture mode"
        );
        let root_authority = text(value, "rootAuthorityRevision", 64)?;
        for field in ["providerDigest", "rootAuthorityRevision"] {
            valid_digest(text(value, field, 64)?)?;
        }
        if ordinary {
            ensure!(
                !id.is_nil()
                    && value["sourceId"] == id.to_string()
                    && value["automatic"].as_bool().is_some(),
                "Original ordinary capture authority is missing or noncanonical"
            );
        } else {
            valid_digest(text(value, "nativePlanDigest", 64)?)?;
            let _ = uuid_field(value, "planSetId")?;
            let _ = uuid_field(value, "nativePlanId")?;
        }
        if let Some(root_digest) = value.get("rootDigest") {
            valid_digest(
                root_digest
                    .as_str()
                    .context("Invalid native plan-set root digest")?,
            )?;
        }
        let registration = &value["registration"];
        ensure!(
            registration["id"] == value["softwareId"]
                && registration["appId"] == instance
                && (ordinary && value["automatic"] == false
                    || registration["providerId"] == provider)
                && registration["tracked"] == true,
            "Frozen native registration identity changed"
        );
        ensure!(
            registration
                .pointer("/sourceIdentity/app_id")
                .and_then(Value::as_str)
                .unwrap_or(instance)
                == app.as_str(),
            "Frozen native canonical application identity changed"
        );
        let roots = registration["roots"]
            .as_array()
            .context("Frozen native source roots are missing")?;
        ensure!(
            !roots.is_empty() && roots.len() <= 128,
            "Frozen native root count is outside its bound"
        );
        let native_roots_fingerprint = frozen_native_roots_fingerprint(&app, roots)?;
        if ordinary {
            ensure!(
                value["nativeRootsFingerprint"] == native_roots_fingerprint,
                "Original ordinary native root fingerprint changed"
            );
        }
        let capture = value.get("capture").filter(|capture| !capture.is_null());
        let capture_digest = value.get("captureDigest").and_then(Value::as_str);
        match capture {
            Some(capture) => {
                let declared = capture_digest.context("Frozen capture digest is missing")?;
                valid_digest(declared)?;
                ensure!(
                    capture["version"] == 1
                        && capture["sourceId"] == id.to_string()
                        && if ordinary {
                            hash_serialized(capture, MAX_BINDING_BYTES)? == declared
                        } else {
                            capture["nativePlanDigest"] == value["nativePlanDigest"]
                                && digest(capture, MAX_BINDING_BYTES)? == declared
                        },
                    "Original signed native capture binding changed"
                );
                valid_digest(text(capture, "selectionDigest", 64)?)?;
                if ordinary {
                    valid_digest(text(capture, "workDigest", 64)?)?;
                    valid_digest(text(capture, "metadataFrameDigest", 64)?)?;
                }
                let count = capture["fileCount"]
                    .as_u64()
                    .context("Frozen exact native node count is missing")?;
                ensure!(
                    count <= MAX_NODES as u64,
                    "Frozen native capture exceeds its bound"
                );
                text(capture, "workId", 128)?;
                text(capture, "metadataIdentity", 512)?;
                text(capture, "snapshotIdentity", 512)?;
                ensure!(
                    capture["snapshotIdentity"] == capture["metadataIdentity"],
                    "Frozen source snapshot and original metadata scope differ"
                );
            }
            None => ensure!(
                capture_digest.is_none(),
                "An uncaptured source cannot carry a capture digest"
            ),
        }
        Ok(Self {
            id,
            app,
            instance,
            provider,
            mode,
            root_authority,
            registration,
            roots,
            native_roots_fingerprint,
            capture,
            capture_digest,
            ordinary,
            digest: binding_digest,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn projection(
        &self,
        purpose: &str,
        presence: &str,
        state: Option<&str>,
        running: bool,
        progress: Option<Value>,
        binding: Option<&str>,
        completion: Option<&str>,
    ) -> Value {
        json!({
            "version":1,"sourceId":self.id,"purpose":purpose,
            "rootAuthorityRevision":self.root_authority,
            "captureDigest":self.capture_digest,
            "presence":presence,"state":state,"workerRunning":running,"progress":progress,
            "bindingDigest":binding,"completionDigest":completion,
        })
    }
}

pub(crate) fn verified_submission(
    expected: &ExpectedBinding<'_>,
    operation: &OperationRecord,
    provider: &str,
    session: &EphemeralRcloneSession,
    master: &MasterKey,
) -> Result<(NativeSelection, String, String)> {
    ensure!(
        operation.operation_id == expected.id
            && operation.kind == "backup"
            && operation.app_id.as_ref() == Some(&expected.app)
            && operation.detail_json["client_operation_id"] == expected.id.to_string()
            && operation.detail_json["app_id"] == expected.app.as_str()
            && operation.detail_json["mode"] == expected.mode
            && operation.detail_json["performance_mode"] == "automatic"
            && operation.detail_json["regenerable_caches"] == "include"
            && provider == expected.provider,
        "Actual source does not match its frozen native backup identity/mode/policy"
    );
    bounded(
        &operation.detail_json["native_selection"],
        MAX_SOURCE_DOCUMENT,
    )?;
    let native = NativeSelection::parse(&operation.detail_json["native_selection"])
        .map_err(public_source_error)?;
    verify_selection(expected, &native)?;
    let selection = json!({
        "app_id":expected.app.as_str(),"mode":expected.mode,
        "performance_mode":"automatic","regenerable_caches":"include",
        "native_selection":native,
    });
    let repository = bound_session_identity(session, master);
    // Exact active-source submission domain/selection serialization, NOT a new
    // service MAC or a claim that the row's own digest authenticates itself.
    let submission = noland_state_agent::rpc_handler::submission_binding(
        master,
        &repository,
        "backup",
        &selection,
    )
    .map_err(public_source_error)?;
    let stored = text(&operation.detail_json, "submission_binding", 64)?;
    ensure!(
        equal_digest(stored, &submission),
        "Actual source replay/submission authentication failed"
    );
    let repository_binding = repository_cache_digest(&repository, master)?;
    Ok((native, submission, repository_binding))
}

pub(crate) fn verify_selection(
    expected: &ExpectedBinding<'_>,
    selection: &NativeSelection,
) -> Result<()> {
    let capture = expected
        .capture
        .context("Original native capture binding is missing")?;
    let scope = selection
        .capture_scope
        .as_ref()
        .context("Actual source lost the original native capture/receipt scope")?;
    ensure!(
        selection.version == 1
            && selection.destination.is_none()
            && selection.destination_identity.is_none()
            && selection.expected_files.is_none()
            && selection.coverage
                == if expected.mode == "complete_application" {
                    NativeCoverage::FullApprovedScope
                } else {
                    NativeCoverage::SelectedNodes
                }
            && selection.software_instance_id.as_deref() == Some(expected.instance)
            && selection.roots_fingerprint == expected.native_roots_fingerprint
            && selection.snapshot_identity.as_deref() == capture["metadataIdentity"].as_str()
            && scope.work_id == text(capture, "workId", 128)?
            && scope.metadata_identity == text(capture, "metadataIdentity", 512)?
            && scope.node_count as u64 == capture["fileCount"].as_u64().unwrap_or(u64::MAX)
            && if expected.mode == "complete_application" {
                scope
                    .full_scope
                    .as_ref()
                    .is_some_and(|full| full.root_count == expected.roots.len())
            } else {
                scope.full_scope.is_none()
            },
        "Actual source selection widened or changed its original signed roots/capture/instance"
    );
    scope.validate().map_err(public_source_error)?;
    let keys = selection
        .file_keys
        .as_ref()
        .context("Actual source exact file selection is missing")?;
    let allowed_roots = expected
        .roots
        .iter()
        .map(|root| {
            Ok((
                native_root_token(&expected.app, text(root, "id", 128)?),
                root,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut ids = BTreeSet::new();
    for key in keys {
        let root = allowed_roots
            .get(&key.logical_root)
            .context("Actual source includes an unapproved logical root")?;
        validate_native_relative(&key.relative_path).map_err(public_source_error)?;
        if let Some(leaves) = root["allowedFiles"].as_array() {
            ensure!(
                !key.relative_path.contains('/')
                    && leaves
                        .iter()
                        .any(|leaf| leaf.as_str() == Some(key.relative_path.as_str())),
                "Actual source widened an exact native manual-file allowlist"
            );
        }
        ensure!(
            ids.insert(native_file_id(&key.logical_root, &key.relative_path)),
            "Actual source has duplicate logical file IDs"
        );
    }
    verify_ids(expected, &ids)
}

pub(crate) fn verify_ids(expected: &ExpectedBinding<'_>, ids: &BTreeSet<String>) -> Result<()> {
    let capture = expected
        .capture
        .context("Original native capture is missing")?;
    ensure!(
        ids.len() <= MAX_NODES
            && ids.len() as u64 == capture["fileCount"].as_u64().unwrap_or(u64::MAX)
            && digest(&json!(ids), MAX_SOURCE_DOCUMENT)? == text(capture, "selectionDigest", 64)?,
        "Actual source file IDs differ from the original exact sorted frozen work"
    );
    Ok(())
}

/// Apply native_host::native_binding_fingerprint v3 to SIGNED roots, not
/// live row fields or whichever installation happens to be registered now. The
/// frozen `directory:false` discriminator denotes a direct file root; omitted
/// means an approved directory tree (including exact manual-leaf parent roots).
/// No roots are reopened: revoked/missing roots must still permit cancellation.
pub(crate) fn frozen_native_roots_fingerprint(app: &AppId, roots: &[Value]) -> Result<String> {
    let mut sorted = BTreeMap::new();
    for root in roots {
        ensure!(
            sorted.insert(text(root, "id", 128)?, root).is_none(),
            "Duplicate frozen native root ID"
        );
    }
    let mut hash = noland_state_agent::native_host::NativeRootFingerprint::new(app);
    for (id, root) in sorted {
        let role = root["role"].as_str().unwrap_or("manual");
        let role = noland_state_agent::native_host::NativeRootRole::parse(role)
            .map_err(public_source_error)?;
        let path = text(root, "path", 32768)?;
        ensure!(
            Path::new(path).is_absolute()
                && !Path::new(path).components().any(|part| matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )),
            "Frozen native root path is not canonical and absolute"
        );
        let directory = match root.get("directory") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(directory)) => *directory,
            Some(_) => bail!("Frozen native root kind is not a directory/file discriminator"),
        };
        ensure!(
            directory || root.get("allowedFiles").is_none_or(Value::is_null),
            "A frozen manual-file allowlist requires its approved parent directory"
        );
        let identity: quicksave_platform::RootIdentity =
            serde_json::from_value(root["identity"].clone())
                .context("Frozen native root lacks its original device/file identity")?;
        #[cfg(unix)]
        ensure!(
            identity.file_id[1] == 0,
            "Unsupported frozen Unix root identity"
        );
        let allowed = match root.get("allowedFiles").filter(|leaves| !leaves.is_null()) {
            Some(leaves) => {
                let leaves = leaves
                    .as_array()
                    .context("Invalid frozen native leaf allowlist")?;
                ensure!(
                    !leaves.is_empty() && leaves.len() <= 4096,
                    "Invalid native leaf count"
                );
                let mut sorted = BTreeSet::new();
                for leaf in leaves {
                    let leaf = leaf.as_str().context("Invalid frozen native leaf")?;
                    validate_native_relative(leaf).map_err(public_source_error)?;
                    ensure!(
                        !leaf.contains('/') && sorted.insert(leaf),
                        "Duplicate or non-leaf native allowlist entry"
                    );
                }
                Some(sorted)
            }
            None => None,
        };
        #[cfg(unix)]
        let native = (identity.device, identity.file_id[0]);
        #[cfg(windows)]
        let native = noland_restore::NativeObjectId {
            device: identity.device,
            file_id: identity.file_id,
        };
        hash.append(
            id,
            role,
            Path::new(path),
            directory,
            native,
            allowed.as_ref(),
        )
        .map_err(public_source_error)?;
    }
    Ok(hash.finish())
}

pub(crate) fn batch_state(state: &str) -> &'static str {
    match state {
        "QUEUED" | "REQUESTED" => "queued",
        "DISCOVERING"
        | "RECONCILING"
        | "SNAPSHOTTING"
        | "HASHING"
        | "CAPTURING_AND_UPLOADING"
        | "PACKING"
        | "UPLOADING"
        | "COMMITTING"
        | "CHECKPOINTING" => "running",
        "COMPLETED" => "completed",
        "FAILED" => "failed",
        "CANCELLED" => "cancelled",
        "INTERRUPTED" => "interrupted",
        _ => "unknown",
    }
}

pub(crate) fn text<'a>(value: &'a Value, field: &str, max: usize) -> Result<&'a str> {
    let text = value[field]
        .as_str()
        .context("Native batch identity field is missing")?;
    ensure!(
        !text.is_empty() && text.len() <= max && !text.chars().any(char::is_control),
        "Native batch identity field exceeds its bound"
    );
    Ok(text)
}

pub(crate) fn uuid_field(value: &Value, field: &str) -> Result<Uuid> {
    let raw = text(value, field, 36)?;
    let id = Uuid::parse_str(raw).context("Native batch source identity is not a UUID")?;
    ensure!(id.to_string() == raw, "Noncanonical native source UUID");
    Ok(id)
}

pub(crate) fn valid_digest(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        "Invalid native source authority digest"
    );
    Ok(())
}

pub(crate) fn equal_digest(left: &str, right: &str) -> bool {
    if valid_digest(left).is_err() || valid_digest(right).is_err() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

pub(crate) fn bounded(value: &impl Serialize, max: usize) -> Result<()> {
    struct Bound(usize);
    impl std::io::Write for Bound {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or_else(|| std::io::Error::other("Native source document exceeds its bound"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Bound(max), value)?;
    Ok(())
}

pub(crate) fn hash_serialized(value: &impl Serialize, max: usize) -> Result<String> {
    Ok(noland_state_core::compact_json::hex(
        value,
        max as u64,
        "Native source document exceeds its bound",
    )?)
}

pub(crate) fn digest(value: &Value, max: usize) -> Result<String> {
    // Bound before cloning the small plan/capture or once-only native selection.
    bounded(value, max)?;
    let mut canonical = value.clone();
    canonical.sort_all_objects();
    hash_serialized(&canonical, max)
}

pub(crate) fn history_owners(
    agent: &StateAgent,
    plan_set_id: &str,
    root_digest: &str,
    children: Value,
    safe_phase: fn(&str) -> String,
) -> Result<Value> {
    let set = Uuid::parse_str(plan_set_id).context("Invalid native history plan-set ID")?;
    ensure!(
        set.to_string() == plan_set_id,
        "Noncanonical native history plan-set ID"
    );
    valid_digest(root_digest)?;
    bounded(&children, 128 * 1024)?;
    let children = children
        .as_array()
        .context("Native history ownership keys are missing")?;
    ensure!(
        !children.is_empty() && children.len() <= 128,
        "Native history ownership pages contain 1–128 children"
    );
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(children.len());
    for child in children {
        let id = uuid_field(child, "sourceId")?;
        let app = text(child, "canonicalAppId", 512)?;
        ensure!(
            seen.insert(id) && !matches!(app, "*" | "_all"),
            "Native history ownership requires unique exact source/app IDs"
        );
        keys.push((id, app));
    }
    let ids = keys.iter().map(|&(id, _)| id).collect::<Vec<_>>();
    let observed = agent.db.group_operation_progress(&ids).map(|rows| {
        rows.into_iter()
            .map(|row| (row.0.operation_id, row))
            .collect::<BTreeMap<_, _>>()
    });
    let mut items = Vec::with_capacity(keys.len());
    for (id, app) in keys {
        let running = agent.operations.is_running(id);
        let item = match observed.as_ref().map(|rows| rows.get(&id)) {
            Ok(None) if !running => {
                json!({"sourceId":id,"presence":"absent","workerRunning":false})
            }
            Ok(Some((operation, progress)))
                if operation.kind == "backup"
                    && operation
                        .app_id
                        .as_ref()
                        .is_some_and(|source| source.as_str() == app) =>
            {
                json!({
                    "sourceId":id,"presence":"present","state":batch_state(&operation.state),
                    "workerRunning":running,
                    "progress":progress.as_ref().map(|progress|json!({
                        "phase":safe_phase(&progress.phase),
                        "unit":match progress.unit.as_deref() {
                            Some("bytes")=>"bytes",Some("files")=>"files",_=>"items",
                        },
                        "completed":progress.completed_units,"total":progress.total_units,
                    })),
                })
            }
            // A missing row with a live owner, wrong kind/app, unreadable
            // database, or unavailable status is never authoritative drain.
            _ => json!({"sourceId":id,"presence":"unknown","workerRunning":running}),
        };
        items.push(item);
    }
    Ok(json!({"planSetId":set,"rootDigest":root_digest,"items":items}))
}
