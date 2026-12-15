// SPDX-License-Identifier: GPL-3.0-only
//! Durable original native work, not reconstruction from today's source tree.
//! All JSON deserialization stays behind authenticated private-file loading.

use crate::{
    bundle, expected_files,
    model::{self, Snapshot, TrackedSoftware, MAX_BASELINE_BYTES, MAX_FILES, MAX_PAGE},
    receipt::{self, NativeCaptureReceipt},
    scan,
    scheduler::{Flight, Scheduler},
    Pending, Runtime, Shared, Tracker, TrackingStore,
};
use anyhow::{ensure, Context, Result};
use quicksave_platform::{FileStamp, SafeRoot};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    sync::{atomic::Ordering, Arc, Weak},
};

const FRAME_KIND: &str = "tracking_frozen_work";
const MAX_FRAMES: usize = 64;

#[derive(Default)]
pub(crate) struct FrameQuota {
    active: BTreeMap<String, u64>,
    loaded: BTreeMap<String, Weak<NativeFrozenWork>>,
}

impl FrameQuota {
    fn destination_key(software: &str, provider: Option<&str>) -> String {
        format!("{software}\0{}", provider.unwrap_or_default())
    }

    fn remaining(&self, software: &str) -> Result<u64> {
        let count = self.active.len() + usize::from(!self.active.contains_key(software));
        let total = self
            .active
            .iter()
            .filter(|(id, _)| id.as_str() != software)
            .try_fold(0u64, |sum, (_, bytes)| {
                sum.checked_add(*bytes)
                    .context("native frame byte count overflow")
            })?;
        ensure!(
            count <= MAX_FRAMES && total <= MAX_BASELINE_BYTES,
            "active native frozen work exceeds 64 frames / 128 MiB; resolve original work first"
        );
        Ok(MAX_BASELINE_BYTES - total)
    }

    fn check(&self, software: &str, bytes: u64) -> Result<()> {
        ensure!(
            bytes <= self.remaining(software)?,
            "native frozen work exceeds 128 MiB"
        );
        Ok(())
    }
    pub(crate) fn install(&mut self, software: &str, reference: &Value) -> Result<()> {
        let bytes = reference["bytes"]
            .as_u64()
            .context("native frame byte size is missing")?
            .checked_add(reference["scope"]["originalBytes"].as_u64().unwrap_or(0))
            .and_then(|total| {
                total.checked_add(reference["scope"]["metadataBytes"].as_u64().unwrap_or(0))
            })
            .context("native frame byte count overflow")?;
        let destination =
            Self::destination_key(software, reference["scope"]["providerId"].as_str());
        self.check(&destination, bytes)?;
        self.active.insert(destination, bytes);
        Ok(())
    }
}

mod snapshot_arc {
    use super::*;
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Arc<Snapshot>, D::Error> {
        Ok(Arc::new(Snapshot::deserialize(deserializer)?))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FrozenFrame {
    version: u32,
    origin_token: String,
    instance_nonce: String,
    request: Value,
    record: TrackedSoftware,
    // V1 embedded the full snapshot. V2 authenticates the immutable bundle
    // index through the frozen record and carries only its quota charge.
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "snapshot_arc::deserialize"
    )]
    metadata: Arc<Snapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata_bytes: Option<u64>,
    event_epoch: u64,
    uncertainty_epoch: u64,
    unknown_generation: u64,
    original_reference: Option<Value>,
    accepted_receipt: Option<Value>,
    #[serde(default)]
    source_expected_manifest_auth: Option<Value>,
}

/// Native capability: no public fields, Deserialize, Default or JSON constructor.
/// The loader authenticates the frame once. Paging never rereads a file/vault or
/// invents new content hashes. Revalidate explicitly at source admission and
/// publication; callbacks must not reenter their owning source engine.
pub struct NativeFrozenWork {
    shared: Weak<Shared>,
    frame: Arc<FrozenFrame>,
    reference: Value,
    baseline: Option<Arc<Snapshot>>,
}

fn selected(frame: &FrozenFrame) -> Result<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    for key in ["fileIds", "deletedFileIds"] {
        let values = frame.request[key]
            .as_array()
            .context("original selection is missing")?;
        ensure!(
            values.len() <= MAX_FILES,
            "original selection exceeds node bound"
        );
        for value in values {
            let id = value
                .as_str()
                .context("invalid original selected node ID")?;
            model::validate_id(id)?;
            ensure!(
                result.insert(id.to_owned()),
                "duplicate original selected/deleted ID"
            );
        }
    }
    ensure!(
        result.len() <= MAX_FILES,
        "original selection exceeds node bound"
    );
    Ok(result)
}

fn canonical_optional_object(value: &Option<Value>) -> Result<Value> {
    ensure!(
        value.as_ref().is_none_or(Value::is_object),
        "native optional authority must be an object or None, never Some(null)"
    );
    Ok(json!(value))
}

fn frame_scope(
    frame: &FrozenFrame,
    name: &str,
    hash: &str,
    bytes: u64,
    compact: bool,
) -> Result<Value> {
    let original_reference = canonical_optional_object(&frame.original_reference)?;
    let accepted_receipt = canonical_optional_object(&frame.accepted_receipt)?;
    let mut scope = json!({
        "version":1, "softwareId":frame.record.id, "workId":frame.request["workId"],
        "generation":frame.request["generation"], "originToken":frame.origin_token,
        "appId":frame.record.app_id, "providerId":frame.record.provider_id,
        "trackingScopeHash":bundle::digest(&frame.record.tracking_scope())?,
        "trackingGrantHash":bundle::digest(&frame.record.tracking_grant)?,
        "sourceIdentityHash":bundle::digest(&json!(frame.record.source_identity))?,
        "autosaveScopeHash":bundle::digest(&frame.record.autosave_scope())?,
        "authorizationHash":bundle::digest(&frame.request["authorization"])?,
        "automatic":frame.request["automatic"], "unknownGeneration":frame.unknown_generation,
        "metadataIdentity":frame.request["captureSource"]["snapshotIdentity"],
        "fullScopeProofHash":bundle::digest(&frame.request["captureSource"]["expectedFullScope"])?,
        "baselineReferenceHash":bundle::digest(&json!(frame.record.baseline))?,
        "selectedIdsHash":bundle::digest(&frame.request["fileIds"])?,
        "deletedIdsHash":bundle::digest(&frame.request["deletedFileIds"])?,
        "originalReferenceHash":bundle::digest(&original_reference)?,
        "captureReceiptHash":bundle::digest(&accepted_receipt)?,
        "frameHash":hash, "name":name, "bytes":bytes,
        "stage":if frame.accepted_receipt.is_some() {"source_receipt_accepted"} else {"metadata_frozen"},
    });
    if compact {
        scope["originalBytes"] = original_reference["bytes"].clone();
    }
    if let Some(bytes) = frame.metadata_bytes {
        scope["metadataBytes"] = json!(bytes);
    }
    Ok(scope)
}

pub(crate) fn verify_reference(store: &dyn TrackingStore, reference: &Value) -> Result<()> {
    model::bounded_json(reference, 64 * 1024)?;
    let name = reference["name"]
        .as_str()
        .context("native frame name is missing")?;
    model::validate_relative(name)?;
    let hash = reference["hash"]
        .as_str()
        .context("native frame hash is missing")?;
    let bytes = reference["bytes"]
        .as_u64()
        .context("native frame size is missing")?;
    ensure!(
        reference["version"] == 1
            && !name.contains('/')
            && name.starts_with("work-")
            && hash.len() == 64
            && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            && bytes > 0
            && bytes <= MAX_BASELINE_BYTES
            && reference["scope"]["name"] == name
            && reference["scope"]["frameHash"] == hash
            && reference["scope"]["bytes"] == bytes
            && store.verify_grant(FRAME_KIND, &reference["scope"], &reference["grant"])?,
        "original native work frame reference is invalid or revoked"
    );
    Ok(())
}

fn read_private(shared: &Shared, reference: &Value, max: u64) -> Result<Vec<u8>> {
    let name = reference["name"]
        .as_str()
        .context("private native reference name is missing")?;
    model::validate_relative(name)?;
    ensure!(
        !name.contains('/'),
        "private native reference must be a single safe leaf"
    );
    let root = SafeRoot::open(&shared.policy.bundle_dir())?;
    let (file, stamp) = root.read_file(name)?;
    ensure!(
        stamp.size <= max,
        "private native document exceeds recovery bound"
    );
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == stamp.size
            && blake3::hash(&bytes).to_hex().as_str() == reference["hash"].as_str().unwrap_or(""),
        "private native document failed exact hash/length verification"
    );
    if let Some(expected) = reference["bytes"].as_u64() {
        ensure!(
            stamp.size == expected,
            "private native document reference length changed"
        );
    }
    root.verify_file(name, &stamp)?;
    Ok(bytes)
}

fn write_frame(shared: &Shared, frame: &FrozenFrame) -> Result<Value> {
    let available = shared
        .frozen_frames
        .lock()
        .map_err(|_| anyhow::anyhow!("native frame quota poisoned"))?
        .remaining(&FrameQuota::destination_key(
            &frame.record.id,
            frame.record.provider_id.as_deref(),
        ))?;
    let safe = SafeRoot::open(&shared.policy.bundle_dir())?;
    let name = format!("work-{}.json", uuid::Uuid::new_v4());
    let limit = "native frozen work exceeds 128 MiB";
    let available = available
        .checked_sub(frame.metadata_bytes.unwrap_or(0))
        .context(limit)?;
    // Both stages share the same original immutable inventory.
    let emitted = if let Some(original) = &frame.original_reference {
        let remaining = available
            .checked_sub(original["bytes"].as_u64().context(limit)?)
            .context(limit)?;
        let acceptance = json!({
            "originalReference": original,
            "acceptedReceipt": frame.accepted_receipt,
            "sourceExpectedManifestAuth": frame.source_expected_manifest_auth,
        });
        crate::sidecar::write_json_measured(&safe, &name, &acceptance, remaining, limit)?
    } else {
        crate::sidecar::write_json_measured(&safe, &name, frame, available, limit)?
    };
    let (bytes, hash) = (emitted.bytes, emitted.hash);
    let scope = frame_scope(
        frame,
        &name,
        &hash,
        bytes,
        frame.original_reference.is_some(),
    )?;
    let grant = shared.store.issue_grant(FRAME_KIND, &scope)?;
    let reference =
        json!({"version":1,"name":name,"hash":hash,"bytes":bytes,"scope":scope,"grant":grant});
    verify_reference(shared.store.as_ref(), &reference)?;
    Ok(reference)
}

fn read_initial(shared: &Shared, bytes: &[u8]) -> Result<FrozenFrame> {
    let mut frame: FrozenFrame = serde_json::from_slice(bytes)?;
    if frame.version == 2 {
        let source = frame
            .record
            .bundle_index_source
            .as_ref()
            .context("original native work index is missing")?;
        let index = &source.index;
        ensure!(
            index.name.starts_with("index-")
                && !index.name.contains(['/', '\\'])
                && index.hash == frame.request["captureSource"]["snapshotIdentity"],
            "original work index differs from the frozen selection"
        );
        let root = SafeRoot::open(&shared.policy.bundle_dir())?;
        let bytes = bundle::read_sidecar_bytes(&root, index)?;
        ensure!(
            frame.metadata_bytes == Some(bytes.len() as u64),
            "original work index length changed"
        );
        frame.metadata = Arc::new(serde_json::from_slice(&bytes)?);
    }
    Ok(frame)
}

fn read_frame(shared: &Shared, reference: &Value) -> Result<FrozenFrame> {
    let bytes = read_private(shared, reference, MAX_BASELINE_BYTES)?;
    let Some(original_bytes) = reference["scope"]["originalBytes"].as_u64() else {
        return read_initial(shared, &bytes);
    };
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Acceptance {
        original_reference: Value,
        accepted_receipt: Value,
        source_expected_manifest_auth: Value,
    }
    let accepted: Acceptance = serde_json::from_slice(&bytes)?;
    let original = accepted.original_reference;
    // Its nonce may have rotated. The accepted MAC covers the original
    // reference through the hash of the entire acceptance document.
    ensure!(
        original["bytes"] == original_bytes && original["scope"]["stage"] == "metadata_frozen",
        "invalid original metadata frame reference"
    );
    let mut frame = read_initial(shared, &read_private(shared, &original, original_bytes)?)?;
    frame.original_reference = Some(original);
    frame.accepted_receipt = Some(accepted.accepted_receipt);
    frame.source_expected_manifest_auth = Some(accepted.source_expected_manifest_auth);
    Ok(frame)
}

pub(crate) fn readback_reference(
    store: &dyn TrackingStore,
    record: &TrackedSoftware,
) -> Result<()> {
    let actual = store
        .read_record(&record.id)?
        .context("native work record readback is missing")?;
    verify_committed_record(record, actual)
}

pub(crate) fn save_work_record(store: &dyn TrackingStore, record: &TrackedSoftware) -> Result<()> {
    let actual = store.save_work_record(&serde_json::to_value(record)?)?;
    verify_committed_record(record, actual)
}

fn verify_committed_record(record: &TrackedSoftware, actual: Value) -> Result<()> {
    model::bounded_json(&actual, 3 * 1024 * 1024)?;
    let actual: TrackedSoftware = serde_json::from_value(actual)?;
    actual.validate()?;
    ensure!(
        actual.pending_work == record.pending_work
            && actual.backup_destinations == record.backup_destinations
            && actual.tracking_scope() == record.tracking_scope()
            && actual.tracking_grant == record.tracking_grant
            && actual.autosave_scope() == record.autosave_scope()
            && actual.autosave_grant == record.autosave_grant
            && actual.unknown_generation == record.unknown_generation
            && actual.dirty_generation == record.dirty_generation
            && actual.baseline.as_ref().map(|reference| (
                &reference.name,
                &reference.hash,
                &reference.grant
            )) == record.baseline.as_ref().map(|reference| (
                &reference.name,
                &reference.hash,
                &reference.grant
            ))
            && actual.baseline_full_scope == record.baseline_full_scope,
        "durable original native work reference was not preserved by state persistence"
    );
    Ok(())
}

pub(crate) fn persist_initial(shared: &Shared, app: &mut Runtime, request: &Value) -> Result<()> {
    let pending = app
        .pending
        .as_ref()
        .context("original native work is missing")?;
    let source = app
        .record
        .bundle_index_source
        .as_ref()
        .context("original native work requires a materialized current index")?;
    ensure!(
        app.record.tracked
            && source.snapshot_identity == pending.frozen_metadata_identity
            && source.index.hash == pending.frozen_metadata_identity,
        "original native work metadata does not match its materialized index"
    );
    // Check CURRENT-index authority before issuing the independent work-frame
    // grant. Later reindexing may legitimately rotate these index nonces; the
    // original frame must not depend on their continued validity.
    source.verify_reference_grants(&app.record.tracking_scope(), shared.store.as_ref())?;
    let metadata_bytes = match source.snapshot_bytes {
        Some(bytes) => bytes,
        None => {
            SafeRoot::open(&shared.policy.bundle_dir())?
                .file_metadata(&source.index.name)?
                .size
        }
    };
    let mut record = app.record.for_destination(pending.provider());
    record.pending_work = None;
    let mut destination = record.clone();
    let frame = Arc::new(FrozenFrame {
        version: 2,
        origin_token: uuid::Uuid::new_v4().to_string(),
        instance_nonce: shared.instance_nonce.clone(),
        request: request.clone(),
        record,
        metadata: pending.captured.clone(),
        metadata_bytes: Some(metadata_bytes),
        event_epoch: pending.event_epoch,
        uncertainty_epoch: pending.uncertainty_epoch,
        unknown_generation: pending.unknown_generation,
        original_reference: None,
        accepted_receipt: None,
        source_expected_manifest_auth: None,
    });
    let reference = write_frame(shared, &frame)?;
    destination.pending_work = Some(reference);
    app.record.update_destination(&destination)?;
    app.pending.as_mut().unwrap().original_frame = Some(frame);
    Ok(())
}

pub(crate) fn persist_accepted(
    shared: &Shared,
    app: &Runtime,
    record: &mut TrackedSoftware,
    sealed: &Value,
    source_auth: &Value,
) -> Result<Option<Arc<FrozenFrame>>> {
    ensure!(
        sealed.is_object() && sealed["scope"].is_object(),
        "accepted source receipt must not be null or untyped JSON"
    );
    let Some(original) = app
        .pending
        .as_ref()
        .and_then(|pending| pending.original_frame.as_ref())
    else {
        return Ok(None); // Existing legacy non-native capture API has no frame.
    };
    let mut frame = (**original).clone(); // Snapshot Arc, not a duplicated tree.
    if frame.original_reference.is_none() {
        let provider = frame
            .record
            .provider_id
            .as_deref()
            .context("original provider is missing")?;
        frame.original_reference = app.record.pending_for(provider).cloned();
    }
    frame.accepted_receipt = Some(sealed.clone());
    ensure!(
        sealed["scope"]["sourceExpectedManifestAuthHash"] == bundle::digest(source_auth)?,
        "compact source envelope does not match the actual accepted receipt"
    );
    frame.source_expected_manifest_auth = Some(source_auth.clone());
    let frame = Arc::new(frame);
    record.pending_work = Some(write_frame(shared, &frame)?);
    Ok(Some(frame))
}

fn verify_authority(shared: &Shared, app: &Runtime, frame: &FrozenFrame) -> Result<()> {
    ensure!(
        !app.scheduler.paused
            && app.record.tracking_scope() == frame.record.tracking_scope()
            && app.record.tracking_grant == frame.record.tracking_grant
            && shared.verify_tracking_record(&frame.record)?,
        "original root/provider/instance/source authority was changed or revoked"
    );
    if let Some(reference) = &frame.record.baseline {
        ensure!(
            shared.store.verify_grant(
                "tracking_baseline",
                &frame
                    .record
                    .baseline_scope(&reference.name, &reference.hash),
                &reference.grant
            )?,
            "original baseline reference was revoked"
        );
    }
    if frame.request["automatic"] == true {
        ensure!(
            app.record.autosave
                && app.record.autosave_scope() == frame.record.autosave_scope()
                && app.record.autosave_grant == frame.record.autosave_grant
                && frame
                    .record
                    .autosave_grant
                    .as_ref()
                    .is_some_and(|grant| shared
                        .store
                        .verify_grant("autosave", &frame.record.autosave_scope(), grant)
                        .unwrap_or(false)),
            "original automatic source authority was revoked"
        );
    }
    let provider = frame
        .record
        .provider_id
        .as_deref()
        .context("original provider is missing")?;
    ensure!(
        shared.store.provider_writable(provider)?,
        "original provider is no longer writable"
    );
    let current = app
        .record
        .pending_for(provider)
        .context("original work is no longer pending")?;
    ensure!(
        current["scope"]["originToken"] == frame.origin_token
            && current["scope"]["workId"] == frame.request["workId"]
            && current["scope"]["generation"] == frame.request["generation"],
        "original native work reference was replaced or retired"
    );
    for root in &frame.record.roots {
        scan::PinnedRoot::open(root)?.check()?; // Metadata-only no-follow identity, no walk.
    }
    shared.check_running()
}

fn validate_frame(shared: &Shared, frame: &FrozenFrame) -> Result<()> {
    ensure!(
        matches!(frame.version, 1 | 2)
            && frame.record.pending_work.is_none()
            && frame.record.backup_destinations.is_empty(),
        "invalid recursive native work frame"
    );
    frame.record.validate()?;
    ensure!(
        frame.record.tracked && frame.record.bundle_index_source.is_some(),
        "original work was not materialized by an actual authenticated index"
    );
    // This function is called only AFTER verify_reference(), exact private-file
    // hash/length verification (or reuse of an already authenticated in-process
    // frame), and frame_scope() equality. Its original metadata/record are
    // authenticated by tracking_frozen_work, NOT by a still-current index nonce.
    // A newer real scan must not force re-signing/replacing the original work.
    let source = frame.record.bundle_index_source.as_ref().unwrap();
    // V2's exact serialized bytes were hashed by read_sidecar_bytes.
    let metadata_identity = if frame.version == 2 {
        source.index.hash.clone()
    } else {
        frame.metadata.identity()?
    };
    ensure!(
        source.version == 1
            && source.tracking_scope_hash == bundle::digest(&frame.record.tracking_scope())?
            && source.snapshot_identity == metadata_identity
            && source.index.hash == metadata_identity,
        "authenticated original frame index/metadata binding was altered"
    );
    ensure!(
        frame
            .original_reference
            .as_ref()
            .is_none_or(Value::is_object)
            && frame.accepted_receipt.as_ref().is_none_or(Value::is_object)
            && frame
                .source_expected_manifest_auth
                .as_ref()
                .is_none_or(Value::is_object),
        "original native reference/accepted receipt cannot be Some(null)"
    );
    if let Some(source) = &frame.source_expected_manifest_auth {
        model::bounded_serialized(source, 128 * 1024)?;
        let source_hash = bundle::digest(source)?;
        let sealed = frame
            .accepted_receipt
            .as_ref()
            .context("frozen compact source envelope has no accepted receipt")?;
        ensure!(
            sealed["scope"]["sourceExpectedManifestAuthHash"] == source_hash,
            "frozen compact source envelope is not bound to its authenticated accepted receipt"
        );
    }
    frame.metadata.validate(&frame.record.roots)?;
    let request = &frame.request;
    model::validate_id(
        request["workId"]
            .as_str()
            .context("original work ID is missing")?,
    )?;
    let generation = request["generation"]
        .as_u64()
        .context("original generation is missing")?;
    ensure!(
        generation <= frame.record.dirty_generation
            && request["softwareId"] == frame.record.id
            && request["appId"] == json!(frame.record.app_id)
            && request["providerId"] == json!(frame.record.provider_id)
            && request["sourceIdentity"] == json!(frame.record.source_identity)
            && request["roots"]
                == json!(frame
                    .record
                    .roots
                    .iter()
                    .map(scan::root_request)
                    .collect::<Vec<_>>())
            && request["authorization"]["trackingScope"] == frame.record.tracking_scope()
            && request["authorization"]["trackingGrant"] == frame.record.tracking_grant
            && request["captureSource"]["snapshotIdentity"] == metadata_identity,
        "original native work payload no longer matches its frozen metadata/authority"
    );
    let ids = selected(frame)?;
    let current = request["fileIds"].as_array().unwrap();
    ensure!(
        current.iter().all(|id| id
            .as_str()
            .is_some_and(|id| frame.metadata.nodes.contains_key(id)))
            && request["deletedFileIds"]
                .as_array()
                .unwrap()
                .iter()
                .all(|id| id
                    .as_str()
                    .is_some_and(|id| !frame.metadata.nodes.contains_key(id))),
        "original node/deletion selection was altered"
    );
    let full = request["captureSource"]["selectionKind"] == "full_scope";
    if full {
        ensure!(
            current.len() == frame.metadata.nodes.len(),
            "original full scope omits indexed nodes"
        );
        let proof = &request["captureSource"]["expectedFullScope"];
        ensure!(
            proof["scope"]["workId"] == request["workId"]
                && proof["scope"]["generation"] == generation
                && proof["scope"]["metadataIdentity"]
                    == request["captureSource"]["snapshotIdentity"]
                && proof["scope"]["trackingScopeHash"]
                    == bundle::digest(&frame.record.tracking_scope())?
                && proof["scope"]["deletedNodeIdsHash"]
                    == bundle::digest(&request["deletedFileIds"])?
                && proof["scope"]["expectedNodeIdsHash"] == bundle::digest(&request["fileIds"])?
                && shared.store.verify_grant(
                    "tracking_full_capture",
                    &proof["scope"],
                    &proof["grant"]
                )?,
            "original full-scope omission authority is invalid or revoked"
        );
    } else {
        ensure!(
            request["captureSource"]["selectionKind"] == "selected_nodes"
                && request["deletedFileIds"].as_array().unwrap().is_empty()
                && !ids.is_empty()
                && request["captureSource"]["expectedFullScope"].is_null(),
            "original partial work cannot authorize omissions or widen to full scope"
        );
    }
    Ok(())
}

impl NativeFrozenWork {
    /// Bounded borrowed metadata from the already authenticated frozen frame.
    pub fn typed_node_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<crate::metadata_index::NativeMetadataNode<'_>>> {
        ensure!(
            limit > 0 && limit <= MAX_PAGE,
            "original node page limit must be 1..=500"
        );
        let ids = self.frame.request["fileIds"]
            .as_array()
            .context("original selection missing")?;
        ensure!(offset <= ids.len(), "original node page exceeds selection");
        let end = offset.saturating_add(limit).min(ids.len());
        ids[offset..end]
            .iter()
            .map(|id| {
                let id = id.as_str().context("original node ID missing")?;
                let node = self
                    .frame
                    .metadata
                    .nodes
                    .get(id)
                    .context("original frozen node disappeared")?;
                crate::metadata_index::typed_metadata_node(id, node)
            })
            .collect()
    }
    /// Borrow the authenticated selection's keys without projecting full nodes
    /// through JSON. The frame owns the strings for the duration of the visit.
    pub fn visit_selected_paths(
        &self,
        mut visit: impl FnMut(&str, &str) -> Result<()>,
    ) -> Result<()> {
        for id in self.frame.request["fileIds"]
            .as_array()
            .context("original selection missing")?
        {
            let node = self
                .frame
                .metadata
                .nodes
                .get(id.as_str().context("original node ID missing")?)
                .context("original frozen node disappeared")?;
            visit(&node.root_id, &node.path)?;
        }
        Ok(())
    }
    /// Exact original private materialized record, including original policy
    /// bindings. Source registration only; never an IPC/UI DTO.
    pub fn record(&self) -> Result<Value> {
        Ok(serde_json::to_value(&self.frame.record)?)
    }
    /// Native-only exact queued request; no renderer may receive this authority.
    pub fn request(&self) -> &Value {
        &self.frame.request
    }
    pub fn work(&self) -> Result<Value> {
        Ok(self.request().clone())
    }
    /// Locator/authentication for the prior ACTUAL source receipt. This alone
    /// cannot instantiate a receipt or prove a COMMITTED source operation.
    pub fn accepted_receipt(&self) -> Result<Option<Value>> {
        Ok(self.frame.accepted_receipt.clone())
    }
    pub fn header(&self) -> Result<Value> {
        Ok(json!({
            "softwareId":self.frame.record.id, "workId":self.frame.request["workId"],
            "generation":self.frame.request["generation"],
            "metadataIdentity":self.frame.request["captureSource"]["snapshotIdentity"],
            "trackingScopeHash":self.reference["scope"]["trackingScopeHash"],
            "unknownGeneration":self.frame.unknown_generation,
            "fullScope":self.frame.request["captureSource"]["selectionKind"] == "full_scope",
            "nodeCount":self.frame.request["fileIds"].as_array().unwrap().len(),
            "frameReference":self.reference, "hasAcceptedReceipt":self.frame.accepted_receipt.is_some(),
            "historicalOnly":true, "reconciliationRequired":true, "saved":false,
        }))
    }
    pub fn node_page(&self, offset: usize, limit: usize) -> Result<Value> {
        ensure!(
            limit > 0 && limit <= MAX_PAGE,
            "original node page limit must be 1..=500"
        );
        let ids = self.frame.request["fileIds"].as_array().unwrap();
        ensure!(offset <= ids.len(), "original node page exceeds selection");
        let end = offset
            .checked_add(limit)
            .context("original node offset overflow")?
            .min(ids.len());
        let nodes = ids[offset..end]
            .iter()
            .map(|id| {
                let id = id.as_str().context("original node ID is missing")?;
                let node = self
                    .frame
                    .metadata
                    .nodes
                    .get(id)
                    .context("original frozen node disappeared")?;
                receipt::indexed_metadata_node(id, node)
            })
            .collect::<Result<Vec<_>>>()?;
        let page = json!({"nodes":nodes,"offset":offset,"nextOffset":if end < ids.len() {Some(end)} else {None},
            "metadataIdentity":self.frame.request["captureSource"]["snapshotIdentity"],
            "workId":self.frame.request["workId"]});
        model::bounded_serialized(&page, 32 * 1024 * 1024)?;
        Ok(page)
    }
    pub fn full_scope_evidence(&self) -> Result<Value> {
        ensure!(
            self.frame.request["captureSource"]["selectionKind"] == "full_scope",
            "selected original work is not full-scope authority"
        );
        let record = &self.frame.record;
        let deleted = self.frame.request["deletedFileIds"].as_array().unwrap().iter().map(|id| {
            let id = id.as_str().context("original deleted ID is missing")?;
            let node = self.baseline.as_ref().and_then(|baseline| baseline.nodes.get(id))
                .context("original omission was not in the authenticated original baseline")?;
            Ok(json!({"id":id,"rootId":node.root_id,"path":node.path,"kind":node.kind(),"size":node.size,
                "stamp":node.stamp,"metadata":node.metadata,"fileHash":node.hash,
                "linkTargetHash":node.link.as_ref().map(|link|blake3::hash(link.target.as_bytes()).to_hex().to_string())}))
        }).collect::<Result<Vec<_>>>()?;
        let value = json!({
            "version":1,"workId":self.frame.request["workId"],"generation":self.frame.request["generation"],
            "softwareId":record.id,"providerId":record.provider_id,"sourceIdentity":record.source_identity,
            "metadataIdentity":self.frame.request["captureSource"]["snapshotIdentity"],
            "fullScope":true,"completeFileList":true,"keepsVersionHistory":true,
            "coverageScope":"approved_evidenced_roots_only",
            "coverage":record.bundle_index_source.as_ref().map(|source|&source.coverage),
            "expectedFullScope":self.frame.request["captureSource"]["expectedFullScope"],
            "authorization":self.frame.request["authorization"],"roots":self.frame.request["roots"],
            "rootMetadata":self.frame.metadata.root_metadata,"rootStamps":self.frame.metadata.root_stamps,
            "deletedFileIds":self.frame.request["deletedFileIds"],"deletedNodes":deleted,
            "baseline":{"kind":if self.baseline.is_none() {"none"} else if record.baseline_full_scope {"full"} else {"partial"},
                "snapshotIdentity":record.baseline.as_ref().map(|reference|&reference.hash),
                "reference":record.baseline,"scope":record.baseline.as_ref().map(|reference|record.baseline_scope(&reference.name,&reference.hash))},
            "autoEnrollment":record.auto_enrollment.as_ref().map(|enrollment|json!({
                "policyScope":enrollment.policy_scope,"policyGrant":enrollment.policy_grant,
                "discoveryScope":enrollment.discovery_scope,"discoveryGrant":enrollment.discovery_grant})),
        });
        model::bounded_serialized(&value, MAX_BASELINE_BYTES)?;
        Ok(value)
    }
    pub fn revalidate(&self) -> Result<()> {
        let shared = self
            .shared
            .upgrade()
            .context("original work tracker is unavailable")?;
        shared.check_running()?;
        let mut apps = shared.apps()?;
        let app = apps
            .get_mut(&self.frame.record.id)
            .context("original software is missing")?;
        shared.validate_tracking(app)?;
        verify_authority(&shared, app, &self.frame)
    }
}

impl Tracker {
    pub fn original_work(
        &self,
        software_id: &str,
        work_id: &str,
        generation: u64,
        tracking_scope_hash: &str,
    ) -> Result<Arc<NativeFrozenWork>> {
        self.shared.check_running()?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("original software is missing")?;
        self.shared.validate_tracking(app)?;
        let reference = app
            .record
            .pending_references()
            .find(|reference| reference["scope"]["workId"] == work_id)
            .context("legacy/original work has no exact durable native frame; reconciliation is required")?
            .clone();
        verify_reference(self.shared.store.as_ref(), &reference)?;
        ensure!(
            reference["scope"]["softwareId"] == software_id
                && reference["scope"]["workId"] == work_id
                && reference["scope"]["generation"] == generation
                && reference["scope"]["trackingScopeHash"] == tracking_scope_hash,
            "original frame is not the exact requested work/generation/root authority"
        );
        readback_reference(self.shared.store.as_ref(), &app.record)?;
        let cached = self
            .shared
            .frozen_frames
            .lock()
            .map_err(|_| anyhow::anyhow!("native frame quota poisoned"))?
            .loaded
            .get(work_id)
            .and_then(Weak::upgrade);
        if let Some(cached) = cached {
            if cached.reference == reference {
                verify_authority(&self.shared, app, &cached.frame)?;
                return Ok(cached);
            }
        }
        let frame = if let Some(frame) = app
            .pending
            .as_ref()
            .filter(|pending| pending.work_id == work_id)
            .and_then(|pending| pending.original_frame.as_ref())
        {
            frame.clone()
        } else {
            let frame = Arc::new(read_frame(&self.shared, &reference)?);
            ensure!(
                frame_scope(
                    &frame,
                    reference["name"].as_str().unwrap(),
                    reference["hash"].as_str().unwrap(),
                    reference["bytes"].as_u64().unwrap(),
                    reference["scope"].get("originalBytes").is_some(),
                )? == reference["scope"],
                "original frame signature binding changed"
            );
            validate_frame(&self.shared, &frame)?;
            frame
        };
        // In-process frames come from persist_initial/receipt acceptance.
        // Decode and validate the serialized inventory only on actual restart.
        verify_authority(&self.shared, app, &frame)?;
        let same_original_baseline = app
            .record
            .baseline
            .as_ref()
            .map(|reference| (&reference.name, &reference.hash))
            == frame
                .record
                .baseline
                .as_ref()
                .map(|reference| (&reference.name, &reference.hash));
        let baseline = match (same_original_baseline, &app.baseline) {
            (true, Some(baseline)) => Some(baseline.clone()),
            _ => scan::load_baseline(
                &frame.record,
                self.shared.store.as_ref(),
                &self.shared.policy,
            )?
            .map(Arc::new),
        };
        ensure!(
            frame.record.baseline.is_none() || baseline.is_some(),
            "authenticated original baseline is missing"
        );
        let handle = Arc::new(NativeFrozenWork {
            shared: Arc::downgrade(&self.shared),
            frame,
            reference,
            baseline,
        });
        // Verify actual original omission membership before admitting a source owner.
        if handle.frame.request["captureSource"]["selectionKind"] == "full_scope" {
            let evidence = handle.full_scope_evidence()?;
            let proof = &handle.frame.request["captureSource"]["expectedFullScope"]["scope"];
            ensure!(
                proof["baselineKind"] == evidence["baseline"]["kind"]
                    && proof["baselineIdentity"] == evidence["baseline"]["snapshotIdentity"],
                "original full-scope baseline proof was altered"
            );
        }
        self.shared
            .frozen_frames
            .lock()
            .map_err(|_| anyhow::anyhow!("native frame quota poisoned"))?
            .loaded
            .insert(work_id.to_owned(), Arc::downgrade(&handle));
        Ok(handle)
    }

    /// Restore ONLY the original native work and an actual immutable source
    /// receipt. Caller drains its source owner before entering this method.
    /// This is not a new upload admission, capture, or JSON recovery protocol.
    pub fn resume_pending(
        &self,
        original: Arc<NativeFrozenWork>,
        receipt: Arc<dyn NativeCaptureReceipt>,
    ) -> Result<Value> {
        ensure!(
            original.shared.ptr_eq(&Arc::downgrade(&self.shared)),
            "original native work belongs to another tracker instance"
        );
        original.revalidate()?;
        ensure!(
            receipt.immutable_prepared_capture(),
            "original recovery requires a real authenticated immutable source checkpoint"
        );
        receipt.revalidate()?; // Actual source/key/preparation proof, never Tracker predictions.
        let evidence = receipt.evidence()?;
        let source_auth = receipt::compact_source_auth(&evidence)?;
        model::bounded_serialized(&evidence, MAX_BASELINE_BYTES)?;
        let frame = &original.frame;
        let provider = frame
            .record
            .provider_id
            .as_deref()
            .context("original provider is missing")?;
        let captured = Arc::new(capture_from_original(frame, &evidence)?);
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(&frame.record.id)
            .context("original software is missing")?;
        self.shared.validate_tracking(app)?;
        verify_authority(&self.shared, app, frame)?;
        if let Some(pending) = &app.pending {
            ensure!(
                pending.work_id == frame.request["workId"].as_str().unwrap()
                    && pending.generation == frame.request["generation"].as_u64().unwrap(),
                "another native work/source owner is still active"
            );
        } else {
            ensure!(
                app.scheduler.flight.is_none(),
                "another native scheduler flight is active"
            );
        }
        let selected = selected(frame)?;
        let files = expected_files(&selected, &captured)?;
        let sealed = if let Some(sealed) = &frame.accepted_receipt {
            authenticate_receipt(&self.shared, frame, &evidence, &captured, sealed)?;
            if let Some(original_auth) = &frame.source_expected_manifest_auth {
                ensure!(
                    original_auth == &source_auth
                        && sealed["scope"]["sourceExpectedManifestAuthHash"]
                            == bundle::digest(original_auth)?,
                    "authenticated original compact source envelope was altered"
                );
            }
            sealed.clone()
        } else {
            let scope = capture_scope(frame, &evidence, &captured)?;
            let grant = self
                .shared
                .store
                .issue_grant("tracking_capture_receipt", &scope)?;
            ensure!(
                self.shared
                    .store
                    .verify_grant("tracking_capture_receipt", &scope, &grant)?,
                "actual recovered source receipt could not be authenticated"
            );
            let reference = receipt::persist_receipt(
                &evidence,
                &scope,
                &frame.record,
                self.shared.store.as_ref(),
                &self.shared.policy,
            )?;
            json!({"scope":scope,"grant":grant,"reference":reference})
        };
        // A prior acknowledgement may have persisted the historical baseline
        // before losing its terminal response. Accept only that EXACT outcome,
        // not an unrelated/newer baseline or a plaintext DB completion flag.
        let mut destination = app.record.for_destination(provider);
        let same_original_baseline = destination
            .baseline
            .as_ref()
            .map(|reference| (&reference.name, &reference.hash))
            == frame
                .record
                .baseline
                .as_ref()
                .map(|reference| (&reference.name, &reference.hash));
        if !same_original_baseline {
            let expected = confirmed_snapshot(
                frame.request["captureSource"]["selectionKind"] == "full_scope",
                original.baseline.as_deref(),
                &captured,
                &selected,
            );
            let baseline = if app.record.provider_id.as_deref() == Some(provider) {
                app.baseline.clone()
            } else {
                scan::load_baseline(
                    &destination,
                    self.shared.store.as_ref(),
                    &self.shared.policy,
                )?
                .map(Arc::new)
            }
            .context("current historical baseline is unavailable")?;
            let reference = destination
                .baseline
                .as_ref()
                .context("current historical baseline reference is missing")?;
            ensure!(baseline == expected
                && destination.capture_receipt.as_ref() == Some(&sealed)
                && self.shared.store.verify_grant("tracking_baseline",
                    &destination.baseline_scope(&reference.name,&reference.hash),&reference.grant)?,
                "current baseline is neither the original nor this exact authenticated historical result");
        }
        receipt.revalidate()?;
        let mut record = app.record.clone();
        let mut accepted = (**frame).clone();
        if accepted.original_reference.is_none() {
            accepted.original_reference = Some(original.reference.clone());
        }
        accepted.accepted_receipt = Some(sealed.clone());
        accepted.source_expected_manifest_auth = Some(source_auth.clone());
        let accepted = Arc::new(accepted);
        if frame.accepted_receipt.is_none() {
            destination.pending_work = Some(write_frame(&self.shared, &accepted)?);
        }
        destination.capture_receipt = Some(sealed.clone());
        record.update_destination(&destination)?;
        // Updating authenticated local sidecars may use only the actual cached
        // current index. Never replace today's current index with the old work.
        if let Some(current) = &app.current {
            record.bundle_index_source = Some(bundle::write_index(
                current,
                &record,
                self.shared.store.as_ref(),
                &self.shared.policy,
            )?);
        }
        let unknown = app
            .record
            .unknown_generation
            .checked_add(1)
            .context("native recovery unknown generation exhausted")?;
        let dirty = app
            .scheduler
            .dirty_generation
            .max(frame.request["generation"].as_u64().unwrap())
            .checked_add(1)
            .context("native recovery dirty generation exhausted")?;
        record.unknown_generation = unknown;
        record.dirty_generation = dirty;
        record.dirty = true;
        record.status = "uploading".into();
        record.error = None;
        save_work_record(self.shared.store.as_ref(), &record)?;
        let pins = frame
            .record
            .roots
            .iter()
            .map(scan::PinnedRoot::open)
            .collect::<Result<Vec<_>>>()?;
        for pin in &pins {
            pin.check()?;
        }
        let generation = frame.request["generation"].as_u64().unwrap();
        let work_id = frame.request["workId"].as_str().unwrap().to_owned();
        app.scheduler.dirty_generation = dirty;
        app.scheduler.require_reconcile();
        app.scheduler.content_dirty = true;
        app.scheduler.flight = Some(Flight {
            work_id: work_id.clone(),
            generation,
        });
        app.force_hash = true;
        app.record = record;
        app.pending = Some(Pending {
            work_id: work_id.clone(),
            generation,
            captured,
            selected,
            full_scope: frame.request["captureSource"]["selectionKind"] == "full_scope",
            event_epoch: frame.event_epoch,
            uncertainty_epoch: frame.uncertainty_epoch,
            scope: frame.record.autosave_scope(),
            receipt: Some(receipt),
            receipt_evidence: Some(sealed.clone()),
            source_expected_manifest_auth: Some(source_auth),
            awaiting_receipt: false,
            frozen_metadata_identity: frame.request["captureSource"]["snapshotIdentity"]
                .as_str()
                .unwrap()
                .to_owned(),
            full_scope_proof: frame.request["captureSource"]["expectedFullScope"]
                .as_object()
                .map(|_| frame.request["captureSource"]["expectedFullScope"].clone()),
            source_pins: pins,
            automatic: frame.request["automatic"] == true,
            deleted: frame.request["deletedFileIds"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| id.as_str().unwrap().to_owned())
                .collect(),
            immutable_prepared_capture: true,
            frozen_authorization: frame.request["authorization"].clone(),
            frozen_baseline: original.baseline.clone(),
            frozen_baseline_reference: frame.record.baseline.clone(),
            frozen_baseline_scope: frame.record.baseline.as_ref().map(|reference| {
                frame
                    .record
                    .baseline_scope(&reference.name, &reference.hash)
            }),
            frozen_baseline_full_scope: frame.record.baseline_full_scope,
            unknown_generation: frame.unknown_generation,
            original_frame: Some(accepted),
            recovered: true,
        });
        self.shared
            .frozen_frames
            .lock()
            .map_err(|_| anyhow::anyhow!("native frame quota poisoned"))?
            .install(&app.record.id, app.record.pending_for(provider).unwrap())?;
        Ok(json!({
            "workId":work_id,"generation":generation,"originalWorkRestored":true,
            "historicalOnly":true,"reconciliationRequired":true,
            "captureSource":{
                "stage":"native_capture_receipt_accepted",
                "snapshotIdentity":frame.request["captureSource"]["snapshotIdentity"],
                "expectedFiles":files,"captureReceipt":sealed,
                "sourceExpectedManifestAuth":evidence["sourceExpectedManifestAuth"],
                "expectedFullScope":frame.request["captureSource"]["expectedFullScope"],
                "consistency":"validated_stable_files_not_application_atomic","keepsLocalCopy":true,
            },
        }))
    }
}

fn capture_from_original(frame: &FrozenFrame, evidence: &Value) -> Result<Snapshot> {
    ensure!(
        evidence["workId"] == frame.request["workId"]
            && evidence["metadataIdentity"] == frame.request["captureSource"]["snapshotIdentity"],
        "actual source receipt is not for the exact original work/metadata"
    );
    model::validate_id(
        evidence["sourceSnapshotId"]
            .as_str()
            .context("actual source snapshot ID is missing")?,
    )?;
    ensure!(
        evidence["sourceExpectedManifestAuth"]
            .as_object()
            .is_some_and(|value| !value.is_empty()),
        "actual source manifest authentication is missing"
    );
    let nodes = evidence["nodes"]
        .as_array()
        .context("actual source captured nodes are missing")?;
    let ids = selected(frame)?;
    ensure!(
        nodes.len() == frame.request["fileIds"].as_array().unwrap().len(),
        "actual source did not prepare the exact original selected file list"
    );
    let mut captured = (*frame.metadata).clone();
    captured.content_captured = true;
    let mut seen = BTreeSet::new();
    for actual in nodes {
        let id = actual["id"]
            .as_str()
            .context("actual source node ID is missing")?;
        ensure!(
            ids.contains(id) && seen.insert(id),
            "actual source widened or duplicated original nodes"
        );
        let node = captured
            .nodes
            .get_mut(id)
            .context("actual source captured a deleted/unselected node")?;
        let stamp: FileStamp = serde_json::from_value(actual["stamp"].clone())?;
        ensure!(
            actual["rootId"] == node.root_id
                && actual["path"] == node.path
                && actual["kind"] == node.kind()
                && actual["size"] == node.size
                && node.stamp.as_ref() == Some(&stamp),
            "actual source metadata differs from the original frozen native node"
        );
        if let Some(link) = &node.link {
            ensure!(
                actual["linkTargetHash"]
                    == blake3::hash(link.target.as_bytes()).to_hex().to_string(),
                "actual source link differs from original confined link metadata"
            );
        } else if !node.directory {
            let hash = actual["fileHash"]
                .as_str()
                .context("actual source captured hash is missing")?;
            let hash = hash.strip_prefix("blake3:").unwrap_or(hash);
            ensure!(
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    && node.hash.as_deref().is_none_or(|known| known == hash),
                "actual source changed an original known hash or supplied an invalid hash"
            );
            node.hash = Some(hash.to_owned());
        }
    }
    if frame.request["captureSource"]["selectionKind"] == "full_scope" {
        captured.validate_content(&frame.record.roots)?;
    } else {
        captured.validate(&frame.record.roots)?;
    }
    Ok(captured)
}

fn capture_scope(frame: &FrozenFrame, evidence: &Value, captured: &Snapshot) -> Result<Value> {
    let files = expected_files(&selected(frame)?, captured)?;
    Ok(json!({
        "version":1,"workId":frame.request["workId"],"generation":frame.request["generation"],
        "softwareId":frame.record.id,"providerId":frame.record.provider_id,
        "trackingScopeHash":bundle::digest(&frame.record.tracking_scope())?,
        "metadataIdentity":frame.request["captureSource"]["snapshotIdentity"],
        "unknownGeneration":frame.unknown_generation,"capturedSnapshotIdentity":captured.identity()?,
        "expectedFilesHash":bundle::digest(&files)?,"sourceSnapshotId":evidence["sourceSnapshotId"],
        "sourceExpectedManifestAuthHash":bundle::digest(&evidence["sourceExpectedManifestAuth"])?,
        "fullScopeProofHash":bundle::digest(&frame.request["captureSource"]["expectedFullScope"])?,
        "immutablePreparedCapture":true,
    }))
}

fn authenticate_receipt(
    shared: &Shared,
    frame: &FrozenFrame,
    evidence: &Value,
    captured: &Snapshot,
    sealed: &Value,
) -> Result<()> {
    ensure!(
        sealed["scope"] == capture_scope(frame, evidence, captured)?
            && shared.store.verify_grant(
                "tracking_capture_receipt",
                &sealed["scope"],
                &sealed["grant"]
            )?,
        "original actual source receipt scope/hash authentication changed"
    );
    let reference = &sealed["reference"];
    let scope = json!({"version":1,"tracking":frame.record.tracking_scope(),"captureScope":sealed["scope"],
        "name":reference["name"],"hash":reference["hash"]});
    ensure!(
        reference["scope"] == scope
            && shared.store.verify_grant(
                "tracking_capture_receipt_sidecar",
                &scope,
                &reference["grant"]
            )?,
        "original actual source receipt sidecar authentication changed"
    );
    let actual: Value =
        serde_json::from_slice(&read_private(shared, reference, MAX_BASELINE_BYTES)?)?;
    ensure!(
        &actual == evidence,
        "reloaded native source receipt does not match original authenticated preparation"
    );
    Ok(())
}

pub(crate) fn confirmed_snapshot(
    full_scope: bool,
    original: Option<&Snapshot>,
    captured: &Arc<Snapshot>,
    selected: &BTreeSet<String>,
) -> Arc<Snapshot> {
    if full_scope {
        return Arc::clone(captured);
    }
    let mut baseline = original.cloned().unwrap_or_default();
    baseline.content_captured = true;
    for id in selected {
        if let Some(node) = captured.nodes.get(id) {
            baseline.nodes.insert(id.clone(), node.clone());
        } else {
            baseline.nodes.remove(id);
        }
    }
    Arc::new(baseline)
}

/// Retire authority, never files/history. Revoke both lineage references after
/// the record no longer points at them, so completed work is not replayable.
pub(crate) fn commit_completion(
    shared: &Shared,
    app: &mut Runtime,
    mut record: TrackedSoftware,
    scheduler: Scheduler,
) -> Result<()> {
    let pending = app
        .pending
        .as_ref()
        .context("native work is missing during retirement")?;
    let provider = pending.provider().to_owned();
    let work_id = pending.work_id.clone();
    let mut destination = record.for_destination(&provider);
    let reference = destination.pending_work.take();
    if reference.is_some() {
        // Compare the old authority before publishing the new baseline.
        readback_reference(shared.store.as_ref(), &app.record)?;
        record.update_destination(&destination)?;
    }
    let original = pending
        .original_frame
        .as_ref()
        .and_then(|frame| frame.original_reference.clone());
    // Publish baseline, frame retirement and generation together. A crash
    // cannot leave an acknowledged generation pointing at replayable work.
    crate::sync_record_fields(&mut record, &scheduler, app.authorization_paused, false);
    shared.save_runtime_record(app, Some(&record), reference.is_some())?;
    app.record = record;
    app.scheduler = scheduler;
    let Some(reference) = reference else {
        return Ok(());
    };
    shared.store.revoke_grant(FRAME_KIND, &reference["scope"])?;
    if let Some(original) = original {
        shared.store.revoke_grant(FRAME_KIND, &original["scope"])?;
    }
    let mut quota = shared
        .frozen_frames
        .lock()
        .map_err(|_| anyhow::anyhow!("native frame quota poisoned"))?;
    quota.active.remove(&FrameQuota::destination_key(
        &app.record.id,
        Some(&provider),
    ));
    quota.loaded.remove(&work_id);
    Ok(())
}

pub(crate) fn complete_recovered(
    shared: &Shared,
    app: &mut Runtime,
    work_id: &str,
    generation: u64,
    success: bool,
) -> Result<Value> {
    let pending = app
        .pending
        .as_ref()
        .context("original recovered work is missing")?;
    ensure!(
        pending.work_id == work_id && pending.generation == generation,
        "original completion identity changed"
    );
    let provider = pending.provider().to_owned();
    let default = app.record.provider_id.as_deref() == Some(&provider);
    if !success {
        app.scheduler.complete_destination(
            work_id,
            generation,
            false,
            false,
            shared.now(),
            default,
        )?;
        app.pending = None;
        app.force_hash = true;
        shared.persist(app)?;
        return Ok(
            json!({"workId":work_id,"generation":generation,"sourceConfirmed":false,
            "originalWorkRetained":true,"reconciliationRequired":true,"software":app.record.sanitized()}),
        );
    }
    let frame = pending
        .original_frame
        .as_ref()
        .context("original native frame is missing")?;
    verify_authority(shared, app, frame)?;
    receipt::verify_pending_receipt(shared, app, pending)?;
    pending
        .receipt
        .as_ref()
        .unwrap()
        .verify_committed()
        .context("recovered completion requires actual source COMMITTED cryptographic receipt")?;
    let baseline = confirmed_snapshot(
        pending.full_scope,
        pending.frozen_baseline.as_deref(),
        &pending.captured,
        &pending.selected,
    );
    let (total, paths) = shared.backup_baseline_totals(app, &baseline, default)?;
    ensure!(
        total <= MAX_FILES && paths <= model::MAX_PATH_BYTES,
        "historical baseline exceeds global metadata bounds"
    );
    let mut destination = app.record.for_destination(&provider);
    destination.baseline_full_scope = pending.full_scope || pending.frozen_baseline_full_scope;
    destination.baseline = Some(scan::save_baseline(
        &baseline,
        &destination,
        shared.store.as_ref(),
        &shared.policy,
    )?);
    // Historical confirmation only: do not replace today's index or counters.
    let mut record = app.record.clone();
    record.update_destination(&destination)?;
    let mut scheduler = app.scheduler.clone();
    scheduler.complete_destination(work_id, generation, true, false, shared.now(), default)?;
    scheduler.require_reconcile();
    scheduler.content_dirty = true;
    commit_completion(shared, app, record, scheduler)?;
    if default {
        app.baseline = Some(baseline);
        shared.baseline_entries.store(total, Ordering::Release);
        shared.baseline_path_bytes.store(paths, Ordering::Release);
    }
    app.force_hash = true;
    app.pending = None;
    shared.wake();
    Ok(
        json!({"workId":work_id,"generation":generation,"sourceConfirmed":true,
        "historicalBaselineConfirmed":true,"currentGenerationConfirmed":false,
        "reconciliationRequired":true,"software":app.record.sanitized()}),
    )
}

#[cfg(test)]
mod quota_tests {
    use super::*;
    #[test]
    fn native_frame_quota_and_optional_mac_domains_are_bounded_and_canonical() {
        // Quota arithmetic only, not invented native files or cloud counts.
        let mut quota = FrameQuota::default();
        for index in 0..MAX_FRAMES {
            quota.active.insert(format!("scope-{index}"), 1);
        }
        assert!(quota.check("one-too-many", 1).is_err());
        assert!(quota.check("scope-0", 1).is_ok());
        assert!(FrameQuota::default()
            .check("oversize", MAX_BASELINE_BYTES + 1)
            .is_err());
        assert_eq!(canonical_optional_object(&None).unwrap(), Value::Null);
        assert_eq!(
            bundle::digest(&canonical_optional_object(&None).unwrap()).unwrap(),
            bundle::digest(&Value::Null).unwrap()
        );
        assert!(canonical_optional_object(&Some(Value::Null)).is_err());
        assert!(canonical_optional_object(&Some(json!({"scope":{}}))).is_ok());
    }
}
