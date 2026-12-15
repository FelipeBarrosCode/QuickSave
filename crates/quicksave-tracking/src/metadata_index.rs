// SPDX-License-Identifier: GPL-3.0-only
//! Native capability over a real authenticated immutable metadata index.
//! No incoming JSON constructor, source traversal, content read or saved proof.

use crate::{
    bundle::BundleIndexSource,
    model::{
        self, NativeMetadata, Snapshot, TrackedSoftware, MAX_BASELINE_BYTES, MAX_FILES, MAX_PAGE,
        MAX_PATH_BYTES, MAX_SOFTWARE,
    },
    receipt, Runtime, Shared, Tracker,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    sync::{Arc, Weak},
};

const MAX_NATIVE_INDEX_PAGE_BYTES: u64 = 32 * 1024 * 1024;

/// Borrowed current Tracker state available only while the batch admission owns
/// the global apps guard. Views are sorted by software ID and cannot outlive the
/// callback. Calling Tracker or a frozen index from the callback would violate
/// the documented lock order and can deadlock.
pub struct MetadataAdmissionView<'a> {
    app: &'a Runtime,
    index: &'a NativeMetadataIndex,
}

impl<'a> MetadataAdmissionView<'a> {
    pub fn software_id(&self) -> &'a str {
        &self.record().id
    }

    pub fn record(&self) -> &'a TrackedSoftware {
        &self.app.record
    }

    pub fn roots(&self) -> &'a [model::ApprovedRoot] {
        &self.record().roots
    }

    pub fn tracking_scope(&self) -> &'a Value {
        &self.index.tracking_scope
    }

    pub fn tracking_grant(&self) -> &'a Value {
        &self.index.tracking_grant
    }

    pub fn revision_id(&self) -> &'a str {
        &self.index.source.revision_id
    }

    pub fn metadata_identity(&self) -> &'a str {
        &self.index.source.snapshot_identity
    }

    pub fn record_value(&self) -> Result<Value> {
        Ok(serde_json::to_value(self.record())?)
    }

    /// Recheck the census proof inside final admission without reacquiring apps.
    #[cfg(windows)]
    pub fn matches_fresh_windows_index(&self, proof: &FreshWindowsMetadataIndex) -> bool {
        self.index
            .shared
            .upgrade()
            .is_some_and(|shared| proof.matches_current(self.index, &shared, self.app))
    }

    pub fn authority_value(&self) -> Result<Value> {
        let record = self.record();
        Ok(json!({
            "id":record.id, "softwareId":record.id, "appId":record.app_id,
            "sourceIdentity":record.source_identity, "name":record.name,
            "providerId":record.provider_id,
            "roots":record.roots.iter().map(crate::scan::root_request).collect::<Vec<_>>(),
            "scope":self.index.tracking_scope, "grant":self.index.tracking_grant,
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeMetadataNodeKind {
    File,
    Directory,
    Symlink,
}

#[derive(Clone, Copy, Debug)]
pub enum NativeNodeMetadata<'a> {
    Unix {
        mode: u32,
        owner: u32,
        group: u32,
        link_count: u64,
    },
    Windows {
        identity: &'a model::RootIdentity,
        kind: NativeMetadataNodeKind,
        size: u64,
        creation_time: i64,
        last_access_time: i64,
        last_write_time: i64,
        change_time: i64,
        attributes: u32,
        link_count: u32,
        reparse_tag: u32,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct NativeMetadataNode<'a> {
    pub id: &'a str,
    pub root_id: &'a str,
    pub path: &'a str,
    pub kind: NativeMetadataNodeKind,
    pub size: u64,
    pub stamp: &'a quicksave_platform::FileStamp,
    pub metadata: NativeNodeMetadata<'a>,
    pub link_target_hash: Option<[u8; 32]>,
}

#[derive(Debug)]
pub struct NativeMetadataNodePage<'a> {
    pub nodes: Vec<NativeMetadataNode<'a>>,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub node_count: usize,
    pub revision_id: &'a str,
    pub metadata_identity: &'a str,
}

/// An owned *metadata-only* view of an actual materialized Tracker index.
/// It cannot be deserialized or constructed from IPC. Private Arcs and grants
/// retain the original index, while current authority is rechecked on every
/// header/page call. Never treats metadata or a prior content hash as "saved".
///
/// Methods must not be called while the caller holds Tracker's state lock.
pub struct NativeMetadataIndex {
    shared: Weak<Shared>,
    snapshot: Arc<Snapshot>,
    source: BundleIndexSource,
    tracking_scope: Value,
    tracking_grant: Value,
    enrollment_grants: Option<(Value, Value)>,
    admission_record_binding: Value,
    index_identity: String,
    header: Value,
    // One key per 500 nodes, NOT a duplicated 250k-node/ID list. This bounds
    // arbitrary-offset paging to a BTree lookup and at most 999 visited nodes.
    checkpoints: Vec<String>,
    snapshot_bytes: u64,
    binding_bytes: u64,
    path_bytes: usize,
}

/// In-process evidence of the source-qualified, metadata-only Windows census
/// that produced one newly durable index. It proves neither current payload
/// readability nor saved/complete status, and does not replace final admission.
/// Cloning it neither extends the index owner's lifetime nor renews the evidence.
#[cfg(windows)]
#[derive(Clone)]
pub struct FreshWindowsMetadataIndex {
    owner: Weak<NativeMetadataIndex>,
    event_epoch: u64,
    uncertainty_epoch: u64,
    previous_events: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
}

#[cfg(windows)]
impl FreshWindowsMetadataIndex {
    /// Check the exact owner and still-current observed revision. This does no
    /// filesystem reads. Inside Tracker admission use the view's lock-safe check.
    pub fn matches(&self, index: &NativeMetadataIndex) -> bool {
        if !std::ptr::eq(self.owner.as_ptr(), index) {
            return false;
        }
        index.shared.upgrade().is_some_and(|shared| {
            shared.apps().is_ok_and(|apps| {
                index.header["softwareId"]
                    .as_str()
                    .and_then(|id| apps.get(id))
                    .is_some_and(|app| self.matches_current(index, &shared, app))
            })
        })
    }

    fn matches_current(&self, index: &NativeMetadataIndex, shared: &Shared, app: &Runtime) -> bool {
        use std::sync::atomic::Ordering::Acquire;
        std::ptr::eq(self.owner.as_ptr(), index)
            && shared.check_running().is_ok()
            && !app.scheduler.paused
            && !app.record.authorization_pending
            && app.record.tracked
            && app
                .current
                .as_ref()
                .is_some_and(|snapshot| Arc::ptr_eq(snapshot, &index.snapshot))
            && app.record.bundle_index_source.as_ref() == Some(&index.source)
            && app.index_identity.as_deref() == Some(index.index_identity.as_str())
            && index.has_same_authority(&app.record)
            && app.event_epoch.load(Acquire) == self.event_epoch
            && shared.uncertainty_epoch.load(Acquire) == self.uncertainty_epoch
            && self
                .previous_events
                .as_ref()
                .is_none_or(|(events, epoch)| events.load(Acquire) == *epoch)
    }
}

#[derive(Default)]
pub(crate) struct FrozenIndices {
    owners: Vec<Weak<NativeMetadataIndex>>,
}

#[derive(Default)]
struct RetentionBudget {
    nodes: usize,
    bytes: u64,
    paths: usize,
}

impl RetentionBudget {
    fn charge(&mut self, nodes: usize, bytes: u64, paths: usize) -> Result<()> {
        self.nodes = self
            .nodes
            .checked_add(nodes)
            .context("native frozen-index node budget overflow")?;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .context("native frozen-index byte budget overflow")?;
        self.paths = self
            .paths
            .checked_add(paths)
            .context("native frozen-index path budget overflow")?;
        ensure!(
            self.nodes <= MAX_FILES && self.bytes <= MAX_BASELINE_BYTES && self.paths <= MAX_PATH_BYTES,
            "retained native metadata indexes exceed the bounded node/metadata/path budget; release obsolete native owners"
        );
        Ok(())
    }
}

fn admission_record_binding(record: &TrackedSoftware) -> Value {
    json!({
        "id": record.id,
        "appId": record.app_id,
        "sourceIdentity": record.source_identity,
        "name": record.name,
        "providerId": record.provider_id,
        "trackingScope": record.tracking_scope(),
        "trackingGrant": record.tracking_grant,
    })
}

fn metadata_node_kind(node: &model::Node) -> NativeMetadataNodeKind {
    if node.directory {
        NativeMetadataNodeKind::Directory
    } else if node.link.is_some() {
        NativeMetadataNodeKind::Symlink
    } else {
        NativeMetadataNodeKind::File
    }
}

pub(crate) fn typed_metadata_node<'a>(
    id: &'a str,
    node: &'a model::Node,
) -> Result<NativeMetadataNode<'a>> {
    let stamp = node
        .stamp
        .as_ref()
        .context("native metadata index node has no complete stamp")?;
    let metadata = node
        .metadata
        .as_ref()
        .context("native metadata index node has no required metadata")?;
    ensure!(id == node.id(), "native metadata index node ID changed");
    model::validate_relative(&node.path)?;
    metadata.validate(node.kind(), Some(stamp))?;
    let kind = metadata_node_kind(node);
    let metadata = match metadata {
        NativeMetadata::Unix(metadata) => NativeNodeMetadata::Unix {
            mode: metadata.mode,
            owner: metadata.owner,
            group: metadata.group,
            link_count: metadata.link_count,
        },
        NativeMetadata::Windows(metadata) => NativeNodeMetadata::Windows {
            identity: &metadata.identity,
            kind,
            size: metadata.size,
            creation_time: metadata.creation_time,
            last_access_time: metadata.last_access_time,
            last_write_time: metadata.last_write_time,
            change_time: metadata.change_time,
            attributes: metadata.attributes,
            link_count: metadata.link_count,
            reparse_tag: metadata.reparse_tag,
        },
    };
    Ok(NativeMetadataNode {
        id,
        root_id: &node.root_id,
        path: &node.path,
        kind,
        size: node.size,
        stamp,
        metadata,
        link_target_hash: node
            .link
            .as_ref()
            .map(|link| *blake3::hash(link.target.as_bytes()).as_bytes()),
    })
}

impl NativeMetadataIndex {
    /// Canonical source app ID and installation instance ID are distinct.
    /// Always declares VERIFY_REQUIRED, including after restart or uncertainty.
    pub fn header(&self) -> Result<Value> {
        self.revalidate()?;
        Ok(self.header.clone())
    }

    /// Authenticate this owner once and check census currency under the same
    /// apps guard. `None` means the owner is current but its census proof is not.
    /// A revision race under unchanged authority still returns its typed error.
    #[cfg(windows)]
    pub fn fresh_windows_header(&self, proof: &FreshWindowsMetadataIndex) -> Result<Option<Value>> {
        self.with_current(|shared, app| {
            Ok(proof
                .matches_current(self, shared, app)
                .then(|| self.header.clone()))
        })
    }

    /// Borrowed ID-sorted cached nodes without constructing an intermediate JSON
    /// document. The immutable snapshot owns every string/stamp/metadata value;
    /// only the bounded page vector and fixed-size link hashes are allocated.
    /// Collected pages still require metadata admission before publication.
    pub fn typed_node_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<NativeMetadataNodePage<'_>> {
        self.revalidate()?;
        let page = self.frozen_node_page_for_admission(offset, limit)?;
        self.revalidate()?;
        Ok(page)
    }

    /// Read only immutable, historical metadata in preparation for a checked
    /// native commit. This is not live authority: callers must validate before
    /// filesystem access and use metadata admission before any publication.
    pub fn frozen_node_page_for_admission(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<NativeMetadataNodePage<'_>> {
        ensure!(
            limit > 0 && limit <= 512,
            "native metadata admission page limit must be 1..=512"
        );
        let count = self.snapshot.nodes.len();
        ensure!(
            offset <= count,
            "native metadata index offset exceeds node count"
        );
        let mut nodes = Vec::with_capacity(limit.min(count - offset));
        let mut page_bytes = 0_u64;
        if offset < count {
            let checkpoint = self
                .checkpoints
                .get(offset / MAX_PAGE)
                .context("native metadata index checkpoint is unavailable")?;
            for (id, node) in self
                .snapshot
                .nodes
                .range(checkpoint.clone()..)
                .skip(offset % MAX_PAGE)
                .take(limit)
            {
                page_bytes = page_bytes
                    .checked_add(id.len() as u64)
                    .and_then(|bytes| bytes.checked_add(node.root_id.len() as u64))
                    .and_then(|bytes| bytes.checked_add(node.path.len() as u64))
                    // Fixed scalar/stamp/metadata/link-hash envelope. Strings are
                    // charged exactly above and remain owned by the snapshot.
                    .and_then(|bytes| bytes.checked_add(512))
                    .context("native typed metadata page byte count overflow")?;
                ensure!(
                    page_bytes <= MAX_NATIVE_INDEX_PAGE_BYTES,
                    "native typed metadata page exceeds bounded memory"
                );
                nodes.push(typed_metadata_node(id, node)?);
            }
        }
        let next = offset
            .checked_add(nodes.len())
            .context("native index page overflow")?;
        ensure!(
            nodes.len() == limit.min(count - offset),
            "native immutable index page count changed"
        );
        Ok(NativeMetadataNodePage {
            nodes,
            offset,
            next_offset: (next < count).then_some(next),
            node_count: count,
            revision_id: &self.source.revision_id,
            metadata_identity: &self.source.snapshot_identity,
        })
    }

    /// Actual ID-sorted cached nodes, in the same shape as
    /// Tracker::prepared_node_listing. Offset == nodeCount returns an empty
    /// terminal page; larger offsets and limits outside 1..=500 fail explicitly.
    pub fn node_page(&self, offset: usize, limit: usize) -> Result<Value> {
        ensure!(
            limit > 0 && limit <= MAX_PAGE,
            "native metadata index page limit must be 1..=500"
        );
        let count = self.snapshot.nodes.len();
        ensure!(
            offset <= count,
            "native metadata index offset exceeds node count"
        );
        self.revalidate()?;
        let mut nodes = Vec::with_capacity(limit.min(count - offset));
        if offset < count {
            let checkpoint = self
                .checkpoints
                .get(offset / MAX_PAGE)
                .context("native metadata index checkpoint is unavailable")?;
            for (id, node) in self
                .snapshot
                .nodes
                .range(checkpoint.clone()..)
                .skip(offset % MAX_PAGE)
                .take(limit)
            {
                nodes.push(receipt::indexed_metadata_node(id, node)?);
            }
        }
        let next = offset
            .checked_add(nodes.len())
            .context("native index page overflow")?;
        ensure!(
            nodes.len() == limit.min(count - offset),
            "native immutable index page count changed"
        );
        let page = json!({
            "nodes": nodes, "offset": offset,
            "nextOffset": if next < count { Some(next) } else { None },
            "nodeCount": count, "revisionId": self.source.revision_id,
            "metadataIdentity": self.source.snapshot_identity,
            "metadataOnly": true, "fileStateTrust": "VERIFY_REQUIRED",
            "payloadReadability": "not_established",
            "reconciliationRequired": true, "saved": false,
        });
        model::bounded_serialized(&page, MAX_NATIVE_INDEX_PAGE_BYTES)?;
        // A revocation/revision change while serializing a page is failure,
        // never publication of a successful empty/partial native index.
        self.revalidate()?;
        Ok(page)
    }

    /// Cached-record and authenticated reference checks only. No native root
    /// open, filesystem walk, payload read, grant issuance or clean transition.
    /// The service/source root-authority guard separately pins live no-follow
    /// roots before importing graph rows. A cached index can remain valid while
    /// reconciliation is pending: it is ALWAYS source VERIFY_REQUIRED.
    pub fn revalidate(&self) -> Result<()> {
        self.with_current(|_, _| Ok(()))
    }

    /// Hold the actual Tracker revision mutex through the caller's final
    /// workspace admission, DB commit and bookkeeping. This compatibility API
    /// delegates to the genuine batch admission primitive.
    pub fn with_metadata_admission<R>(
        &self,
        commit: impl FnOnce(&Value, &Value) -> Result<R>,
    ) -> Result<R> {
        Self::with_metadata_admission_batch(&[self], |views| {
            let view = views
                .first()
                .context("single native metadata admission view is unavailable")?;
            let record = view.record_value()?;
            let authority = view.authority_value()?;
            commit(&record, &authority)
        })
    }

    /// Atomically admit a bounded set of frozen app revisions under one Tracker
    /// apps lock. Inputs may be in any order; validation and callback views use
    /// deterministic software-ID order. Duplicate apps, mixed Trackers, empty
    /// batches and batches above MAX_SOFTWARE are rejected before locking apps.
    ///
    /// Lock order is Tracker apps -> workspace operation -> workspace state file
    /// -> source DB. The callback must not call Tracker or any frozen index. It
    /// must perform the composed workspace/DB transaction, including a fresh
    /// guarded workspace authority check, and all bookkeeping before returning.
    /// Every native root pin remains retained for
    /// the complete callback.
    pub fn with_metadata_admission_batch<R>(
        indices: &[&NativeMetadataIndex],
        commit: impl FnOnce(&[MetadataAdmissionView<'_>]) -> Result<R>,
    ) -> Result<R> {
        ensure!(
            !indices.is_empty() && indices.len() <= MAX_SOFTWARE,
            "native metadata admission batch must contain 1..=4096 indexes"
        );
        let shared = indices[0]
            .shared
            .upgrade()
            .context("native metadata index tracker is unavailable")?;
        shared.check_running()?;

        let mut requested = Vec::with_capacity(indices.len());
        let mut software_ids = BTreeSet::new();
        for index in indices {
            let owner = index
                .shared
                .upgrade()
                .context("native metadata index tracker is unavailable")?;
            ensure!(
                Arc::ptr_eq(&shared, &owner),
                "native metadata admission cannot mix Tracker instances"
            );
            let software_id = index.header["softwareId"]
                .as_str()
                .context("native index has no software ID")?;
            model::validate_id(software_id)?;
            ensure!(
                software_ids.insert(software_id),
                "native metadata admission contains a duplicate software ID"
            );
            requested.push((software_id, *index));
        }
        requested.sort_unstable_by(|left, right| left.0.cmp(right.0));

        // Exactly one global apps acquisition for the whole batch. Validation is
        // deliberately complete before exposing any view or invoking bookkeeping.
        let mut apps = shared.apps()?;
        for (software_id, _) in &requested {
            let app = apps
                .get_mut(*software_id)
                .context("native metadata index software no longer exists")?;
            shared.validate_tracking(app)?;
            app.record.validate()?;
        }

        let mut pins = Vec::new();
        for (software_id, index) in &requested {
            let app = apps
                .get(*software_id)
                .context("native metadata index software no longer exists")?;
            index.verify_current_after_tracking(&shared, app)?;
            for root in &app.record.roots {
                let pin = crate::scan::PinnedRoot::open(root)?;
                pin.check()?;
                pins.push(pin);
            }
            if let Some(enrollment) = &app.record.auto_enrollment {
                enrollment.check_authenticated_native_bases(&shared.policy)?;
            }
        }
        shared.check_running()?;

        let views = requested
            .iter()
            .map(|(software_id, index)| {
                let app = apps
                    .get(*software_id)
                    .expect("validated native metadata admission member");
                MetadataAdmissionView { app, index }
            })
            .collect::<Vec<_>>();
        commit(&views)
    }

    fn with_current<R>(&self, admitted: impl FnOnce(&Shared, &Runtime) -> Result<R>) -> Result<R> {
        let shared = self
            .shared
            .upgrade()
            .context("native metadata index tracker is unavailable")?;
        shared.check_running()?;
        let mut apps = shared.apps()?;
        let software = self.header["softwareId"]
            .as_str()
            .context("native index has no software ID")?;
        let app = apps
            .get_mut(software)
            .context("native metadata index software no longer exists")?;
        shared.validate_tracking(app)?;
        self.verify_current_after_tracking(&shared, app)?;
        shared.check_running()?;
        admitted(&shared, app)
    }

    fn has_same_authority(&self, record: &TrackedSoftware) -> bool {
        admission_record_binding(record) == self.admission_record_binding
            && record.tracking_scope() == self.tracking_scope
            && record.tracking_grant == self.tracking_grant
            && match (&record.auto_enrollment, &self.enrollment_grants) {
                (Some(current), Some((policy, discovery))) => {
                    &current.policy_grant == policy && &current.discovery_grant == discovery
                }
                (None, None) => true,
                _ => false,
            }
    }

    /// Only after `validate_tracking` on this app under the same apps guard.
    /// Match the frozen scope (including enrollment scope digests) and exact
    /// grants to that authenticated record before classifying a revision race.
    fn verify_current_after_tracking(&self, shared: &Shared, app: &Runtime) -> Result<()> {
        ensure!(
            !app.scheduler.paused && app.record.tracked && app.current.is_some(),
            "native metadata index is unmaterialized, paused or revoked"
        );
        ensure!(
            self.has_same_authority(&app.record),
            "native metadata index identity or original authority changed"
        );

        if app.record.bundle_index_source.as_ref() != Some(&self.source)
            || app.index_identity.as_deref() != Some(self.index_identity.as_str())
        {
            return Err(MetadataIndexRevisionChanged.into());
        }
        self.source
            .verify_reference_grants(&self.tracking_scope, shared.store.as_ref())
    }
}

/// A new cached metadata revision under the SAME freshly verified authority.
/// Never denotes revoked/replaced tracking, roots or policy. Readers may retry
/// one fresh index acquisition, not accept the obsolete index as current.
#[derive(Debug)]
pub struct MetadataIndexRevisionChanged;
impl std::fmt::Display for MetadataIndexRevisionChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native metadata index revision changed under unchanged authority")
    }
}
impl std::error::Error for MetadataIndexRevisionChanged {}

/// Exact same-revision inputs for native source-index preparation. This is a
/// point-in-time observation, not authority to publish without final admission.
pub struct MetadataIndexPreflight {
    pub index: Arc<NativeMetadataIndex>,
    pub record: Value,
    pub authority: Value,
    pub header: Value,
}

impl Tracker {
    /// Authenticate each tracking, enrollment and sidecar grant once and check
    /// the native roots/bases. Return one coherent view rather than independently
    /// reading the record, root authority, frozen index and header. Final
    /// `with_metadata_admission_batch` remains mandatory before publication.
    pub fn preflight_metadata_index(&self, software_id: &str) -> Result<MetadataIndexPreflight> {
        self.shared.check_running()?;
        model::validate_id(software_id)?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown native metadata index software")?;
        self.shared.validate_tracking(app)?;
        crate::sync_record(app);
        let index = self.freeze_current_metadata_index(software_id, app, None)?;
        let mut pins = Vec::with_capacity(app.record.roots.len());
        for root in &app.record.roots {
            let pin = crate::scan::PinnedRoot::open(root)?;
            pin.check()?;
            pins.push(pin);
        }
        if let Some(enrollment) = &app.record.auto_enrollment {
            enrollment.check_authenticated_native_bases(&self.shared.policy)?;
        }
        self.shared.check_running()?;
        let view = MetadataAdmissionView { app, index: &index };
        Ok(MetadataIndexPreflight {
            record: view.record_value()?,
            authority: view.authority_value()?,
            header: index.header.clone(),
            index,
        })
    }

    /// Freeze the real current materialized index for a native source graph
    /// owner. Never scans files, invents a source identity, prepares capture,
    /// issues grants, changes the baseline, or clears pending reconciliation.
    pub fn freeze_metadata_index(&self, software_id: &str) -> Result<Arc<NativeMetadataIndex>> {
        self.shared.check_running()?;
        model::validate_id(software_id)?;
        let mut apps = self.shared.apps()?;
        let app = apps
            .get_mut(software_id)
            .context("unknown native metadata index software")?;
        self.shared.validate_tracking(app)?;
        self.freeze_current_metadata_index(software_id, app, None)
    }

    #[cfg(windows)]
    pub(crate) fn handoff_windows_source_census(
        &self,
        census: crate::bundle::PublishedWindowsSourceCensus<'_>,
    ) -> Option<(Arc<NativeMetadataIndex>, FreshWindowsMetadataIndex)> {
        let (app, event_epoch, uncertainty_epoch, previous_events, analysis) = census.into_parts();
        // Retention/authority failures only remove the optimization. The
        // already-published record remains available to the regular path.
        if !self.shared.verify_tracking_record(&app.record).ok()? {
            return None;
        }
        let index = self
            .freeze_current_metadata_index(&app.record.id, app, analysis)
            .ok()?;
        let proof = FreshWindowsMetadataIndex {
            owner: Arc::downgrade(&index),
            event_epoch,
            uncertainty_epoch,
            previous_events,
        };
        proof
            .matches_current(&index, &self.shared, app)
            .then_some((index, proof))
    }

    // Callers authenticate the current record under apps before entering here.
    // A retained owner never substitutes for fresh tracking or reference grants.
    fn freeze_current_metadata_index(
        &self,
        software_id: &str,
        app: &Runtime,
        published_analysis: Option<&model::SnapshotAnalysis>,
    ) -> Result<Arc<NativeMetadataIndex>> {
        app.record.validate()?;
        ensure!(
            !app.scheduler.paused && app.record.tracked,
            "native metadata index requires an authenticated materialized record"
        );
        let snapshot = app
            .current
            .as_ref()
            .context("native materialized index is unavailable")?;
        let source = app
            .record
            .bundle_index_source
            .as_ref()
            .context("native materialized index reference is unavailable")?;
        let tracking_scope = app.record.tracking_scope();
        source.verify_reference_grants(&tracking_scope, self.shared.store.as_ref())?;
        let instance = app
            .record
            .app_id
            .as_deref()
            .context("native source installation instance identity is missing")?;
        let canonical = app.record.source_identity.as_ref().and_then(|identity| identity["app_id"].as_str())
            .context("canonical native source app identity is missing; no instance/display-name fallback is permitted")?;
        model::validate_id(instance)?;
        model::validate_id(canonical)?;
        ensure!(
            !canonical.starts_with("quicksave.observed:"),
            "unconfirmed observed identities cannot become native source index ownership"
        );
        let enrollment_grants = app.record.auto_enrollment.as_ref().map(|enrollment| {
            (
                enrollment.policy_grant.clone(),
                enrollment.discovery_grant.clone(),
            )
        });
        let record_binding = admission_record_binding(&app.record);
        let mut registry = self
            .shared
            .frozen_indices
            .lock()
            .map_err(|_| anyhow::anyhow!("native frozen-index registry lock poisoned"))?;
        let live = registry
            .owners
            .iter()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>();
        registry.owners = live.iter().map(Arc::downgrade).collect();
        for existing in &live {
            if app.index_identity.as_deref() == Some(existing.index_identity.as_str())
                && existing.source == *source
                && existing.tracking_scope == tracking_scope
                && existing.tracking_grant == app.record.tracking_grant
                && existing.enrollment_grants == enrollment_grants
                && existing.admission_record_binding == record_binding
            {
                self.shared.check_running()?;
                return Ok(existing.clone());
            }
        }
        ensure!(
            live.len() < MAX_SOFTWARE,
            "native frozen-index owner limit reached"
        );
        // The cold census supplies measurement only from the successful sidecar
        // emission of this exact Arc and published reference. Hydrated and
        // other owners independently validate and measure the immutable snapshot.
        let fallback;
        let analysis = if let Some(analysis) = published_analysis {
            analysis
        } else {
            fallback = snapshot.analyze(&app.record.roots)?;
            &fallback
        };
        let identity = &analysis.identity;
        let summary = &analysis.summary;
        let snapshot_bytes = analysis.serialized_bytes;
        let index_identity = blake3::hash(format!("{software_id}:{identity}").as_bytes())
            .to_hex()
            .to_string();
        ensure!(
            identity == &source.snapshot_identity
                && &source.index.hash == identity
                && app.index_identity.as_deref() == Some(index_identity.as_str())
                && summary.file_count == source.file_count
                && summary.logical_bytes == source.logical_bytes
                && summary.directory_count == source.directory_count
                && summary.symlink_count == source.symlink_count
                && matches!(
                    source.content_state.as_str(),
                    "metadata_indexed" | "content_verified"
                )
                && (source.content_state == "content_verified") == summary.content_verified,
            "cached native index does not match its authenticated materialized reference"
        );
        ensure!(
            summary.has_native_metadata && summary.has_complete_stamps,
            "actual native index nodes require complete metadata and write/change stamps"
        );
        ensure!(
            app.record
                .roots
                .iter()
                .filter(|root| root.allowed_files.is_none())
                .all(|root| snapshot.root_metadata.contains_key(&root.id)
                    && snapshot.root_stamps.contains_key(&root.id)),
            "native full-root index lacks genuine root metadata/stamps"
        );
        let checkpoints = snapshot
            .nodes
            .keys()
            .step_by(MAX_PAGE)
            .cloned()
            .collect::<Vec<_>>();
        let header = json!({
            "version": 1, "softwareId": app.record.id, "appId": canonical, "instanceId": instance,
            "revisionId": source.revision_id, "snapshotIdentity": identity,
            "trackingScopeHash": source.tracking_scope_hash, "nodeCount": snapshot.nodes.len(),
            "metadataOnly": true, "fileStateTrust": "VERIFY_REQUIRED",
            "payloadReadability": "not_established",
            "reconciliationRequired": true, "coverageTrusted": false,
            "complete": false, "saved": false, "cloudWrite": false,
        });
        model::bounded_json(&header, 64 * 1024)?;
        let binding_bytes = model::serialized_size(
            &(
                &tracking_scope,
                &app.record.tracking_grant,
                &record_binding,
                source,
                &enrollment_grants,
                &header,
                &checkpoints,
                &index_identity,
            ),
            MAX_BASELINE_BYTES,
        )?;
        let mut retained = RetentionBudget::default();
        retained.charge(0, binding_bytes, 0)?;
        let mut snapshots = BTreeSet::new();
        for existing in &live {
            retained.charge(0, existing.binding_bytes, 0)?;
            if snapshots.insert(Arc::as_ptr(&existing.snapshot) as usize) {
                retained.charge(
                    existing.snapshot.nodes.len(),
                    existing.snapshot_bytes,
                    existing.path_bytes,
                )?;
            }
        }
        let path_bytes = summary.path_bytes;
        if snapshots.insert(Arc::as_ptr(snapshot) as usize) {
            retained.charge(snapshot.nodes.len(), snapshot_bytes, path_bytes)?;
        }
        let index = Arc::new(NativeMetadataIndex {
            shared: Arc::downgrade(&self.shared),
            snapshot: snapshot.clone(),
            source: source.clone(),
            tracking_scope,
            tracking_grant: app.record.tracking_grant.clone(),
            enrollment_grants,
            admission_record_binding: record_binding,
            index_identity,
            header,
            checkpoints,
            snapshot_bytes,
            binding_bytes,
            path_bytes,
        });
        self.shared.check_running()?;
        registry.owners.push(Arc::downgrade(&index));
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bundle::{digest, AutoEnrollment, Sidecar},
        native::BackgroundAdmission,
        trackingresume, ApprovedRoot, Runtime, Scheduler, Shared, TrackingStore,
    };
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        sync::{
            atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
            mpsc::sync_channel,
            Arc, Mutex, RwLock,
        },
        time::{Duration, Instant},
    };

    #[derive(Default)]
    struct Store {
        calls: Mutex<Vec<Vec<String>>>,
        revoked: Mutex<Option<&'static str>>,
        deferred: Mutex<Option<&'static str>>,
        projection_changed: AtomicBool,
    }

    impl Store {
        fn take_calls(&self) -> Vec<Vec<String>> {
            std::mem::take(&mut *self.calls.lock().unwrap())
        }

        fn verdict(&self, kind: &str) -> Result<bool> {
            if *self.deferred.lock().unwrap() == Some(kind) {
                return Err(crate::DeferredLegacyAuthority.into());
            }
            Ok(*self.revoked.lock().unwrap() != Some(kind))
        }
    }

    impl TrackingStore for Store {
        fn load_records(&self) -> Result<Vec<Value>> {
            Ok(Vec::new())
        }
        fn save_record(&self, _: &Value) -> Result<()> {
            Ok(())
        }
        fn issue_grant(&self, _: &str, _: &Value) -> Result<Value> {
            Ok(json!("fixture"))
        }
        fn verify_grant(&self, kind: &str, _: &Value, _: &Value) -> Result<bool> {
            self.calls.lock().unwrap().push(vec![kind.to_owned()]);
            self.verdict(kind)
        }
        fn verify_grant_batch(&self, checks: &[(&str, &Value, &Value)]) -> Result<Vec<bool>> {
            self.calls
                .lock()
                .unwrap()
                .push(checks.iter().map(|check| check.0.to_owned()).collect());
            if self.projection_changed.load(Ordering::Acquire) {
                return Err(crate::TrackingProjectionChanged.into());
            }
            checks.iter().map(|check| self.verdict(check.0)).collect()
        }
        fn revoke_grant(&self, _: &str, _: &Value) -> Result<()> {
            Ok(())
        }
        fn provider_writable(&self, _: &str) -> Result<bool> {
            Ok(false)
        }
    }

    fn batch_fixture() -> (
        tempfile::TempDir,
        Arc<Shared>,
        Vec<Arc<NativeMetadataIndex>>,
    ) {
        batch_fixture_with_store(Arc::new(Store::default()))
    }

    fn batch_fixture_with_store(
        store: Arc<Store>,
    ) -> (
        tempfile::TempDir,
        Arc<Shared>,
        Vec<Arc<NativeMetadataIndex>>,
    ) {
        let temp = tempfile::tempdir().unwrap();
        let home = std::fs::canonicalize(temp.path()).unwrap();
        let base_directory = |id: &str, path: &std::path::Path| {
            json!({
                "id": id, "path": path,
                "identity": quicksave_platform::SafeRoot::open(path).unwrap().identity().unwrap(),
                "allowedRoles": ["save"], "ownershipRules": ["native_installation_handle"],
            })
        };
        let spare_base = home.join("spare-base");
        std::fs::create_dir(&spare_base).unwrap();
        let policy_scope = json!({
            "version": 1, "policyId": "fixture-policy", "rolePolicyVersion": 1,
            "source": "verified_native_discovery", "enabled": true,
            "baseDirectories": [base_directory("real-base", &home), base_directory("spare-base", &spare_base)],
            "appIdentityPolicy": {
                "allowedAppIds": [], "allowNewVerifiedApps": true,
                "allowedEvidenceKinds": ["native_installation_handle"], "allowNativeInstallationOnly": false,
            },
            "excludedPaths": [],
        });
        let discovery_scope = json!({
            "version": 1, "source": "verified_native_discovery", "policyHash": digest(&policy_scope).unwrap(),
        });
        let mut apps = BTreeMap::new();
        let mut frozen = Vec::new();
        for number in 0..2 {
            let software_id = format!("fixture-app-{number}");
            let path = home.join(format!("root-{number}"));
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("data"), format!("fixture-{number}")).unwrap();
            let identity = quicksave_platform::SafeRoot::open(&path)
                .unwrap()
                .identity()
                .unwrap();
            let root = ApprovedRoot {
                id: format!("fixture-root-{number}"),
                path,
                role: "save".into(),
                allowed_files: None,
                source: None,
                identity: model::RootIdentity {
                    device: identity.device,
                    file_id: identity.file_id,
                },
            };
            let snapshot = Arc::new(
                crate::scan::capture_index(
                    std::slice::from_ref(&root),
                    None,
                    true,
                    false,
                    &model::TrackingPolicy::new(home.join(format!("capture-state-{number}"))),
                    &AtomicBool::new(false),
                    &crate::scan::IoCounters::default(),
                )
                .unwrap(),
            );
            let mut record = TrackedSoftware {
                id: software_id.clone(),
                app_id: Some(format!("fixture-instance-{number}")),
                source_identity: Some(json!({
                    "app_id": format!("fixture-canonical-{number}")
                })),
                name: format!("Fixture {number}"),
                tracked: true,
                provider_id: Some("fixture-provider".into()),
                autosave: false,
                authorization_pending: false,
                dirty: true,
                status: "needs_backup".into(),
                last_saved_at: None,
                file_count: Some(0),
                logical_bytes: Some(0),
                error: None,
                roots: vec![root],
                dirty_generation: 1,
                unknown_generation: 0,
                last_confirmed_uploaded_generation: 0,
                tracking_grant: json!("fixture-tracking"),
                autosave_grant: None,
                baseline: None,
                baseline_full_scope: false,
                bundle_index_source: None,
                previous_bundle_manifest: None,
                auto_enrollment: None,
                app_running: None,
                capture_receipt: None,
                pending_work: None,
                backup_destinations: Default::default(),
            };
            let identity_evidence = json!([]);
            record.auto_enrollment = Some(AutoEnrollment {
                policy_scope: policy_scope.clone(),
                policy_grant: json!("fixture-policy-grant"),
                discovery_scope: discovery_scope.clone(),
                discovery_grant: json!("fixture-discovery-grant"),
                app_evidence_hash: digest(&json!({
                    "appId": record.app_id,
                    "identityEvidence": identity_evidence,
                    "roots": record.roots.iter().map(crate::scan::root_request).collect::<Vec<_>>(),
                }))
                .unwrap(),
                identity_evidence,
                unresolved_roots: json!([]),
                unresolved_reasons: json!([]),
                roots_complete: false,
                candidate_hash: format!("fixture-candidate-{number}"),
            });
            let tracking_scope = record.tracking_scope();
            let snapshot_identity = snapshot.identity().unwrap();
            let (file_count, logical_bytes) = snapshot.counts().unwrap();
            let index_identity =
                blake3::hash(format!("{software_id}:{snapshot_identity}").as_bytes())
                    .to_hex()
                    .to_string();
            let source = BundleIndexSource {
                version: 1,
                revision_id: format!("fixture-revision-{number}"),
                snapshot_identity: snapshot_identity.clone(),
                snapshot_bytes: None,
                indexed_at: "2026-11-21T00:00:00Z".into(),
                content_state: "metadata_indexed".into(),
                file_count,
                logical_bytes,
                directory_count: 0,
                symlink_count: 0,
                roots: Vec::new(),
                coverage: "partial".into(),
                tracking_scope_hash: crate::bundle::digest(&tracking_scope).unwrap(),
                capture_receipt_hash: None,
                index: Sidecar {
                    name: format!("index-{number}.json"),
                    hash: snapshot_identity,
                    grant: json!("fixture-index"),
                },
                manifest: Sidecar {
                    name: format!("manifest-{number}.json"),
                    hash: "1".repeat(64),
                    grant: json!("fixture-manifest"),
                },
            };
            record.bundle_index_source = Some(source.clone());
            record.validate().unwrap();
            let runtime = Runtime {
                authorization_paused: false,
                scheduler: Scheduler::new(1, 0, 0).unwrap(),
                record: record.clone(),
                baseline: None,
                current: Some(snapshot.clone()),
                pending: None,
                event_epoch: Arc::new(AtomicU64::new(0)),
                routed_events: Arc::default(),
                force_hash: true,
                watch_ok: false,
                index_identity: Some(index_identity.clone()),
                observation_event_epoch: 0,
                observation_uncertainty_epoch: 0,
                policy_pending: false,
            };
            apps.insert(software_id.clone(), runtime);
            frozen.push((
                software_id,
                snapshot,
                source,
                tracking_scope,
                record,
                index_identity,
            ));
        }
        let (wake, _) = sync_channel(crate::native::QUEUE_CAPACITY);
        let shared = Arc::new(Shared {
            store,
            enqueue: Arc::new(|_| Ok(())),
            policy: model::TrackingPolicy::new(home.join("state")),
            apps: Mutex::new(apps),
            routes: RwLock::new(Vec::new()),
            wake,
            stop: AtomicBool::new(false),
            reconfigure: AtomicBool::new(false),
            background: BackgroundAdmission::default(),
            preparation: crate::bundle::PreparationAdmission::default(),
            materialization_prepare_hook: Mutex::new(None),
            uncertainty_epoch: AtomicU64::new(0),
            index_entries: AtomicUsize::new(0),
            baseline_entries: AtomicUsize::new(0),
            index_path_bytes: AtomicUsize::new(0),
            baseline_path_bytes: AtomicUsize::new(0),
            frozen_indices: Mutex::new(FrozenIndices::default()),
            frozen_frames: Mutex::new(trackingresume::FrameQuota::default()),
            io: crate::scan::IoCounters::default(),
            instance_nonce: "metadata-admission-fixture".into(),
            watch_reset_requested: AtomicU64::new(0),
            watch_reset_confirmed: AtomicU64::new(0),
            origin: Instant::now(),
        });
        let frozen = frozen
            .into_iter()
            .map(
                |(software_id, snapshot, source, tracking_scope, record, index_identity)| {
                    let (_, snapshot_bytes) = snapshot.identity_and_size().unwrap();
                    let checkpoints = snapshot.nodes.keys().step_by(MAX_PAGE).cloned().collect();
                    let path_bytes = snapshot.path_bytes().unwrap();
                    Arc::new(NativeMetadataIndex {
                        shared: Arc::downgrade(&shared),
                        snapshot,
                        source: source.clone(),
                        tracking_scope,
                        tracking_grant: record.tracking_grant.clone(),
                        enrollment_grants: record.auto_enrollment.as_ref().map(|enrollment| {
                            (
                                enrollment.policy_grant.clone(),
                                enrollment.discovery_grant.clone(),
                            )
                        }),
                        admission_record_binding: admission_record_binding(&record),
                        index_identity,
                        header: json!({"softwareId": software_id}),
                        checkpoints,
                        snapshot_bytes,
                        binding_bytes: 0,
                        path_bytes,
                    })
                },
            )
            .collect();
        (temp, shared, frozen)
    }

    #[test]
    fn emitted_snapshot_measurement_matches_fallback_frozen_index_and_charges() -> Result<()> {
        use model::SNAPSHOT_IDENTITY_PASSES;

        let (_temp, shared, _) = batch_fixture();
        let tracker = Tracker {
            shared,
            worker: Mutex::new(None),
        };
        let apps = tracker.shared.apps()?;
        let app = &apps["fixture-app-0"];
        let snapshot = app.current.as_ref().unwrap();
        let mut bytes = Vec::new();
        let measurement = crate::sidecar::measure_json(
            &mut bytes,
            snapshot.as_ref(),
            MAX_BASELINE_BYTES,
            "fixture exceeds bound",
        )?;
        let analysis = model::SnapshotAnalysis {
            identity: measurement.hash,
            serialized_bytes: measurement.bytes,
            summary: snapshot.summarize(&app.record.roots)?,
        };
        assert_eq!(bytes, serde_json::to_vec(snapshot.as_ref())?);
        assert_eq!(analysis.identity, blake3::hash(&bytes).to_hex().as_str());
        assert_eq!(analysis.serialized_bytes, bytes.len() as u64);

        SNAPSHOT_IDENTITY_PASSES.set(0);
        assert!(tracker.shared.verify_tracking_record(&app.record)?);
        let emitted =
            tracker.freeze_current_metadata_index(&app.record.id, app, Some(&analysis))?;
        assert_eq!(SNAPSHOT_IDENTITY_PASSES.get(), 0);
        assert!(Arc::ptr_eq(&emitted.snapshot, snapshot));
        let (header, paths, binding_bytes) = (
            emitted.header.clone(),
            emitted.path_bytes,
            emitted.binding_bytes,
        );
        assert_eq!(emitted.snapshot_bytes, bytes.len() as u64);
        drop(emitted); // Force the ordinary path to build a new cold owner.

        let fallback = tracker.freeze_current_metadata_index(&app.record.id, app, None)?;
        assert_eq!(SNAPSHOT_IDENTITY_PASSES.get(), 1);
        assert_eq!(fallback.header, header);
        assert_eq!(fallback.snapshot_bytes, bytes.len() as u64);
        assert_eq!(fallback.path_bytes, paths);
        assert_eq!(fallback.path_bytes, snapshot.path_bytes()?);
        assert_eq!(fallback.binding_bytes, binding_bytes);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn snapshot_emission_keeps_recorded_access_time_and_charges_link_paths() -> Result<()> {
        let (_temp, shared, _) = batch_fixture();
        let apps = shared.apps()?;
        let app = &apps["fixture-app-0"];
        let mut snapshot = app.current.as_deref().unwrap().clone();
        let file = snapshot.nodes.values().next().unwrap();
        let Some(NativeMetadata::Windows(mut metadata)) = file.metadata.clone() else {
            panic!("fixture has no Windows metadata");
        };
        metadata.kind = quicksave_platform::EntryKind::Symlink;
        metadata.attributes = 0x400;
        metadata.reparse_tag = 0xa000000c;
        metadata.identity.file_id[1] ^= 1;
        let link_stamp = metadata.stamp()?;
        let link = model::Node {
            root_id: file.root_id.clone(),
            path: "fixture/雪-link".into(),
            directory: false,
            size: 0,
            stamp: Some(link_stamp.clone()),
            hash: None,
            link: Some(quicksave_platform::NativeLinkStamp {
                stamp: link_stamp,
                target: "../雪-save".into(),
                target_is_directory: Some(false),
            }),
            metadata: Some(NativeMetadata::Windows(metadata)),
        };
        let logical_path_bytes =
            file.path.len() + link.path.len() + link.link.as_ref().unwrap().target.len();
        let link_id = link.id();
        snapshot.nodes.insert(link_id.clone(), link);
        let mut atime_changed = snapshot.clone();
        let Some(NativeMetadata::Windows(metadata)) =
            &mut atime_changed.nodes.get_mut(&link_id).unwrap().metadata
        else {
            panic!("fixture link has no Windows metadata");
        };
        metadata.last_access_time += 10;
        assert_eq!(
            snapshot, atime_changed,
            "access time does not imply a source change"
        );
        let summary = snapshot.summarize(&app.record.roots)?;
        assert_eq!(summary.path_bytes, logical_path_bytes);
        assert_eq!(summary.symlink_count, 1);
        assert_eq!(summary.root_counts[&app.record.roots[0].id].links, 1);
        assert_eq!(summary, atime_changed.summarize(&app.record.roots)?);

        let measure = |snapshot: &Snapshot| -> Result<_> {
            let mut bytes = Vec::new();
            let emission = crate::sidecar::measure_json(
                &mut bytes,
                snapshot,
                MAX_BASELINE_BYTES,
                "fixture exceeds bound",
            )?;
            assert_eq!(bytes, serde_json::to_vec(snapshot)?);
            assert_eq!(
                snapshot.identity_and_size()?,
                (emission.hash.clone(), emission.bytes)
            );
            Ok(emission.hash)
        };
        assert_ne!(
            measure(&snapshot)?,
            measure(&atime_changed)?,
            "the exact recorded access time must be authenticated"
        );
        Ok(())
    }

    #[test]
    fn metadata_index_preflight_checks_each_grant_once_and_keeps_roots_bound() -> Result<()> {
        let store = Arc::new(Store::default());
        let (temp, shared, _) = batch_fixture_with_store(store.clone());
        let tracker = Tracker {
            shared,
            worker: Mutex::new(None),
        };
        let id = "fixture-app-0";
        let existing = tracker.freeze_metadata_index(id)?;
        store.take_calls();
        let preflight = tracker.preflight_metadata_index(id)?;
        let calls = [
            vec!["tracking", "app_tracking_policy", "bundle_discovery"],
            vec!["bundle_index", "bundle_manifest"],
        ];
        assert_eq!(store.take_calls(), calls);
        assert!(Arc::ptr_eq(&preflight.index, &existing));
        assert_eq!(preflight.record["id"], id);
        assert_eq!(preflight.header["softwareId"], id);
        assert_eq!(
            preflight.header["revisionId"],
            preflight.record["bundleIndexSource"]["revisionId"]
        );
        assert_eq!(
            preflight.authority["grant"],
            preflight.record["trackingGrant"]
        );

        *store.revoked.lock().unwrap() = Some("bundle_manifest");
        assert!(tracker.preflight_metadata_index(id).is_err());
        assert_eq!(store.take_calls(), calls);
        *store.revoked.lock().unwrap() = None;
        std::fs::remove_dir(temp.path().join("spare-base"))?;
        assert!(tracker.preflight_metadata_index(id).is_err());
        std::fs::create_dir(temp.path().join("spare-base"))?;
        let root = tracker.shared.apps()?[id].record.roots[0].path.clone();
        std::fs::rename(&root, temp.path().join("old-root"))?;
        std::fs::create_dir(&root)?;
        assert!(tracker
            .preflight_metadata_index(id)
            .err()
            .unwrap()
            .is::<crate::scan::AuthorityChanged>());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn fresh_windows_metadata_proof_matches_only_exact_current_owner() -> Result<()> {
        let (_temp, shared, owners) = batch_fixture();
        let index = &owners[0];
        let make_proof = || FreshWindowsMetadataIndex {
            owner: Arc::downgrade(index),
            event_epoch: 0,
            uncertainty_epoch: 0,
            previous_events: None,
        };
        let proof = make_proof();
        assert!(proof.clone().matches(index));
        assert_eq!(
            index.fresh_windows_header(&proof)?,
            Some(index.header.clone())
        );
        assert_eq!(owners[1].fresh_windows_header(&proof)?, None);
        assert!(!proof.matches(&owners[1]));
        NativeMetadataIndex::with_metadata_admission_batch(&[index], |views| {
            assert!(views[0].matches_fresh_windows_index(&proof));
            shared.uncertainty_epoch.fetch_add(1, Ordering::Release);
            assert!(!views[0].matches_fresh_windows_index(&proof));
            Ok(())
        })?;
        assert!(!proof.matches(index));
        assert_eq!(index.fresh_windows_header(&proof)?, None);

        let proof = FreshWindowsMetadataIndex {
            uncertainty_epoch: 1,
            ..make_proof()
        };
        assert!(proof.matches(index));
        {
            let mut apps = shared.apps()?;
            apps.get_mut("fixture-app-0").unwrap().current =
                Some(Arc::new(index.snapshot.as_ref().clone()));
        }
        assert!(
            !proof.matches(index),
            "equal snapshot bytes are not the observed owner"
        );
        assert!(
            index.revalidate().is_ok(),
            "ordinary revision checks still accept it"
        );
        {
            let mut apps = shared.apps()?;
            let app = apps.get_mut("fixture-app-0").unwrap();
            app.current = Some(index.snapshot.clone());
            app.record
                .bundle_index_source
                .as_mut()
                .unwrap()
                .revision_id
                .push_str("-new");
        }
        assert!(!proof.matches(index));
        assert!(index
            .fresh_windows_header(&proof)
            .unwrap_err()
            .is::<MetadataIndexRevisionChanged>());
        Ok(())
    }

    #[test]
    fn metadata_admission_batches_each_grant_once_per_member() -> Result<()> {
        let store = Arc::new(Store::default());
        let (_temp, _shared, frozen) = batch_fixture_with_store(store.clone());
        let tracking = vec!["tracking", "app_tracking_policy", "bundle_discovery"];
        let sidecars = vec!["bundle_index", "bundle_manifest"];
        NativeMetadataIndex::with_metadata_admission_batch(&[&frozen[1], &frozen[0]], |views| {
            assert_eq!(views.len(), 2);
            Ok(())
        })?;
        assert_eq!(
            store.take_calls(),
            [
                tracking.clone(),
                tracking.clone(),
                sidecars.clone(),
                sidecars.clone()
            ]
        );
        frozen[0].header()?;
        assert_eq!(store.take_calls(), [tracking.clone(), sidecars.clone()]);

        *store.revoked.lock().unwrap() = Some("bundle_manifest");
        let error = frozen[0]
            .with_metadata_admission::<()>(|_, _| panic!("revoked manifest admitted"))
            .unwrap_err();
        assert!(!error.is::<MetadataIndexRevisionChanged>());
        assert_eq!(store.take_calls(), [tracking, sidecars]);
        Ok(())
    }

    #[test]
    fn frozen_owner_reuse_still_checks_fresh_grant_batches() -> Result<()> {
        let store = Arc::new(Store::default());
        let (_temp, shared, _) = batch_fixture_with_store(store.clone());
        let tracker = Tracker {
            shared,
            worker: Mutex::new(None),
        };
        let id = "fixture-app-0";
        let first = tracker.freeze_metadata_index(id)?;
        let second = tracker.freeze_metadata_index(id)?;
        assert!(Arc::ptr_eq(&first, &second));
        let tracking = vec!["tracking", "app_tracking_policy", "bundle_discovery"];
        let sidecars = vec!["bundle_index", "bundle_manifest"];
        assert_eq!(
            store.take_calls(),
            [tracking.clone(), sidecars.clone(), tracking, sidecars]
        );
        tracker.file_listing(id, None, 1)?;
        assert_eq!(
            store.take_calls(),
            [
                vec!["tracking"],
                vec!["app_tracking_policy"],
                vec!["bundle_discovery"]
            ]
        );

        *store.revoked.lock().unwrap() = Some("tracking");
        assert!(tracker.freeze_metadata_index(id).is_err());
        let apps = tracker.shared.apps()?;
        assert!(apps[id].scheduler.paused);
        assert!(!apps[id].record.tracked);
        assert!(
            !apps[id].authorization_paused,
            "revocation is not a verifier error"
        );
        Ok(())
    }

    #[test]
    fn batch_admission_still_checks_native_bases_and_roots() -> Result<()> {
        let (temp, shared, frozen) = batch_fixture();
        let base = temp.path().join("spare-base");
        std::fs::remove_dir(&base)?;
        let error = frozen[0]
            .with_metadata_admission::<()>(|_, _| panic!("missing base admitted"))
            .unwrap_err();
        assert!(!error.is::<MetadataIndexRevisionChanged>());
        // Ordinary metadata reads do not pin native paths.
        frozen[0].revalidate()?;

        // A replaced root also fails before reaching enrollment pinning.
        let root = shared.apps()?["fixture-app-1"].record.roots[0].clone();
        std::fs::rename(&root.path, temp.path().join("old-root"))?;
        std::fs::create_dir(&root.path)?;
        let error = frozen[1]
            .with_metadata_admission::<()>(|_, _| panic!("replaced root admitted"))
            .unwrap_err();
        assert!(error.is::<crate::scan::AuthorityChanged>());
        Ok(())
    }

    #[test]
    fn batch_grant_errors_do_not_become_revision_retries_or_revocations() -> Result<()> {
        let store = Arc::new(Store::default());
        let (_temp, shared, frozen) = batch_fixture_with_store(store.clone());
        let id = "fixture-app-0";
        shared
            .apps()?
            .get_mut(id)
            .unwrap()
            .record
            .bundle_index_source
            .as_mut()
            .unwrap()
            .revision_id
            .push_str("-new");
        store.projection_changed.store(true, Ordering::Release);
        assert!(frozen[0]
            .revalidate()
            .unwrap_err()
            .is::<crate::TrackingProjectionChanged>());
        assert!(!shared.apps()?[id].authorization_paused);

        store.projection_changed.store(false, Ordering::Release);
        *store.revoked.lock().unwrap() = Some("bundle_discovery");
        assert!(!frozen[0]
            .revalidate()
            .unwrap_err()
            .is::<MetadataIndexRevisionChanged>());
        assert!(shared.apps()?[id].authorization_paused);
        Ok(())
    }

    #[test]
    fn earlier_revocation_is_not_reclassified_as_deferred_legacy_authority() -> Result<()> {
        let store = Arc::new(Store::default());
        let (_temp, shared, frozen) = batch_fixture_with_store(store.clone());
        *store.revoked.lock().unwrap() = Some("tracking");
        *store.deferred.lock().unwrap() = Some("bundle_discovery");
        let error = frozen[0].revalidate().unwrap_err();
        assert!(!error.is::<crate::DeferredLegacyAuthority>());
        assert_eq!(
            store.take_calls(),
            [
                vec!["tracking", "app_tracking_policy", "bundle_discovery"],
                vec!["tracking"]
            ]
        );
        let apps = shared.apps()?;
        assert!(apps["fixture-app-0"].scheduler.paused);
        assert!(!apps["fixture-app-0"].authorization_paused);
        Ok(())
    }

    #[test]
    fn batch_admission_rejects_any_stale_member_before_callback() {
        let (_temp, shared, frozen) = batch_fixture();
        for changed in 0..frozen.len() {
            let id = frozen[changed].header["softwareId"].as_str().unwrap();
            let original = {
                let mut apps = shared.apps().unwrap();
                let record = &mut apps.get_mut(id).unwrap().record;
                let original = record.name.clone();
                record.name.push_str(" changed");
                original
            };
            let mut called = false;
            assert!(NativeMetadataIndex::with_metadata_admission_batch(
                &[frozen[1].as_ref(), frozen[0].as_ref()],
                |_| {
                    called = true;
                    Ok(())
                },
            )
            .is_err());
            assert!(!called);
            shared.apps().unwrap().get_mut(id).unwrap().record.name = original;
        }
    }

    #[test]
    fn revision_retry_is_typed_only_under_unchanged_authority() {
        let (_temp, shared, frozen) = batch_fixture();
        let id = frozen[0].header["softwareId"].as_str().unwrap();
        {
            let mut apps = shared.apps().unwrap();
            let app = apps.get_mut(id).unwrap();
            app.record
                .bundle_index_source
                .as_mut()
                .unwrap()
                .revision_id
                .push_str("-new");
        }
        let error = frozen[0].with_current(|_, _| Ok(())).unwrap_err();
        assert!(error.is::<MetadataIndexRevisionChanged>());
        {
            let mut apps = shared.apps().unwrap();
            let record = &mut apps.get_mut(id).unwrap().record;
            let original_scope = record.tracking_scope();
            let grant = &mut record.auto_enrollment.as_mut().unwrap().policy_grant;
            let original_grant = std::mem::replace(grant, json!("renewed-policy-grant"));
            assert_eq!(record.tracking_scope(), original_scope);
            drop(apps);
            let error = frozen[0].with_current(|_, _| Ok(())).unwrap_err();
            assert!(!error.is::<MetadataIndexRevisionChanged>());
            shared
                .apps()
                .unwrap()
                .get_mut(id)
                .unwrap()
                .record
                .auto_enrollment
                .as_mut()
                .unwrap()
                .policy_grant = original_grant;
        }
        shared
            .apps()
            .unwrap()
            .get_mut(id)
            .unwrap()
            .record
            .name
            .push_str(" changed");
        let error = frozen[0].with_current(|_, _| Ok(())).unwrap_err();
        assert!(!error.is::<MetadataIndexRevisionChanged>());
    }

    #[test]
    fn batch_admission_blocks_mutation_until_atomic_bookkeeping_finishes() {
        let (_temp, shared, frozen) = batch_fixture();
        let bookkeeping = Arc::new(AtomicUsize::new(0));
        let (attempting, attempted) = sync_channel(0);
        let (finished, completion) = sync_channel(1);
        std::thread::scope(|threads| {
            let worker = NativeMetadataIndex::with_metadata_admission_batch(
                &[frozen[1].as_ref(), frozen[0].as_ref()],
                |views| {
                    assert_eq!(views.len(), 2);
                    assert!(views[0].software_id() < views[1].software_id());
                    let shared = shared.clone();
                    let observed_bookkeeping = bookkeeping.clone();
                    let worker = threads.spawn(move || {
                        assert!(matches!(
                            shared.apps.try_lock(),
                            Err(std::sync::TryLockError::WouldBlock)
                        ));
                        attempting.send(()).unwrap();
                        let mut apps = shared.apps().unwrap();
                        let observed = observed_bookkeeping.load(Ordering::Acquire);
                        apps.values_mut()
                            .next()
                            .unwrap()
                            .record
                            .name
                            .push_str(" mutated");
                        finished.send(observed).unwrap();
                    });
                    attempted.recv_timeout(Duration::from_secs(2)).unwrap();
                    bookkeeping.store(views.len(), Ordering::Release);
                    assert!(matches!(
                        completion.try_recv(),
                        Err(std::sync::mpsc::TryRecvError::Empty)
                    ));
                    Ok(worker)
                },
            )
            .unwrap();
            assert_eq!(completion.recv_timeout(Duration::from_secs(2)).unwrap(), 2);
            worker.join().unwrap();
        });
    }

    #[test]
    fn batch_admission_rejects_duplicates_and_bounds_before_apps_lock() {
        let (_temp, shared, frozen) = batch_fixture();
        let apps = shared.apps().unwrap();
        let duplicate = NativeMetadataIndex::with_metadata_admission_batch(
            &[frozen[0].as_ref(), frozen[0].as_ref()],
            |_| Ok(()),
        );
        assert!(duplicate.is_err());
        let oversized = vec![frozen[0].as_ref(); MAX_SOFTWARE + 1];
        assert!(
            NativeMetadataIndex::with_metadata_admission_batch(&oversized, |_| Ok(())).is_err()
        );
        assert!(NativeMetadataIndex::with_metadata_admission_batch(&[], |_| Ok(())).is_err());
        drop(apps);

        frozen[0]
            .with_metadata_admission(|record, authority| {
                assert_eq!(record["id"], "fixture-app-0");
                assert_eq!(authority["softwareId"], "fixture-app-0");
                assert_eq!(authority["scope"]["softwareId"], "fixture-app-0");
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn typed_node_page_borrows_complete_native_rows_without_json_construction() {
        let (_temp, _shared, frozen) = batch_fixture();
        let page = frozen[0].typed_node_page(0, MAX_PAGE).unwrap();
        assert_eq!(page.offset, 0);
        assert_eq!(page.next_offset, None);
        assert_eq!(page.node_count, 1);
        assert_eq!(page.nodes.len(), 1);
        assert_eq!(page.revision_id, "fixture-revision-0");
        assert_eq!(
            page.metadata_identity,
            frozen[0].snapshot.identity().unwrap()
        );
        let node = page.nodes[0];
        assert_eq!(node.path, "data");
        assert_eq!(node.kind, NativeMetadataNodeKind::File);
        assert_eq!(node.size, b"fixture-0".len() as u64);
        assert_eq!(node.stamp.size, node.size);
        assert!(node.link_target_hash.is_none());
        match node.metadata {
            #[cfg(unix)]
            NativeNodeMetadata::Unix { link_count, .. } => assert!(link_count > 0),
            #[cfg(windows)]
            NativeNodeMetadata::Windows {
                identity,
                kind,
                link_count,
                ..
            } => {
                assert_eq!(kind, NativeMetadataNodeKind::File);
                assert_eq!(identity.file_id, node.stamp.file_id);
                assert!(link_count > 0);
            }
            #[allow(unreachable_patterns)]
            _ => panic!("typed node returned metadata for the wrong platform"),
        }
        let terminal = frozen[0].typed_node_page(1, MAX_PAGE).unwrap();
        assert!(terminal.nodes.is_empty());
        assert_eq!(terminal.next_offset, None);
    }

    #[test]
    fn native_retention_accounting_never_raises_persisted_node_byte_or_path_limits() {
        // Pure quota arithmetic, NOT a fabricated index or native node count.
        let mut exact = RetentionBudget::default();
        exact
            .charge(MAX_FILES, MAX_BASELINE_BYTES, MAX_PATH_BYTES)
            .unwrap();
        for (nodes, bytes, paths) in [
            (MAX_FILES + 1, 0, 0),
            (0, MAX_BASELINE_BYTES + 1, 0),
            (0, 0, MAX_PATH_BYTES + 1),
        ] {
            assert!(RetentionBudget::default()
                .charge(nodes, bytes, paths)
                .is_err());
        }
        assert!(exact.charge(0, 1, 0).is_err()); // Binding bytes count as well.
        let mut overflow = RetentionBudget {
            nodes: 0,
            bytes: u64::MAX,
            paths: 0,
        };
        assert!(overflow.charge(0, 1, 0).is_err());
    }
}
