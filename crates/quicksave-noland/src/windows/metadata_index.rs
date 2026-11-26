// SPDX-License-Identifier: GPL-3.0-only
//! Frozen metadata admission. Protocol derived from the Unix bridge and the
//! audited No Land fork e81238a7536aae201540956ce76981364fd36595; no collector.
use super::*;
pub use crate::index_admission_control::NativeIndexCommitAuthority;
use capture::FrozenCaptureNode;
use noland_state_core::FileType;
use noland_state_db::{
    NativeMetadataBatch, NativeMetadataEntry, NativeMetadataImportBatch,
    NativeMetadataStageBuilder, NativeWindowsStamp,
};
use quicksave_platform::WindowsNativeMetadata;
use quicksave_tracking::{
    FreshWindowsMetadataIndex, MetadataAdmissionView, NativeMetadataIndex, NativeMetadataNode,
    NativeMetadataNodeKind, NativeMetadataNodePage, NativeNodeMetadata,
};
use serde::Serialize;
use std::{borrow::Cow, collections::HashSet, time::Instant};

#[cfg(test)]
#[path = "metadata_admission_tests.rs"]
mod admission_tests;
#[cfg(test)]
#[path = "metadata_native_tests.rs"]
mod native_tests;
#[cfg(test)]
#[path = "metadata_index_tests.rs"]
mod tests;

const MAX_NODES: usize = 250_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const PAGE: usize = 256;

#[derive(Clone, Copy, Debug)]
enum CollectionReason {
    StampChanged,
    DuplicateOrAlias,
    ProtectedIdentity,
    HardLink,
    NativeEntryRejected,
    PageChanged,
    LeafScopeChanged,
    MemoryBound,
    NativePermission,
    NativeMissing,
    NativeLookupFailed,
}

impl CollectionReason {
    fn code(self) -> &'static str {
        match self {
            Self::StampChanged => "stamp_changed",
            Self::DuplicateOrAlias => "duplicate_or_alias",
            Self::ProtectedIdentity => "protected_identity",
            Self::HardLink => "hard_link",
            Self::NativeEntryRejected => "native_entry_rejected",
            Self::PageChanged => "page_changed",
            Self::LeafScopeChanged => "leaf_scope_changed",
            Self::MemoryBound => "memory_bound",
            Self::NativePermission => "native_permission",
            Self::NativeMissing => "native_missing",
            Self::NativeLookupFailed => "native_lookup_failed",
        }
    }
}

impl std::fmt::Display for CollectionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CollectionReason {}

fn categorize_native_failure(error: anyhow::Error, fallback: CollectionReason) -> anyhow::Error {
    if error.downcast_ref::<CollectionReason>().is_some() {
        return error;
    }
    use std::io::{Error, ErrorKind};
    use windows_sys::Win32::Foundation::{
        ERROR_DIRECTORY, ERROR_INVALID_REPARSE_DATA, ERROR_REPARSE_POINT_ENCOUNTERED,
        ERROR_REPARSE_TAG_INVALID, ERROR_REPARSE_TAG_MISMATCH,
    };
    let io = error.downcast_ref::<Error>().or_else(|| {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<Error>())
    });
    let reason = match io.map(Error::kind) {
        Some(ErrorKind::PermissionDenied) => CollectionReason::NativePermission,
        Some(ErrorKind::NotFound) => CollectionReason::NativeMissing,
        Some(ErrorKind::IsADirectory | ErrorKind::NotADirectory) => {
            CollectionReason::NativeEntryRejected
        }
        Some(_)
            if matches!(
                io.and_then(Error::raw_os_error).map(|code| code as u32),
                Some(
                    ERROR_DIRECTORY
                        | ERROR_INVALID_REPARSE_DATA
                        | ERROR_REPARSE_POINT_ENCOUNTERED
                        | ERROR_REPARSE_TAG_INVALID
                        | ERROR_REPARSE_TAG_MISMATCH
                )
            ) =>
        {
            CollectionReason::NativeEntryRejected
        }
        Some(_) => CollectionReason::NativeLookupFailed,
        None => fallback,
    };
    error.context(reason)
}

#[derive(Debug)]
pub struct NativeIndexImportFailure {
    stage: &'static str,
    cause: anyhow::Error,
}
impl NativeIndexImportFailure {
    pub fn stage(&self) -> &'static str {
        self.stage
    }

    /// Redacted collection category for diagnostics, not a retry decision.
    /// `native_entry_rejected` includes reparse points, wrong kinds and other
    /// unclassified native safety-check failures. Unclassified stages return `None`.
    pub fn reason(&self) -> Option<&'static str> {
        self.cause
            .downcast_ref::<CollectionReason>()
            .map(|reason| reason.code())
    }
}
impl std::fmt::Display for NativeIndexImportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "native metadata import failed at {}", self.stage)
    }
}
impl std::error::Error for NativeIndexImportFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

/// Native-only frozen-index capability. Callbacks must not reenter the engine
/// or DB. Page collection uses ordinary revalidation; commit must enter the
/// composed Tracker/workspace admission and expose only guard-aware reads.
pub trait NativeIndexOwner: Send + Sync + 'static {
    /// Hold Tracker apps -> workspace operation -> state-file through the
    /// callback's validation, DB commit AND admitted-owner bookkeeping. Invoke
    /// exactly once, synchronously, and propagate its result unchanged. Do not
    /// call ordinary owner/workspace methods from inside the callback. Protected
    /// IDs must be immutable for this owner (or stabilized by this admission).
    fn with_commit_admission(
        &self,
        _scope: &NativeIndexScope,
        _commit: &mut dyn FnMut(&Value, &dyn NativeIndexCommitAuthority) -> Result<Value>,
    ) -> Result<Value> {
        bail!("native metadata owner has no commit admission")
    }
    fn root_authority(&self, scope: &NativeIndexScope) -> Result<Value>;
    fn verify_current(&self, scope: &NativeIndexScope) -> Result<()>;
    fn protected_file_ids(&self) -> Result<Vec<(u64, [u64; 2])>>;
    fn node_page(
        &self,
        scope: &NativeIndexScope,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<FrozenCaptureNode>>;
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeIndexScope {
    pub software_id: String,
    pub app_id: String,
    pub instance_id: String,
    pub revision_id: String,
    pub snapshot_identity: String,
    pub tracking_scope_hash: String,
    pub node_count: usize,
}
struct Registration {
    record: Value,
    roots: Vec<Arc<BoundRoot>>,
    bytes: usize,
}
/// A bounded, native-collected observation. Its rows and registration cannot be
/// replaced by the adapter between collection and checked publication.
pub struct PreparedNativeIndex {
    scope: NativeIndexScope,
    registration: Arc<Registration>,
    owner: Arc<dyn NativeIndexOwner>,
    batch: NativeMetadataImportBatch,
    fingerprint: blake3::Hash,
    bytes: usize,
    fresh_observation: Option<FreshWindowsMetadataIndex>,
}

impl PreparedNativeIndex {
    pub fn scope(&self) -> &NativeIndexScope {
        &self.scope
    }

    pub fn retained_bytes(&self) -> usize {
        self.bytes
    }

    pub fn uses_fresh_windows_observation(&self) -> bool {
        self.fresh_observation.is_some()
    }

    /// Compare the record exposed under the final Tracker admission with the
    /// exact authority retained at collection, not just the revision ID.
    pub fn verify_tracker_record(&self, record: &Value) -> Result<()> {
        verify_materialized_record(&self.registration.record, record)
    }
}

#[cfg_attr(test, derive(Debug))]
struct CollectedIndex {
    batch: NativeMetadataImportBatch,
    fingerprint: blake3::Hash,
    bytes: usize,
    fresh_work: Option<FreshCollectionWork>,
}

#[derive(Default)]
#[cfg_attr(test, derive(Debug))]
struct FreshCollectionWork {
    pages: u64,
    projected_rows: u64,
    path_text_bytes: u64,
    row_scope_bytes_elided: u64,
}

#[derive(Default)]
struct NativeIndexStageMetrics {
    imports: u64,
    durable_reuses: u64,
    fresh_imports: u64,
    fresh_preparations: u64,
    fresh_work: FreshCollectionWork,
    nodes: u64,
    collection_us: u64,
    commit_us: u64,
}

type AdmittedIndex = (Arc<Registration>, Arc<dyn NativeIndexOwner>, blake3::Hash);

#[derive(Default)]
pub(super) struct IndexState {
    registrations: BTreeMap<String, Arc<Registration>>,
    admitted: BTreeMap<String, AdmittedIndex>,
    publishing: BTreeSet<String>,
    metrics: NativeIndexStageMetrics,
}

/// Pin the registered Arc through publication without holding the state mutex
/// during filesystem checks or SQLite writes. Only competing changes to these
/// same registrations are blocked; Tracker/workspace guards remain external.
struct IndexPublication<'a> {
    state: &'a Mutex<IndexState>,
    members: BTreeSet<String>,
}

impl Drop for IndexPublication<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            for id in &self.members {
                state.publishing.remove(id);
            }
        }
    }
}

/// Identify exact checked metadata without retaining another copy of the rows.
/// Never a content hash, a persistent receipt, or permission to skip checks.
fn start_index_fingerprint(scope: &NativeIndexScope, record: &Value) -> Result<blake3::Hasher> {
    let mut digest = blake3::Hasher::new_derive_key("QuickSave Windows admitted metadata index v1");
    serde_json::to_writer(&mut digest, scope)?;
    for key in [
        "sourceIdentity",
        "roots",
        "trackingGrant",
        "autoEnrollment",
        "bundleIndexSource",
    ] {
        serde_json::to_writer(&mut digest, &record[key])?;
    }
    Ok(digest)
}

fn fingerprint_row(
    digest: &mut blake3::Hasher,
    path: &str,
    logical_root: &str,
    relative: &str,
    kind: FileType,
    stamp: NativeWindowsStamp,
) -> Result<()> {
    serde_json::to_writer(
        digest,
        &(
            path,
            logical_root,
            relative,
            kind.as_str(),
            stamp.volume,
            stamp.file_id,
            stamp.size,
            stamp.modified_seconds,
            stamp.modified_nanoseconds,
            stamp.changed_seconds,
            stamp.changed_nanoseconds,
        ),
    )?;
    Ok(())
}

fn index_fingerprint(
    scope: &NativeIndexScope,
    record: &Value,
    entries: &[NativeMetadataEntry],
) -> Result<blake3::Hash> {
    let mut digest = start_index_fingerprint(scope, record)?;
    for row in entries {
        fingerprint_row(
            &mut digest,
            &row.path,
            &row.logical_root,
            &row.relative_path,
            row.file_type,
            row.stamp,
        )?;
    }
    Ok(digest.finalize())
}

fn charge_prepared_row(
    total: &mut usize,
    path: &str,
    relative: &str,
    app: &str,
    instance: &str,
    revision: &str,
    root: &str,
) -> Result<()> {
    *total = total
        .checked_add(
            512 + path.len()
                + relative.len()
                + app.len()
                + 2 * (instance.len() + revision.len() + root.len()),
        )
        .context(CollectionReason::MemoryBound)?;
    Ok(())
}

fn collect_targeted_index(
    scope: &NativeIndexScope,
    record: &Value,
    roots: &[Arc<BoundRoot>],
    owner: &dyn NativeIndexOwner,
    protected: &[NativeId],
) -> Result<CollectedIndex> {
    let entries = collect_entries(scope, roots, owner, protected)?;
    let mut bytes = 0;
    for row in &entries {
        charge_prepared_row(
            &mut bytes,
            &row.path,
            &row.relative_path,
            &row.app_id,
            &row.instance_id,
            &row.revision,
            &row.logical_root,
        )?;
    }
    let app = serde_json::from_value(record["sourceIdentity"].clone())?;
    let fingerprint = index_fingerprint(scope, record, &entries)?;
    Ok(CollectedIndex {
        batch: NativeMetadataImportBatch::Owned(NativeMetadataBatch { app, entries }),
        fingerprint,
        bytes,
        fresh_work: None,
    })
}

fn verify_materialized_record(expected: &Value, current: &Value) -> Result<()> {
    ensure!(
        current["authorizationPending"] == false && current["tracked"] == true,
        "native software is paused or no longer tracked"
    );
    // Runtime status, dirty generations and confirmation projections can differ
    // at hydration. Compare the authority, including the complete sidecar locator
    // with both grants, not a browse revision or an editable tracked flag.
    for field in [
        "id",
        "appId",
        "sourceIdentity",
        "name",
        "providerId",
        "roots",
        "trackingGrant",
        "autoEnrollment",
        "bundleIndexSource",
    ] {
        ensure!(
            current[field] == expected[field],
            "current native software authority or exact index reference changed"
        );
    }
    Ok(())
}

// Count serialized bytes without allocating another copy of an untrusted value.
fn charge<T: Serialize + ?Sized>(value: &T, used: &mut usize, ceiling: usize) -> Result<()> {
    struct Counter<'a>(&'a mut usize, usize, &'a mut bool);
    impl Write for Counter<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            *self.0 = self
                .0
                .checked_add(bytes.len())
                .filter(|n| *n <= self.1)
                .ok_or_else(|| {
                    *self.2 = true;
                    std::io::Error::other("metadata byte bound exceeded")
                })?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut exceeded = false;
    let result = serde_json::to_writer(Counter(used, ceiling, &mut exceeded), value);
    if exceeded {
        result.context(CollectionReason::MemoryBound)?;
    } else {
        result?;
    }
    Ok(())
}
fn text(value: &Value) -> Result<String> {
    bounded_text(value.as_str().context("native index text missing")?, 512)
}
fn index_scope(record: &Value) -> Result<NativeIndexScope> {
    let index = &record["bundleIndexSource"];
    let count = ["fileCount", "directoryCount", "symlinkCount"]
        .into_iter()
        .try_fold(0u64, |sum, key| {
            sum.checked_add(index[key].as_u64().context("native index count missing")?)
                .context(CollectionReason::MemoryBound)
        })?;
    ensure!(count <= MAX_NODES as u64, CollectionReason::MemoryBound);
    ensure!(
        // Tracker's private record stores the revision in bundleIndexSource.
        // A top-level browse projection is optional, never revision authority.
        record
            .get("revisionId")
            .is_none_or(|revision| revision == &index["revisionId"]),
        "native index revision mismatch"
    );
    Ok(NativeIndexScope {
        software_id: text(&record["id"])?,
        app_id: text(&record["sourceIdentity"]["app_id"])?,
        instance_id: text(&record["appId"])?,
        revision_id: text(&index["revisionId"])?,
        snapshot_identity: text(&index["snapshotIdentity"])?,
        tracking_scope_hash: text(&index["trackingScopeHash"])?,
        node_count: count as usize,
    })
}
fn path_key(path: &Path) -> Result<String> {
    Ok(path
        .to_str()
        .context("non Unicode native path")?
        .replace('/', "\\")
        .to_lowercase())
}
/// Resolve the existing prefix, retaining every absent component. Only an
/// actual NotFound permits ascent: denied/sharing/invalid-path errors fail shut.
fn intended_path(path: &Path) -> Result<PathBuf> {
    intended_path_with(path, |path| std::fs::symlink_metadata(path))
}
fn intended_path_with(
    path: &Path,
    mut metadata: impl FnMut(&Path) -> std::io::Result<std::fs::Metadata>,
) -> Result<PathBuf> {
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Prefix};
    ensure!(path.is_absolute(), "exclusion path must be absolute");
    let raw = path.to_str().context("non Unicode exclusion path")?;
    ensure!(
        raw.len() <= 32768 && !raw.split(['/', '\\']).any(|p| p == "." || p == ".."),
        "unsafe exclusion path component"
    );
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => ensure!(
                matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)),
                "unsupported native path namespace"
            ),
            Component::RootDir => {}
            Component::Normal(name) => {
                safe_relative(name.to_str().context("non Unicode component")?)?
            }
            _ => bail!("unsafe exclusion component"),
        }
    }
    let mut existing = path.to_path_buf();
    let mut suffix = Vec::new();
    loop {
        match metadata(&existing) {
            Ok(meta) => {
                ensure!(
                    meta.file_attributes() & 0x400 == 0,
                    "exclusion reparse alias rejected"
                );
                let mut resolved = if meta.is_dir() {
                    let pin = SafeRoot::open(&existing)?;
                    let identity = pin.identity()?;
                    let resolved = std::fs::canonicalize(&existing)?;
                    ensure!(
                        SafeRoot::open(&resolved)?.identity()? == identity
                            && SafeRoot::open(&existing)?.identity()? == identity
                            && pin.identity()? == identity,
                        "exclusion prefix changed during resolution"
                    );
                    resolved
                } else {
                    ensure!(suffix.is_empty(), "exclusion descends through a file");
                    let source =
                        noland_snapshot::SourcePath::new(&existing).map_err(source_error)?;
                    let native = source.native_metadata().map_err(source_error)?;
                    ensure!(native.reparse_tag == 0, "exclusion reparse alias rejected");
                    let resolved = std::fs::canonicalize(&existing)?;
                    let canonical = noland_snapshot::SourcePath::new(&resolved)
                        .and_then(|p| p.native_metadata())
                        .map_err(source_error)?;
                    ensure!(
                        canonical.reparse_tag == 0
                            && canonical.identity == native.identity
                            && source.native_metadata().map_err(source_error)?.identity
                                == native.identity,
                        "exclusion file changed during resolution"
                    );
                    resolved
                };
                for component in suffix.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(
                    existing
                        .file_name()
                        .context("missing native volume root")?
                        .to_owned(),
                );
                ensure!(existing.pop(), "missing native volume root");
            }
            Err(error) => return Err(error.into()),
        }
    }
}
fn overlaps(a: &Path, b: &Path) -> Result<bool> {
    let a = path_key(&intended_path(a)?)?
        .trim_end_matches('\\')
        .to_owned();
    let b = path_key(&intended_path(b)?)?
        .trim_end_matches('\\')
        .to_owned();
    Ok(a == b || a.starts_with(&(b.clone() + "\\")) || b.starts_with(&(a + "\\")))
}
fn scope_overlaps(path: &Path, leaves: Option<&BTreeSet<String>>, excluded: &Path) -> Result<bool> {
    match leaves {
        None => overlaps(path, excluded),
        Some(leaves) => {
            for leaf in leaves {
                safe_relative(leaf)?;
                ensure!(!leaf.contains('/'), "exact leaf is not a direct child");
                if overlaps(&path.join(leaf), excluded)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

/// Keep the original anyhow cause (including typed revision races) outside the
/// DB callback. The sentinel is only a rollback instruction, never public retry
/// classification. DB failures not caused by the callback remain DB failures.
fn import_checked(
    db: &StateDb,
    batches: Vec<NativeMetadataImportBatch>,
    reuse_committed: bool,
    verify: impl FnOnce() -> Result<()>,
) -> Result<Vec<bool>> {
    let mut original = None;
    let guarded = || {
        verify().map_err(|error| {
            original = Some(error);
            StateError::UnsafePath("native metadata admission rollback".into())
        })
    };
    let result = if reuse_committed {
        db.reconcile_native_metadata_staged_checked(batches, guarded)
    } else {
        db.import_native_metadata_staged_checked(batches, guarded)
            .map(|()| Vec::new())
    };
    if let Some(error) = original {
        return Err(error);
    }
    result.map_err(source_error)
}
fn safe_relative(path: &str) -> Result<()> {
    validate_relative(path)?;
    for part in path.split('/') {
        let stem = part.split('.').next().unwrap().to_uppercase();
        ensure!(
            !part.contains('~')
                && !["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"].contains(&stem.as_str()),
            "Windows device/short-name alias is not admitted"
        );
    }
    Ok(())
}
fn validate_metadata_app_id(id: &str) -> Result<()> {
    let Some(registry) = id.strip_prefix("windows-registry:") else {
        return validate_id(id);
    };
    // This is the discovery planner's opaque product ID, not a filesystem path
    // or a name to use for native opens. Preserve its exact signed spelling.
    let (hive, key) = registry
        .split_once(':')
        .context("native registry app ID lacks hive")?;
    let leaf = [
        "software\\microsoft\\windows\\currentversion\\uninstall\\",
        "software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall\\",
    ]
    .into_iter()
    .find_map(|prefix| key.strip_prefix(prefix));
    ensure!(
        id.len() <= 512
            && matches!(hive, "HKEY_CURRENT_USER" | "HKEY_LOCAL_MACHINE")
            && !key
                .chars()
                .any(|c| c.is_control() || c.is_ascii_uppercase())
            && leaf.is_some_and(|leaf| !leaf.is_empty()
                && leaf.len() <= 255
                && !leaf.contains('\\')
                && !matches!(leaf, "." | "..")),
        "invalid native registry application identity"
    );
    Ok(())
}

fn pin_roots(record: &Value) -> Result<Vec<Arc<BoundRoot>>> {
    let app: AppIdentity = serde_json::from_value(record["sourceIdentity"].clone())?;
    validate_metadata_app_id(&app.app_id.0)?;
    ensure!(
        !app.app_id.0.starts_with("quicksave.observed:") && record["tracked"] == true,
        "unconfirmed native source identity"
    );
    if let Some(id) = app.steam_app_id {
        ensure!(
            app.app_id == AppId::steam(id),
            "noncanonical Steam identity"
        );
    }
    let input = record["roots"].as_array().context("native roots missing")?;
    ensure!(
        !input.is_empty() && input.len() <= 48,
        "native root bound exceeded"
    );
    let mut roots: Vec<Arc<BoundRoot>> = Vec::new();
    let mut ids = BTreeSet::new();
    let mut leaf_count = 0;
    for value in input {
        let id = identifier(value, "id")?;
        ensure!(ids.insert(id.clone()), "duplicate native root");
        let path = PathBuf::from(value["path"].as_str().context("root path missing")?);
        ensure!(path.is_absolute(), "native root must be absolute");
        let handle = SafeRoot::open(&path)?;
        let identity: RootIdentity = serde_json::from_value(value["identity"].clone())?;
        ensure!(handle.identity()? == identity, "native root replaced");
        let allowed_files = match value.get("allowedFiles") {
            None | Some(Value::Null) => None,
            Some(value) => {
                let input = value.as_array().context("exact leaves missing")?;
                leaf_count += input.len();
                ensure!(
                    !input.is_empty() && input.len() <= 4096 && leaf_count <= 16384,
                    "exact leaf bound exceeded"
                );
                let mut leaves = BTreeSet::new();
                let mut aliases = BTreeSet::new();
                for leaf in input {
                    let leaf = leaf.as_str().context("exact leaf missing")?;
                    safe_relative(leaf)?;
                    ensure!(
                        !leaf.contains('/') && aliases.insert(leaf.to_lowercase()),
                        "duplicate/unsafe leaf"
                    );
                    leaves.insert(leaf.to_owned());
                }
                Some(leaves)
            }
        };
        let role = NativeRootRole::parse(value["role"].as_str().context("root role missing")?)?;
        ensure!(
            role != NativeRootRole::Installer || allowed_files.is_some(),
            "installer requires exact leaves"
        );
        for prior in &roots {
            ensure!(
                !match &allowed_files {
                    None =>
                        scope_overlaps(&prior.spec.path, prior.spec.allowed_files.as_ref(), &path)?,
                    Some(leaves) => {
                        let mut overlap = false;
                        for leaf in leaves {
                            overlap |= scope_overlaps(
                                &prior.spec.path,
                                prior.spec.allowed_files.as_ref(),
                                &path.join(leaf),
                            )?;
                        }
                        overlap
                    }
                },
                "overlapping native roots"
            );
        }
        roots.push(Arc::new(BoundRoot {
            spec: RootSpec {
                logical: logical_token(&app.app_id.0, &id),
                id,
                path,
                identity,
                allowed_files,
                role,
            },
            handle,
            scope: ScopeIds::default(),
        }));
    }
    Ok(roots)
}
fn check_roots_current(roots: &[Arc<BoundRoot>]) -> Result<()> {
    for root in roots {
        ensure!(
            root.handle.identity()? == root.spec.identity
                && SafeRoot::open(&root.spec.path)?.identity()? == root.spec.identity,
            "native root changed"
        );
    }
    Ok(())
}

/// Private seam for isolated authenticated admission tests. Production always
/// delegates to the real workspace's fresh grant/revocation verification.
use NativeIndexCommitAuthority as IndexWorkspace;
impl IndexWorkspace for WorkspaceStore {
    fn verify_grant(&self, kind: &str, scope: &Value, grant: &Value) -> Result<bool> {
        WorkspaceStore::verify_grant(self, kind, scope, grant)
    }
    fn app_tracking_policy(&self) -> Result<Option<Value>> {
        WorkspaceStore::app_tracking_policy(self)
    }
}
struct IndexAdmission<'a> {
    db: &'a StateDb,
    workspace: Option<&'a dyn IndexWorkspace>,
    private: &'a Path,
    state: &'a Mutex<IndexState>,
}
impl NativeEngine {
    fn index_admission(&self) -> Result<IndexAdmission<'_>> {
        Ok(IndexAdmission {
            db: &self.inner.db,
            workspace: self
                .workspace
                .as_ref()
                .map(|store| store as &dyn IndexWorkspace),
            private: self
                .inner
                .paths
                .state_root
                .parent()
                .and_then(Path::parent)
                .context("native private root missing")?,
            state: &self.inner.metadata_indices,
        })
    }
    /// Pin approved metadata roots without taking engine submission or writing the DB.
    pub fn register_materialized(&self, record: &Value) -> Result<()> {
        self.index_admission()?.register_materialized(record)
    }
    pub fn native_release_index_owner(&self, software: &str) -> Result<()> {
        let _submission = self
            .inner
            .submission
            .try_lock()
            .context("native admission busy")?;
        self.index_admission()?.native_release_index_owner(software)
    }
    pub fn native_materialize_index(
        &self,
        record: Value,
        owner: Arc<dyn NativeIndexOwner>,
    ) -> Result<Value> {
        let _submission = self
            .inner
            .submission
            .try_lock()
            .context("native admission busy")?;
        self.index_admission()?
            .native_materialize_index(record, owner)
    }

    /// Read-only collection for a registered app. Independent apps can collect
    /// concurrently; only guarded publication can write the database.
    pub fn prepare_native_index(
        &self,
        record: &Value,
        owner: Arc<dyn NativeIndexOwner>,
    ) -> Result<PreparedNativeIndex> {
        self.index_admission()?.prepare_native_index(record, owner)
    }

    /// Prepare an exact fresh Tracker observation without reopening its nodes.
    /// This is metadata only; the same guarded publication is still required.
    pub fn prepare_fresh_windows_index(
        &self,
        record: &Value,
        owner: Arc<dyn NativeIndexOwner>,
        frozen: &NativeMetadataIndex,
        evidence: &FreshWindowsMetadataIndex,
    ) -> Result<PreparedNativeIndex> {
        let admission = self.index_admission()?;
        let mut stage = "source_import_admission";
        admission
            .collect_index(record, owner, &mut stage, |scope, roots, _, protected| {
                // Authenticate the exact frozen owner and its census proof under
                // one Tracker lookup. The historic pages alone do not bind the
                // full app/instance/tracking scope.
                let header = frozen
                    .fresh_windows_header(evidence)
                    .context(CollectionReason::PageChanged)?
                    .context(CollectionReason::PageChanged)?;
                verify_fresh_scope(scope, &header)?;
                let collected =
                    collect_observed_entries(scope, record, roots, protected, |offset, limit| {
                        frozen.frozen_node_page_for_admission(offset, limit)
                    })?;
                // Collection read immutable metadata only. Check exact
                // owner/epochs again, not the full owner + header chain.
                // The authoritative checks run under the final commit guards.
                check_fresh_evidence(frozen, evidence)?;
                check_roots_current(roots).map_err(|error| {
                    categorize_native_failure(error, CollectionReason::NativeLookupFailed)
                })?;
                Ok(collected)
            })
            .map(|mut prepared| {
                prepared.fresh_observation = Some(evidence.clone());
                prepared
            })
            .map_err(|cause| NativeIndexImportFailure { stage, cause }.into())
    }

    /// The native callback must hold all Tracker revision guards through commit
    /// and bookkeeping. The concrete workspace view requires a held state lock.
    pub fn commit_prepared_native_indices(
        &self,
        indices: Vec<PreparedNativeIndex>,
        authorities: &BTreeMap<String, Value>,
        workspace: &quicksave_state::WorkspaceAdmission<'_>,
        tracker_views: &[MetadataAdmissionView<'_>],
    ) -> Result<Vec<Value>> {
        // Never wait for a submission that might itself be waiting for Tracker.
        let _submission = self
            .inner
            .submission
            .try_lock()
            .context("native admission busy")?;
        self.index_admission()?.commit_prepared_native_indices(
            indices,
            authorities,
            workspace,
            tracker_views,
        )
    }

    /// Historical SQLite readback for the desktop inventory. The exact
    /// canonical app, instance and revision are keys, not a live-source grant.
    pub fn native_metadata_history_counts(
        &self,
        scopes: &[(String, String, String)],
    ) -> Result<Vec<usize>> {
        ensure!(scopes.len() <= 4096, "too many historical source scopes");
        let scopes: Vec<_> = scopes
            .iter()
            .map(|(app, instance, revision)| {
                (
                    noland_state_core::AppId(app.clone()),
                    instance.clone(),
                    revision.clone(),
                )
            })
            .collect();
        Ok(self.inner.db.native_metadata_history_counts(&scopes)?)
    }

    /// Process-local SQLite timings; this takes no writer or admission lock.
    pub fn native_index_database_timings(&self) -> noland_state_db::DbContentionSnapshot {
        self.inner.db.contention_snapshot()
    }

    /// Diagnostic count only; no I/O or authority is inferred from it.
    pub fn native_index_durable_reuses(&self) -> Result<u64> {
        Ok(self
            .inner
            .metadata_indices
            .lock()
            .map_err(poison)?
            .metrics
            .durable_reuses)
    }

    /// Process-local numeric diagnostics only; never authority or persisted state.
    pub fn native_index_import_metrics(&self) -> Result<Value> {
        let state = self.inner.metadata_indices.lock().map_err(poison)?;
        let db = self.inner.db.contention_snapshot();
        Ok(json!({
            "transactions":db.native_import_transactions,
            "globalInvalidations":db.native_global_invalidations,
            "imports":state.metrics.imports,
            "durableReuses":state.metrics.durable_reuses,
            "freshImports":state.metrics.fresh_imports,
            "freshPreparations":state.metrics.fresh_preparations,
            "freshHeaderChecks":state.metrics.fresh_preparations,
            "freshFrozenPages":state.metrics.fresh_work.pages,
            "freshRowsAccountedAndFingerprinted":state.metrics.fresh_work.projected_rows,
            "freshPathArenaBytes":state.metrics.fresh_work.path_text_bytes,
            "freshExpandedRowScopeBytesElided":state.metrics.fresh_work.row_scope_bytes_elided,
            "nodes":state.metrics.nodes,
            "collectionUs":state.metrics.collection_us,
            "commitUs":state.metrics.commit_us,
        }))
    }
}
impl IndexAdmission<'_> {
    /// Pins only approved roots. No source/private-tree enumeration, file reads,
    /// provider access, DB writes or replacement of a capture binding.
    pub fn register_materialized(&self, record: &Value) -> Result<()> {
        let mut bytes = 0;
        charge(record, &mut bytes, 4 * 1024 * 1024)?;
        let scope = index_scope(record)?;
        let roots = pin_roots(record)?;
        let private = self.private;
        for root in &roots {
            ensure!(
                !scope_overlaps(&root.spec.path, root.spec.allowed_files.as_ref(), private)?,
                "native root overlaps private data"
            );
        }
        let candidate = Arc::new(Registration {
            record: record.clone(),
            roots,
            bytes,
        });
        let mut state = self.state.lock().map_err(poison)?;
        ensure!(
            state.registrations.len() < 1024
                || state.registrations.contains_key(&scope.software_id),
            "native registration bound exceeded"
        );
        let mut total = bytes;
        let mut count = candidate.roots.len();
        for (id, registration) in &state.registrations {
            if id != &scope.software_id {
                total += registration.bytes;
                count += registration.roots.len();
            }
        }
        ensure!(
            total <= MAX_BYTES && count <= 4096,
            "native retained registration bound exceeded"
        );
        for (registration, _, _) in state.admitted.values() {
            total += registration.bytes;
            count += registration.roots.len();
        }
        ensure!(
            total <= MAX_BYTES && count <= 4096,
            "native admitted registration bound exceeded"
        );
        if let Some(prior) = state.registrations.get(&scope.software_id) {
            if prior.record == *record {
                let prior = prior.clone();
                drop(state);
                check_roots_current(&prior.roots)?;
                let state = self.state.lock().map_err(poison)?;
                return Self::check_registration(&state, &scope, &prior);
            }
        }
        ensure!(
            !state.publishing.contains(&scope.software_id),
            "native registration is publishing"
        );
        // The admitted map keeps the old owner and pins until commit.
        let replaced = state.registrations.insert(scope.software_id, candidate);
        drop(state);
        drop(replaced);
        Ok(())
    }
    pub fn native_release_index_owner(&self, software: &str) -> Result<()> {
        let mut state = self.state.lock().map_err(poison)?;
        ensure!(
            !state.publishing.contains(software),
            "native registration is publishing"
        );
        let registration = state.registrations.remove(software);
        let admitted = state.admitted.remove(software);
        drop(state);
        drop((registration, admitted));
        Ok(())
    }

    fn check_registration(
        state: &IndexState,
        scope: &NativeIndexScope,
        registration: &Arc<Registration>,
    ) -> Result<()> {
        ensure!(
            state
                .registrations
                .get(&scope.software_id)
                .is_some_and(|current| Arc::ptr_eq(current, registration)),
            "native registration changed after metadata collection"
        );
        Ok(())
    }

    fn reserve_publication(
        &self,
        state: &mut IndexState,
        members: BTreeSet<String>,
    ) -> Result<IndexPublication<'_>> {
        ensure!(
            state.publishing.is_disjoint(&members),
            "native registration is publishing"
        );
        state.publishing.extend(members.iter().cloned());
        Ok(IndexPublication {
            state: self.state,
            members,
        })
    }
    pub fn native_materialize_index(
        &self,
        record: Value,
        owner: Arc<dyn NativeIndexOwner>,
    ) -> Result<Value> {
        let mut stage = "source_import_admission";
        self.materialize_metadata(record, owner, &mut stage)
            .map_err(|cause| NativeIndexImportFailure { stage, cause }.into())
    }
    fn prepare_native_index(
        &self,
        record: &Value,
        owner: Arc<dyn NativeIndexOwner>,
    ) -> Result<PreparedNativeIndex> {
        let mut stage = "source_import_admission";
        self.collect_index(
            record,
            owner,
            &mut stage,
            |scope, roots, owner, protected| {
                collect_targeted_index(scope, record, roots, owner, protected)
            },
        )
        .map_err(|cause| NativeIndexImportFailure { stage, cause }.into())
    }

    fn collect_index(
        &self,
        record: &Value,
        owner: Arc<dyn NativeIndexOwner>,
        stage: &mut &'static str,
        collect: impl FnOnce(
            &NativeIndexScope,
            &[Arc<BoundRoot>],
            &dyn NativeIndexOwner,
            &[NativeId],
        ) -> Result<CollectedIndex>,
    ) -> Result<PreparedNativeIndex> {
        charge(record, &mut 0, 4 * 1024 * 1024)?;
        let scope = index_scope(record)?;
        let registration = self
            .state
            .lock()
            .map_err(poison)?
            .registrations
            .get(&scope.software_id)
            .context("register native roots first")?
            .clone();
        ensure!(
            &registration.record == record,
            "native registration changed"
        );
        *stage = "source_import_verify_owner_authority";
        let protected = owner.protected_file_ids()?;
        ensure!(protected.len() <= 256, CollectionReason::MemoryBound);
        let verify = || -> Result<()> {
            owner.verify_current(&scope)?;
            ensure!(
                owner.protected_file_ids()? == protected,
                CollectionReason::ProtectedIdentity
            );
            check_roots_current(&registration.roots).map_err(|error| {
                categorize_native_failure(error, CollectionReason::NativeLookupFailed)
            })?;
            for root in &registration.roots {
                ensure!(
                    !scope_overlaps(
                        &root.spec.path,
                        root.spec.allowed_files.as_ref(),
                        self.private
                    )?,
                    "native root overlaps private data"
                );
            }
            self.verify_index_authority(
                record,
                &scope,
                &owner.root_authority(&scope)?,
                self.workspace
                    .context("native index requires workspace authority")?,
            )
        };
        verify()?;
        *stage = "source_import_read_frozen_page";
        let collection_started = Instant::now();
        let CollectedIndex {
            batch,
            fingerprint,
            bytes,
            fresh_work,
        } = collect(&scope, &registration.roots, owner.as_ref(), &protected)?;
        ensure!(
            owner.protected_file_ids()? == protected,
            CollectionReason::ProtectedIdentity
        );
        let mut state = self.state.lock().map_err(poison)?;
        Self::check_registration(&state, &scope, &registration)?;
        if let Some(work) = fresh_work {
            let metrics = &mut state.metrics;
            metrics.fresh_preparations = metrics.fresh_preparations.saturating_add(1);
            let total = &mut metrics.fresh_work;
            total.pages = total.pages.saturating_add(work.pages);
            total.projected_rows = total.projected_rows.saturating_add(work.projected_rows);
            total.path_text_bytes = total.path_text_bytes.saturating_add(work.path_text_bytes);
            total.row_scope_bytes_elided = total
                .row_scope_bytes_elided
                .saturating_add(work.row_scope_bytes_elided);
        }
        state.metrics.collection_us = state.metrics.collection_us.saturating_add(
            collection_started
                .elapsed()
                .as_micros()
                .min(u128::from(u64::MAX)) as u64,
        );
        Ok(PreparedNativeIndex {
            scope,
            registration,
            owner,
            batch,
            fingerprint,
            bytes,
            fresh_observation: None,
        })
    }

    fn materialize_metadata(
        &self,
        record: Value,
        owner: Arc<dyn NativeIndexOwner>,
        stage: &mut &'static str,
    ) -> Result<Value> {
        let PreparedNativeIndex {
            scope,
            registration,
            batch,
            fingerprint,
            ..
        } = self.collect_index(
            &record,
            owner.clone(),
            stage,
            |scope, roots, owner, protected| {
                collect_targeted_index(scope, &record, roots, owner, protected)
            },
        )?;
        *stage = "source_import_commit_admission";
        let mut entries = Some(batch);
        let mut acknowledged = None;
        let commit_started = Instant::now();
        let result = owner.with_commit_admission(&scope, &mut |authority, admission| {
            let entries = entries.take().context("native commit callback invoked more than once")?;
            // Never hold index state while waiting for Tracker/workspace admission.
            let _publication = {
                let mut state = self.state.lock().map_err(poison)?;
                Self::check_registration(&state, &scope, &registration)?;
                self.reserve_publication(&mut state, BTreeSet::from([scope.software_id.clone()]))?
            };
            let verify_guarded = || -> Result<()> {
                // This is the one complete guarded check after transactional writes
                // and immediately before commit. Supported Tracker/workspace changes
                // remain blocked through DB commit and owner bookkeeping.
                check_roots_current(&registration.roots)?;
                for root in &registration.roots {
                    ensure!(!scope_overlaps(&root.spec.path, root.spec.allowed_files.as_ref(), self.private)?,
                        "native root overlaps private data");
                }
                self.verify_guarded_index_authority(&record, &scope, authority, admission)
            };
            *stage = "source_import_commit_checked";
            import_checked(self.db, vec![entries], false, verify_guarded)?;
            // Still inside both service guards. No success or retained owner can
            // escape the DB commit -> bookkeeping revocation interval.
            let replaced = {
                let mut state = self.state.lock().map_err(poison)?;
                let replaced = state.admitted.insert(scope.software_id.clone(), (registration.clone(), owner.clone(), fingerprint));
                state.metrics.imports = state.metrics.imports.saturating_add(1);
                state.metrics.nodes = state.metrics.nodes.saturating_add(scope.node_count as u64);
                state.metrics.commit_us = state.metrics.commit_us.saturating_add(
                    commit_started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
                );
                replaced
            };
            drop(replaced);
            let ack = json!({"softwareId":scope.software_id,"sourceAppId":scope.app_id,
                "softwareInstanceId":scope.instance_id,"revisionId":scope.revision_id,
                "sourceIndexedNodes":scope.node_count,"sourceIndexMaterialized":true,"rootsOnly":false,
                "metadataOnly":true,"fileStateTrust":"VERIFY_REQUIRED","coverageTrusted":false,
                "complete":false,"saved":false,"cloudWrite":false});
            acknowledged = Some(ack.clone());
            Ok(ack)
        })?;

        ensure!(
            acknowledged.as_ref() == Some(&result),
            "native owner did not return the commit acknowledgment"
        );
        Ok(result)
    }
    fn commit_prepared_native_indices(
        &self,
        indices: Vec<PreparedNativeIndex>,
        authorities: &BTreeMap<String, Value>,
        workspace: &dyn NativeIndexCommitAuthority,
        tracker_views: &[MetadataAdmissionView<'_>],
    ) -> Result<Vec<Value>> {
        ensure!(
            !indices.is_empty() && indices.len() <= 1024 && indices.len() == authorities.len(),
            "native prepared index batch has invalid membership"
        );
        let started = Instant::now();
        let mut state = self.state.lock().map_err(poison)?;
        let mut used = 0usize;
        let mut members = BTreeSet::new();
        let mut apps = BTreeSet::new();
        let mut checks = Vec::with_capacity(indices.len());
        let mut batches = Vec::with_capacity(indices.len());
        for index in indices {
            let PreparedNativeIndex {
                scope,
                registration,
                owner,
                batch,
                fingerprint,
                bytes,
                fresh_observation,
            } = index;
            used = used
                .checked_add(bytes)
                .context("native batch byte count overflow")?;
            ensure!(
                (used <= MAX_BYTES || authorities.len() == 1)
                    && members.insert(scope.software_id.clone())
                    && apps.insert(scope.app_id.clone()),
                "native prepared index batch exceeds bounds or contains a duplicate"
            );
            Self::check_registration(&state, &scope, &registration)?;
            let authority = authorities
                .get(&scope.software_id)
                .context("native commit authority is missing")?;
            let fresh_check = fresh_observation
                .map(|proof| {
                    let view = tracker_views
                        .iter()
                        .find(|view| view.software_id() == scope.software_id)
                        .context("native fresh census requires its exact guarded Tracker view")?;
                    ensure!(
                        view.matches_fresh_windows_index(&proof),
                        "native fresh census is no longer current"
                    );
                    Ok::<_, anyhow::Error>((view, proof))
                })
                .transpose()?;
            // Same-process acknowledgements can bypass DB readback. Other
            // candidates must match the durable revision and links, or import.
            // Both paths keep live collection and the same final guards.
            let reused = state
                .admitted
                .get(&scope.software_id)
                .is_some_and(|(_, _, prior)| *prior == fingerprint);
            batches.push((batch, reused));
            checks.push((
                scope,
                registration,
                owner,
                authority,
                fingerprint,
                reused,
                fresh_check,
            ));
        }
        let publication = self.reserve_publication(&mut state, members)?;
        drop(state);
        if batches.len() > 1 && batches.iter().any(|(_, reused)| *reused) {
            // Preserve the DB's cross-app check when some rows won't be sent
            // to the writer alongside the new observations.
            let mut physical = HashMap::new();
            for (batch, _) in &batches {
                for (path, kind, stamp) in batch.observations() {
                    let observation = (kind, stamp);
                    ensure!(
                        physical
                            .insert(path, observation)
                            .is_none_or(|prior| prior == observation),
                        "conflicting native observations for physical path"
                    );
                }
            }
        }
        let batches: Vec<_> = batches
            .into_iter()
            .filter_map(|(batch, reused)| (!reused).then_some(batch))
            .collect();
        let verify_guarded = || {
            for (scope, registration, _, authority, _, _, _) in &checks {
                check_roots_current(&registration.roots)?;
                for root in &registration.roots {
                    ensure!(
                        !scope_overlaps(
                            &root.spec.path,
                            root.spec.allowed_files.as_ref(),
                            self.private
                        )?,
                        "native root overlaps private data"
                    );
                }
                self.verify_guarded_index_authority(
                    &registration.record,
                    scope,
                    authority,
                    workspace,
                )?;
            }
            for (_, _, _, _, _, _, fresh_check) in &checks {
                if let Some((view, proof)) = fresh_check {
                    ensure!(
                        view.matches_fresh_windows_index(proof),
                        "native fresh census is no longer current",
                    );
                }
            }
            Ok(())
        };
        let pending_count = batches.len();
        let mut durable = if batches.is_empty() {
            verify_guarded()?;
            Vec::new()
        } else {
            import_checked(self.db, batches, true, verify_guarded)?
        }
        .into_iter();
        ensure!(
            durable.len() == pending_count,
            "native DB returned incomplete reuse results"
        );
        let mut acknowledgements = Vec::with_capacity(checks.len());
        let mut replaced = Vec::with_capacity(checks.len());
        let mut state = self.state.lock().map_err(poison)?;
        for (scope, registration, owner, _, fingerprint, reused, fresh_check) in checks {
            replaced.extend(state.admitted.insert(
                scope.software_id.clone(),
                (registration, owner, fingerprint),
            ));
            if !reused {
                if durable.next().expect("one DB result per pending app") {
                    state.metrics.durable_reuses = state.metrics.durable_reuses.saturating_add(1);
                } else {
                    state.metrics.imports = state.metrics.imports.saturating_add(1);
                    if fresh_check.is_some() {
                        state.metrics.fresh_imports = state.metrics.fresh_imports.saturating_add(1);
                    }
                    state.metrics.nodes =
                        state.metrics.nodes.saturating_add(scope.node_count as u64);
                }
            }
            acknowledgements.push(json!({"softwareId":scope.software_id,"sourceAppId":scope.app_id,
                "softwareInstanceId":scope.instance_id,"revisionId":scope.revision_id,
                "sourceIndexedNodes":scope.node_count,"sourceIndexMaterialized":true,"rootsOnly":false,
                "metadataOnly":true,"fileStateTrust":"VERIFY_REQUIRED","coverageTrusted":false,
                "complete":false,"saved":false,"cloudWrite":false}));
        }
        state.metrics.commit_us = state
            .metrics
            .commit_us
            .saturating_add(started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
        drop(state);
        drop(publication);
        drop(replaced);
        Ok(acknowledgements)
    }

    fn verify_guarded_index_authority(
        &self,
        record: &Value,
        scope: &NativeIndexScope,
        authority: &Value,
        workspace: &dyn NativeIndexCommitAuthority,
    ) -> Result<()> {
        verify_materialized_record(
            record,
            &workspace.locked_software_record(&scope.software_id)?,
        )?;
        self.verify_index_authority(record, scope, authority, workspace)
    }

    fn verify_index_authority(
        &self,
        record: &Value,
        scope: &NativeIndexScope,
        authority: &Value,
        store: &dyn NativeIndexCommitAuthority,
    ) -> Result<()> {
        charge(authority, &mut 0, 4 * 1024 * 1024)?;
        let tracking = &authority["scope"];
        ensure!(
            tracking["version"] == 1
                && tracking["softwareId"] == scope.software_id
                && tracking["appId"] == scope.instance_id
                && tracking["sourceIdentity"] == record["sourceIdentity"]
                && authority["softwareId"] == scope.software_id
                && authority["appId"] == scope.instance_id
                && authority["sourceIdentity"] == record["sourceIdentity"]
                && record["trackingGrant"] == authority["grant"]
                && store.verify_grant("tracking", tracking, &authority["grant"])?
                && full_scope::metadata_digest(tracking)? == scope.tracking_scope_hash,
            "native tracking authority changed"
        );
        let signed = tracking["roots"]
            .as_array()
            .context("signed roots missing")?;
        let roots = record["roots"].as_array().context("roots missing")?;
        ensure!(roots.len() == signed.len(), "signed root count changed");
        for root in roots {
            let original = signed
                .iter()
                .find(|r| r["id"] == root["id"])
                .context("unsigned root")?;
            for key in ["id", "path", "role", "identity", "allowedFiles"] {
                ensure!(root[key] == original[key], "signed root changed");
            }
        }
        let enrollment = &record["autoEnrollment"];
        let policy = &enrollment["policyScope"];
        let current = store
            .app_tracking_policy()?
            .context("native policy revoked")?;
        ensure!(
            current["policyScope"] == *policy
                && current["policyGrant"] == enrollment["policyGrant"]
                && policy["enabled"] == true
                && store.verify_grant("app_tracking_policy", policy, &enrollment["policyGrant"])?
                && store.verify_grant(
                    "bundle_discovery",
                    &enrollment["discoveryScope"],
                    &enrollment["discoveryGrant"]
                )?
                && enrollment["discoveryScope"]["policyHash"]
                    == full_scope::metadata_digest(policy)?
                && tracking["autoEnrollment"]["policyHash"] == full_scope::metadata_digest(policy)?
                && tracking["autoEnrollment"]["discoveryHash"]
                    == full_scope::metadata_digest(&enrollment["discoveryScope"])?,
            "native discovery policy changed"
        );
        let exclusions = policy["excludedPaths"]
            .as_array()
            .context("native exclusions missing")?;
        ensure!(exclusions.len() <= 256, "native exclusion bound exceeded");
        for root in roots {
            for excluded in exclusions {
                let excluded = Path::new(excluded.as_str().context("invalid excluded path")?);
                ensure!(
                    excluded.is_absolute()
                        && !scope_overlaps(
                            Path::new(root["path"].as_str().context("root path missing")?),
                            root.get("allowedFiles")
                                .filter(|v| !v.is_null())
                                .map(|v| serde_json::from_value::<BTreeSet<String>>(v.clone()))
                                .transpose()?
                                .as_ref(),
                            excluded
                        )?,
                    "native root overlaps exclusion"
                );
            }
        }
        let index = &record["bundleIndexSource"];
        ensure!(index["version"] == 1, "unsupported index version");
        for kind in ["index", "manifest"] {
            let part = &index[kind];
            let name = text(&part["name"])?;
            validate_relative(&name)?;
            ensure!(!name.contains('/'), "invalid sidecar name");
            let signed = json!({"version":1,"tracking":tracking,"revisionId":scope.revision_id,
                "snapshotIdentity":scope.snapshot_identity,"kind":kind,"name":name,"hash":part["hash"]});
            ensure!(
                store.verify_grant(&format!("bundle_{kind}"), &signed, &part["grant"])?,
                "native sidecar authority changed"
            );
        }
        Ok(())
    }
}

fn check_fresh_evidence(
    frozen: &NativeMetadataIndex,
    evidence: &FreshWindowsMetadataIndex,
) -> Result<()> {
    if !evidence.matches(frozen) {
        // Preserve Tracker's typed revision error when the proof stopped
        // matching because the same authority advanced.
        frozen.revalidate().context(CollectionReason::PageChanged)?;
        bail!(CollectionReason::PageChanged);
    }
    Ok(())
}

fn verify_fresh_scope(scope: &NativeIndexScope, header: &Value) -> Result<()> {
    ensure!(
        header["version"] == 1
            && header["softwareId"] == scope.software_id
            && header["appId"] == scope.app_id
            && header["instanceId"] == scope.instance_id
            && header["revisionId"] == scope.revision_id
            && header["snapshotIdentity"] == scope.snapshot_identity
            && header["trackingScopeHash"] == scope.tracking_scope_hash
            && header["nodeCount"].as_u64() == Some(scope.node_count as u64),
        CollectionReason::PageChanged
    );
    Ok(())
}

// The only non-test caller must first match the opaque proof to the immutable
// Tracker index. This adapter never asks the owner for rows or opens node paths.
fn collect_observed_entries<'a>(
    scope: &NativeIndexScope,
    record: &Value,
    roots: &[Arc<BoundRoot>],
    protected: &[NativeId],
    mut read_page: impl FnMut(usize, usize) -> Result<NativeMetadataNodePage<'a>>,
) -> Result<CollectedIndex> {
    let app = serde_json::from_value::<AppIdentity>(record["sourceIdentity"].clone())?;
    ensure!(
        app.app_id.as_str() == scope.app_id,
        "native metadata app mismatch"
    );
    let mut stage = NativeMetadataStageBuilder::new(app, &scope.instance_id, &scope.revision_id)
        .map_err(source_error)?;
    let mut digest = start_index_fingerprint(scope, record)?;
    let mut bytes = 0;
    let mut work = FreshCollectionWork::default();
    let mut collector = EntryCollector::new(scope, roots, protected);
    read_entry_pages(
        scope,
        |offset, limit| {
            let page = read_page(offset, limit)?;
            work.pages += 1;
            let next = offset + limit.min(scope.node_count - offset);
            ensure!(
                page.offset == offset
                    && page.next_offset == (next < scope.node_count).then_some(next)
                    && page.node_count == scope.node_count
                    && page.revision_id == scope.revision_id
                    && page.metadata_identity == scope.snapshot_identity,
                CollectionReason::PageChanged
            );
            Ok(page.nodes)
        },
        |nodes| {
            let count = nodes.len();
            for node in nodes {
                let root = collector.root(node.root_id)?;
                let kind = match node.kind {
                    NativeMetadataNodeKind::File => "file",
                    NativeMetadataNodeKind::Directory => "directory",
                    NativeMetadataNodeKind::Symlink => "symlink",
                };
                collector.project(
                    root,
                    IndexNode {
                        id: Cow::Borrowed(node.id),
                        root_id: node.root_id,
                        logical_root: "",
                        path: Cow::Borrowed(node.path),
                        kind,
                        size: node.size,
                        stamp: node.stamp,
                        has_link: node.link_target_hash.is_some(),
                    },
                    |_, _| observed_windows_metadata(&node, root.spec.identity.device),
                    |path, relative, kind, stamp| {
                        let logical = &root.spec.logical;
                        charge_prepared_row(
                            &mut bytes,
                            path,
                            &relative,
                            &scope.app_id,
                            &scope.instance_id,
                            &scope.revision_id,
                            logical,
                        )?;
                        stage
                            .push(path, logical, &relative, kind, stamp)
                            .map_err(source_error)?;
                        fingerprint_row(&mut digest, path, logical, &relative, kind, stamp)
                    },
                )?;
                work.projected_rows += 1;
                work.row_scope_bytes_elided += (scope.app_id.len()
                    + scope.instance_id.len()
                    + scope.revision_id.len()
                    + root.spec.logical.len())
                    as u64;
            }
            Ok(count)
        },
    )?;
    let stage = stage.seal();
    work.path_text_bytes = stage.path_text_bytes() as u64;
    Ok(CollectedIndex {
        batch: NativeMetadataImportBatch::Compact(stage),
        fingerprint: digest.finalize(),
        bytes,
        fresh_work: Some(work),
    })
}

fn observed_windows_metadata(
    node: &NativeMetadataNode<'_>,
    volume: u64,
) -> Result<WindowsNativeMetadata> {
    let NativeNodeMetadata::Windows {
        identity,
        kind,
        size,
        creation_time,
        last_access_time,
        last_write_time,
        change_time,
        attributes,
        link_count,
        reparse_tag,
    } = node.metadata
    else {
        bail!(CollectionReason::NativeEntryRejected);
    };
    let kind = match kind {
        NativeMetadataNodeKind::File => EntryKind::File,
        NativeMetadataNodeKind::Directory => EntryKind::Directory,
        NativeMetadataNodeKind::Symlink => bail!(CollectionReason::NativeEntryRejected),
    };
    ensure!(
        identity.device == volume
            && identity.file_id != [0, 0]
            && (attributes & 0x10 != 0) == (kind == EntryKind::Directory),
        CollectionReason::NativeEntryRejected
    );
    // Rebuild the full stamp from the observed Windows metadata, independently
    // of the frozen row's stamp. FILETIME is in 100 ns ticks since 1601.
    let native_time = |ticks: i64| {
        (
            ticks.div_euclid(10_000_000) - 11_644_473_600,
            ticks.rem_euclid(10_000_000) as u32 * 100,
        )
    };
    let (modified_seconds, modified_nanoseconds) = native_time(last_write_time);
    let (changed_seconds, changed_nanoseconds) = native_time(change_time);
    Ok(WindowsNativeMetadata {
        kind,
        stamp: FileStamp {
            device: identity.device,
            file_id: identity.file_id,
            size,
            modified_seconds,
            modified_nanoseconds,
            changed_seconds,
            changed_nanoseconds,
        },
        creation_time,
        last_access_time,
        last_write_time,
        change_time,
        attributes,
        link_count,
        reparse_tag,
    })
}

struct IndexNode<'a, 'id> {
    id: Cow<'id, str>,
    root_id: &'a str,
    logical_root: &'a str,
    path: Cow<'a, str>,
    kind: &'a str,
    size: u64,
    stamp: &'a FileStamp,
    has_link: bool,
}

struct EntryCollector<'a, 'id> {
    scope: &'a NativeIndexScope,
    roots: HashMap<&'a str, &'a BoundRoot>,
    protected: HashSet<NativeId>,
    paths: HashSet<String>,
    ids: HashSet<Cow<'id, str>>,
    native_ids: HashSet<NativeId>,
    path: PathBuf,
    used: usize,
}

impl<'a, 'id> EntryCollector<'a, 'id> {
    fn new(
        scope: &'a NativeIndexScope,
        roots: &'a [Arc<BoundRoot>],
        protected: &[NativeId],
    ) -> Self {
        Self {
            scope,
            roots: roots
                .iter()
                .map(|root| (root.spec.id.as_str(), root.as_ref()))
                .collect(),
            protected: protected.iter().copied().collect(),
            paths: HashSet::new(),
            ids: HashSet::new(),
            native_ids: HashSet::new(),
            path: PathBuf::new(),
            used: 0,
        }
    }
    fn root(&self, id: &str) -> Result<&'a BoundRoot> {
        self.roots
            .get(id)
            .copied()
            .context(CollectionReason::PageChanged)
    }

    fn project<T>(
        &mut self,
        root: &BoundRoot,
        node: IndexNode<'_, 'id>,
        observe: impl FnOnce(&str, EntryKind) -> Result<WindowsNativeMetadata>,
        emit: impl FnOnce(&str, Cow<'_, str>, FileType, NativeWindowsStamp) -> Result<T>,
    ) -> Result<T> {
        let scope = self.scope;
        safe_relative(&node.path).context(CollectionReason::NativeEntryRejected)?;
        ensure!(
            (node.logical_root.is_empty() || node.logical_root == root.spec.logical)
                && node.id.as_ref() == file_id(&root.spec.logical, &node.path),
            CollectionReason::PageChanged
        );
        ensure!(!node.has_link, CollectionReason::NativeEntryRejected);
        ensure!(
            root.spec.allowed_files.as_ref().is_none_or(|leaves| {
                leaves.contains(node.path.as_ref()) && node.kind == "file"
            }),
            CollectionReason::LeafScopeChanged
        );
        let expected = match node.kind {
            "file" => EntryKind::File,
            "directory" => EntryKind::Directory,
            _ => bail!(CollectionReason::NativeEntryRejected),
        };
        // This projection is used only as a DB key, never for an open.
        self.path.clear();
        self.path.push(&root.spec.path);
        self.path.push(node.path.as_ref());
        let actual = self
            .path
            .to_str()
            .context(CollectionReason::NativeEntryRejected)?;
        for length in [
            actual.len(),
            scope.app_id.len(),
            scope.instance_id.len(),
            scope.revision_id.len(),
            root.spec.logical.len(),
            node.path.len(),
            node.id.len(),
            node.root_id.len(),
            node.kind.len(),
            512,
        ] {
            self.used = self
                .used
                .checked_add(length)
                .filter(|bytes| *bytes <= MAX_BYTES)
                .context(CollectionReason::MemoryBound)?;
        }
        ensure!(
            self.paths.insert(path_key(&self.path)?) && self.ids.insert(node.id),
            CollectionReason::DuplicateOrAlias
        );
        let native = observe(&node.path, expected).map_err(|error| {
            categorize_native_failure(error, CollectionReason::NativeEntryRejected)
        })?;
        ensure!(
            native.reparse_tag == 0 && native.attributes & 0x400 == 0,
            CollectionReason::NativeEntryRejected
        );
        ensure!(native.link_count == 1, CollectionReason::HardLink);
        let stamp = native.stamp;
        let kind = match (expected, native.kind) {
            (EntryKind::File, EntryKind::File) => {
                ensure!(node.size == stamp.size, CollectionReason::StampChanged);
                FileType::File
            }
            (EntryKind::Directory, EntryKind::Directory) => {
                ensure!(node.size == 0, CollectionReason::StampChanged);
                FileType::Directory
            }
            _ => bail!(CollectionReason::NativeEntryRejected),
        };
        ensure!(&stamp == node.stamp, CollectionReason::StampChanged);
        let native_id = (stamp.device, stamp.file_id);
        ensure!(
            !self.protected.contains(&native_id),
            CollectionReason::ProtectedIdentity
        );
        ensure!(
            self.native_ids.insert(native_id),
            CollectionReason::DuplicateOrAlias
        );
        emit(
            actual,
            node.path,
            kind,
            NativeWindowsStamp {
                volume: stamp.device,
                file_id: stamp.file_id,
                size: stamp.size,
                modified_seconds: stamp.modified_seconds,
                modified_nanoseconds: stamp.modified_nanoseconds,
                changed_seconds: stamp.changed_seconds,
                changed_nanoseconds: stamp.changed_nanoseconds,
            },
        )
    }
}

fn read_entry_pages<T>(
    scope: &NativeIndexScope,
    mut page: impl FnMut(usize, usize) -> Result<Vec<T>>,
    mut project_page: impl FnMut(Vec<T>) -> Result<usize>,
) -> Result<()> {
    ensure!(scope.node_count <= MAX_NODES, CollectionReason::MemoryBound);
    let mut page = |offset, limit| {
        page(offset, limit)
            .map_err(|error| categorize_native_failure(error, CollectionReason::PageChanged))
    };
    for offset in (0..scope.node_count).step_by(PAGE) {
        let limit = PAGE.min(scope.node_count - offset);
        let nodes = page(offset, limit)?;
        ensure!(nodes.len() == limit, CollectionReason::PageChanged);
        ensure!(project_page(nodes)? == limit, CollectionReason::PageChanged);
    }
    ensure!(
        page(scope.node_count, 1)?.is_empty(),
        CollectionReason::PageChanged
    );
    Ok(())
}

fn collect_entries(
    scope: &NativeIndexScope,
    roots: &[Arc<BoundRoot>],
    owner: &dyn NativeIndexOwner,
    protected: &[NativeId],
) -> Result<Vec<NativeMetadataEntry>> {
    let mut collector = EntryCollector::new(scope, roots, protected);
    let mut entries = Vec::with_capacity(scope.node_count.min(4096));
    read_entry_pages(
        scope,
        |offset, limit| owner.node_page(scope, offset, limit),
        |nodes| {
            // Sibling paths need not be adjacent in frozen pages. Share pinned
            // parents within a page, then restore the frozen fingerprint order.
            let parent = |path: &str| path.rfind('/').unwrap_or(0);
            let mut nodes: Vec<_> = nodes.into_iter().enumerate().collect();
            nodes.sort_unstable_by(|(_, left), (_, right)| {
                left.root_id.cmp(&right.root_id).then_with(|| {
                    left.path[..parent(&left.path)].cmp(&right.path[..parent(&right.path)])
                })
            });
            let mut collected = Vec::with_capacity(nodes.len());
            let mut nodes = nodes.into_iter().peekable();
            while let Some(first) = nodes.next() {
                let root = collector.root(&first.1.root_id)?;
                root.handle
                    .with_windows_target_metadata(&root.spec.identity, |inspect| {
                        let run = std::iter::once(first).chain(std::iter::from_fn(|| {
                            nodes.next_if(|(_, next)| next.root_id == root.spec.id)
                        }));
                        for (ordinal, node) in run {
                            let row = collector.project(
                                root,
                                IndexNode {
                                    id: Cow::Owned(node.id),
                                    root_id: &node.root_id,
                                    logical_root: &node.logical_root,
                                    path: Cow::Owned(node.path),
                                    kind: &node.kind,
                                    size: node.size,
                                    stamp: &node.stamp,
                                    has_link: node.link_target_hash.is_some(),
                                },
                                &mut *inspect,
                                |path, relative, file_type, stamp| {
                                    Ok(NativeMetadataEntry {
                                        app_id: scope.app_id.clone(),
                                        instance_id: scope.instance_id.clone(),
                                        revision: scope.revision_id.clone(),
                                        path: path.into(),
                                        logical_root: root.spec.logical.clone(),
                                        relative_path: relative.into_owned(),
                                        file_type,
                                        stamp,
                                    })
                                },
                            )?;
                            collected.push((ordinal, row));
                        }
                        Ok(())
                    })
                    .map_err(|error| {
                        categorize_native_failure(error, CollectionReason::NativeLookupFailed)
                    })?;
            }
            collected.sort_unstable_by_key(|(ordinal, _)| *ordinal);
            let count = collected.len();
            entries.extend(collected.into_iter().map(|(_, entry)| entry));
            Ok(count)
        },
    )?;
    owner
        .verify_current(scope)
        .context(CollectionReason::PageChanged)?;
    check_roots_current(roots)
        .map_err(|error| categorize_native_failure(error, CollectionReason::NativeLookupFailed))?;
    Ok(entries)
}
