// SPDX-License-Identifier: GPL-3.0-only
//! Native, fail-closed filesystem access. All implementation in this crate is
//! original QuickSave code; no code was copied from the No Land snapshot.
//!
//! A root pins every ancestor, not just the final directory. Operations reject
//! changed namespace edges instead of following replacement paths. This provides
//! stable-file capture, NOT an application-consistent or atomic tree snapshot.
//! A failed durability check after publication can leave the new file present;
//! callers must treat errors as failures, not as a promise of rollback.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

#[cfg(any(unix, windows))]
use std::collections::BTreeSet;

#[cfg(any(unix, windows))]
mod overlap;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(all(
    debug_assertions,
    feature = "faststore-staging",
    any(target_os = "macos", windows)
))]
#[cfg_attr(windows, path = "managed_windows.rs")]
#[cfg_attr(target_os = "macos", path = "managed_macos.rs")]
mod managed;
#[cfg(all(
    debug_assertions,
    feature = "faststore-staging",
    any(target_os = "macos", windows)
))]
pub fn enrolled_faststore_key(slot: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    managed_key(slot)?
        .ok_or_else(|| anyhow::anyhow!("FastStore requires an enrolled local repository key"))
}
#[cfg(all(
    debug_assertions,
    feature = "faststore-staging",
    any(target_os = "macos", windows)
))]
pub fn create_managed_key(slot: &str, key: &[u8; 32]) -> Result<()> {
    validate_slot(slot)?;
    managed::create_if_missing(slot, key)
}
#[cfg(all(
    debug_assertions,
    feature = "faststore-staging",
    any(target_os = "macos", windows)
))]
pub fn managed_key(slot: &str) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
    validate_slot(slot)?;
    managed::load(slot)
}
#[cfg(all(
    debug_assertions,
    feature = "faststore-staging",
    any(target_os = "macos", windows)
))]
fn validate_slot(slot: &str) -> Result<()> {
    anyhow::ensure!(
        slot.len() == 64
            && slot
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        "Invalid managed key slot"
    );
    Ok(())
}

mod directories;
#[cfg(windows)]
pub use directories::known_folder;

/// Includes ctime/change-time as well as length and mtime, so replacing a file
/// or modifying it and restoring its mtime does not pass normal revalidation.
/// Native IDs are opaque and meaningful only on the originating filesystem.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileStamp {
    pub device: u64,
    pub file_id: [u64; 2],
    pub size: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: u32,
    pub changed_seconds: i64,
    pub changed_nanoseconds: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub relative_path: String,
    pub is_directory: bool,
    /// Directories have size zero; file sizes are native metadata lengths.
    pub size: u64,
}

/// Exact no-follow kind. Links are metadata, never traversal edges.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

/// A stable observation of the link itself, not of its target.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeLinkStamp {
    pub stamp: FileStamp,
    pub target: String,
    /// Windows needs this bit to recreate a link; Unix links have no such bit.
    pub target_is_directory: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MetadataEntry {
    pub relative_path: String,
    pub kind: EntryKind,
    pub stamp: FileStamp,
    pub link: Option<NativeLinkStamp>,
}

#[cfg(windows)]
pub use windows::browser::open_oauth_browser;
#[cfg(windows)]
pub use windows::{
    flush_native_directory, PrivateDirectory, PrivateFileVersion, PrivateLock,
    WindowsMetadataEntry, WindowsNativeMetadata, WindowsVolumeFlushError,
};
#[cfg(all(test, not(windows)))]
#[path = "windows/browser.rs"]
mod windows_browser_validation_tests;

/// Non-secret native directory identity for binding a prepared authorization to
/// a later owned worker. Paths and mutable timestamps are not directory IDs.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RootIdentity {
    pub device: u64,
    pub file_id: [u64; 2],
}

/// Which root could not be inspected by directory-identity approval. In
/// particular, a protected-side failure is NOT evidence the app root is absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryIdentityInspectionSide {
    Selected,
    Protected,
}

impl std::fmt::Display for DirectoryIdentityInspectionSide {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Selected => "selected-root",
            Self::Protected => "protected-root",
        })
    }
}

/// Additional typed context from `SafeRoot::overlaps_for_approval_batch`.
/// `Some(index)` identifies the protected input; `None` means the selected root
/// or a batch-wide bound. The original inspection/native error remains available
/// through anyhow downcasting. No partial approval vector is returned on error.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApprovalBatchFailure {
    pub protected_index: Option<usize>,
}

impl std::fmt::Display for ApprovalBatchFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.protected_index {
            Some(index) => write!(formatter, "approval batch protected root at index {index}"),
            None => formatter.write_str("approval batch selected root or batch bound"),
        }
    }
}

impl std::error::Error for ApprovalBatchFailure {}

/// A shared Windows approval group exceeded its retained inventory budget.
/// A caller may retry with independent, freshly verified pair proofs.
#[cfg(windows)]
#[derive(Debug)]
pub struct ApprovalGroupBudgetExceeded;

#[cfg(windows)]
impl std::fmt::Display for ApprovalGroupBudgetExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Windows approval group exceeds shared inventory budget")
    }
}

#[cfg(windows)]
impl std::error::Error for ApprovalGroupBudgetExceeded {}

/// Typed context from Windows grouped overlap approval. For a native failure,
/// `pair_index` and `DirectoryIdentityInspectionFailure::side` together name
/// the exact input pin that failed. `None` means a group admission bound.
#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApprovalGroupFailure {
    pub pair_index: Option<usize>,
}

#[cfg(windows)]
impl std::fmt::Display for ApprovalGroupFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.pair_index {
            Some(index) => write!(formatter, "approval group pair at index {index}"),
            None => formatter.write_str("approval group admission bound"),
        }
    }
}

#[cfg(windows)]
impl std::error::Error for ApprovalGroupFailure {}

/// The phase that failed, not a classification derived from an error message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectoryIdentityInspectionStage {
    ValidatePinnedRoot,
    RecordDirectories,
    VerifyDirectories,
    RevalidateRootIdentity,
    RevalidatePinnedRoot,
    UnsupportedPlatform,
    NativeNamespaceProof,
}

impl std::fmt::Display for DirectoryIdentityInspectionStage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ValidatePinnedRoot => "validate pinned root",
            Self::RecordDirectories => "record directory census",
            Self::VerifyDirectories => "verify directory census",
            Self::RevalidateRootIdentity => "revalidate root ID",
            Self::RevalidatePinnedRoot => "revalidate pinned root after census",
            Self::UnsupportedPlatform => "native inspection unsupported",
            Self::NativeNamespaceProof => "validate native namespace proof",
        })
    }
}

/// Typed context on every error returned by overlaps_directory_identities().
/// Use anyhow::Error::downcast_ref::<DirectoryIdentityInspectionFailure>() even
/// through additional caller context; do not classify the Display text.
///
/// This is an error context, not a replacement for the underlying native error.
/// Root/global failures or an unavailable location have relative_path == None.
/// Otherwise the path identifies the native directory being inspected (possibly
/// a containing directory), relative to `side`'s root. Unix bytes are not lossy.
/// Construction is private to this boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirectoryIdentityInspectionFailure {
    pub side: DirectoryIdentityInspectionSide,
    pub stage: DirectoryIdentityInspectionStage,
    pub relative_path: Option<PathBuf>,
}

impl DirectoryIdentityInspectionFailure {
    fn new(
        side: DirectoryIdentityInspectionSide,
        stage: DirectoryIdentityInspectionStage,
        relative_path: Option<PathBuf>,
    ) -> Self {
        Self {
            side,
            stage,
            relative_path,
        }
    }

    fn attach<T>(
        result: Result<T>,
        side: DirectoryIdentityInspectionSide,
        stage: DirectoryIdentityInspectionStage,
    ) -> Result<T> {
        result.map_err(|error| {
            #[cfg(any(unix, windows))]
            let relative_path = overlap::failure_relative_path(&error);
            #[cfg(not(any(unix, windows)))]
            let relative_path = None;
            error.context(Self::new(side, stage, relative_path))
        })
    }
}

impl std::fmt::Display for DirectoryIdentityInspectionFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} directory-identity approval: {}",
            self.side, self.stage
        )?;
        if let Some(relative_path) = &self.relative_path {
            write!(formatter, " at {relative_path:?}")?;
        }
        Ok(())
    }
}

impl std::error::Error for DirectoryIdentityInspectionFailure {}

pub const MAX_TREE_ENTRIES: usize = 1_000_000;
pub const MAX_DEPTH: usize = 128;
pub const MAX_PATH_BYTES: usize = 32_768;
pub const MAX_TREE_PATH_BYTES: usize = 128 * 1024 * 1024;

#[cfg(any(unix, windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DirectoryIdentity {
    device: u64,
    file_id: [u64; 2],
}

/// A pinned native root. It never creates the root or follows symlinks.
pub struct SafeRoot {
    #[cfg(unix)]
    inner: unix::Root,
    #[cfg(windows)]
    inner: windows::Root,
}

impl SafeRoot {
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        return Ok(Self {
            inner: unix::Root::open(path)?,
        });
        #[cfg(windows)]
        return Ok(Self {
            inner: windows::Root::open(path)?,
        });
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            bail!("safe native filesystem access is unsupported on this platform")
        }
    }

    /// Direct names only. Callers open selected records through the pinned root.
    pub fn direct_names(&self) -> Result<Vec<String>> {
        #[cfg(any(unix, windows))]
        return self.inner.direct_names();
        #[cfg(not(any(unix, windows)))]
        bail!("safe native directory traversal is unsupported on this platform")
    }

    /// A bounded, deterministic, lexicographically ordered walk.
    /// Any invalid entry fails the whole walk; entries are never skipped.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        #[cfg(any(unix, windows))]
        return self.inner.entries();
        #[cfg(not(any(unix, windows)))]
        bail!("safe native directory traversal is unsupported on this platform")
    }

    /// Projects sorted exact names of direct, single-link regular files under
    /// the expected pinned Windows root. The predicate sees only names listed
    /// as ordinary files. Skipped entries and file payloads are never opened.
    /// More than `limit` results is an error, not a truncated projection.
    /// This observation does not authorize any name for source capture.
    #[cfg(windows)]
    pub fn project_windows_installation_leaves(
        &self,
        expected: &RootIdentity,
        limit: usize,
        allowed_name: impl FnMut(&str) -> bool,
    ) -> Result<Vec<String>> {
        self.inner
            .project_windows_installation_leaves(expected, limit, allowed_name)
    }

    /// Bounded deterministic metadata walk, including confined symbolic links.
    /// It never reads through a link; unknown reparse/special kinds fail.
    pub fn metadata_entries(&self) -> Result<Vec<MetadataEntry>> {
        #[cfg(any(unix, windows))]
        return self.inner.metadata_entries();
        #[cfg(not(any(unix, windows)))]
        bail!("native no-follow metadata enumeration is unsupported on this platform")
    }

    /// The same bounded no-follow inventory as `metadata_entries`, with a
    /// callback on each opened directory BEFORE listing its child names. The
    /// root is visited with an empty relative path. The borrowed native handle
    /// identifies the actual directory being enumerated, not a reopened name.
    ///
    /// Use this to install observation while walking; no second traversal is
    /// performed. Callback errors abort the inventory. Callbacks must not mutate
    /// the source or consume the directory stream. Results remain provisional
    /// until the full walk and its namespace/stamp checks succeed. This is not
    /// an application lock or a guarantee of complete OS event delivery.
    pub fn metadata_entries_with_directory_visitor(
        &self,
        mut before_enumeration: impl FnMut(&str, &File) -> Result<()>,
    ) -> Result<Vec<MetadataEntry>> {
        #[cfg(any(unix, windows))]
        return self
            .inner
            .metadata_entries_with_directory_visitor(&mut before_enumeration);
        #[cfg(not(any(unix, windows)))]
        {
            let _ = &mut before_enumeration;
            bail!("native no-follow metadata enumeration is unsupported on this platform")
        }
    }

    /// Visits a bounded, no-follow Windows metadata census under the expected
    /// pinned identity; returns the root's own observation. Each call starts
    /// a fresh walk. Results are provisional until the call succeeds.
    #[cfg(windows)]
    pub fn visit_windows_metadata(
        &self,
        expected: &RootIdentity,
        visit: impl FnMut(WindowsMetadataEntry) -> Result<()>,
    ) -> Result<WindowsNativeMetadata> {
        self.inner
            .visit_windows_metadata(expected, windows::CensusAccess::Tracking, visit)
    }

    /// Same census, with `READ_CONTROL` required on every observation and
    /// named reconfirmation. Does not open file payloads or grant source authority.
    #[cfg(windows)]
    pub fn visit_windows_source_metadata(
        &self,
        expected: &RootIdentity,
        visit: impl FnMut(WindowsMetadataEntry) -> Result<()>,
    ) -> Result<WindowsNativeMetadata> {
        self.inner
            .visit_windows_metadata(expected, windows::CensusAccess::Source, visit)
    }

    /// Observe only the named single-component regular files, without listing
    /// siblings or opening payloads. A missing leaf is reported as `Ok(None)`;
    /// all other failures must be rejected by the visitor. Results are
    /// provisional until the enclosing root recheck succeeds.
    #[cfg(windows)]
    pub fn visit_windows_file_metadata<'a>(
        &self,
        expected: &RootIdentity,
        leaves: impl IntoIterator<Item = &'a str>,
        visit: impl FnMut(&str, Result<Option<WindowsNativeMetadata>>) -> Result<()>,
    ) -> Result<()> {
        self.inner.visit_windows_file_metadata(
            expected,
            leaves,
            windows::CensusAccess::Tracking,
            visit,
        )
    }

    /// Selected-leaf variant of `visit_windows_source_metadata`. As with the
    /// ordinary census, the visitor must reject all errors, not treat them as absence.
    #[cfg(windows)]
    pub fn visit_windows_source_file_metadata<'a>(
        &self,
        expected: &RootIdentity,
        leaves: impl IntoIterator<Item = &'a str>,
        visit: impl FnMut(&str, Result<Option<WindowsNativeMetadata>>) -> Result<()>,
    ) -> Result<()> {
        self.inner.visit_windows_file_metadata(
            expected,
            leaves,
            windows::CensusAccess::Source,
            visit,
        )
    }

    /// Inspect only requested regular files or directories under the expected
    /// pinned Windows root. No listing, payload access or reparse resolution.
    /// Consecutive targets with the same exact parent path share one pinned
    /// chain. Every target and its named parents are still reconfirmed. The
    /// chain is dropped on parent change, lookup error, or callback exit;
    /// results are provisional until the enclosing root recheck succeeds.
    #[cfg(windows)]
    pub fn with_windows_target_metadata<T>(
        &self,
        expected: &RootIdentity,
        inspect: impl FnOnce(
            &mut dyn FnMut(&str, EntryKind) -> Result<WindowsNativeMetadata>,
        ) -> Result<T>,
    ) -> Result<T> {
        self.inner.with_windows_target_metadata(expected, inspect)
    }

    pub fn read_link(&self, relative: &str) -> Result<NativeLinkStamp> {
        validate_relative(relative)?;
        #[cfg(any(unix, windows))]
        return self.inner.read_link(relative);
        #[cfg(not(any(unix, windows)))]
        bail!("native no-follow symbolic link inspection is unsupported on this platform")
    }

    pub fn verify_link(&self, relative: &str, before: &NativeLinkStamp) -> Result<()> {
        anyhow::ensure!(
            self.read_link(relative)? == *before,
            "symbolic link changed: {relative}"
        );
        Ok(())
    }

    /// Compare one Linux symlink's literal text with a reviewed, bounded UTF-8
    /// absolute Unix path or its canonical relative spelling from the pinned
    /// link parent. `expected` must have no control characters, redundant
    /// separators, trailing slash (except `/`), or dot components.
    ///
    /// Does not open or resolve the referent. A match is not evidence of the
    /// referent's existence, identity, or approval. Different link text returns
    /// `Ok(false)`; invalid paths, a missing or non-symlink leaf, and failed
    /// native rechecks return errors.
    #[cfg(target_os = "linux")]
    pub fn matches_reviewed_linux_link(&self, relative: &str, expected: &Path) -> Result<bool> {
        self.inner.matches_reviewed_linux_link(relative, expected)
    }

    /// Creates exactly one link, without replacing any entry or resolving its
    /// target. Parents must be real existing directories beneath this root.
    pub fn create_new_relative_symlink(
        &self,
        relative: &str,
        target: &str,
        target_is_directory: Option<bool>,
    ) -> Result<NativeLinkStamp> {
        validate_link_target(relative, target)?;
        #[cfg(any(unix, windows))]
        return self
            .inner
            .create_new_relative_symlink(relative, target, target_is_directory);
        #[cfg(not(any(unix, windows)))]
        bail!("native confined symbolic link creation is unsupported on this platform")
    }

    pub fn read_file(&self, relative: &str) -> Result<(File, FileStamp)> {
        validate_relative(relative)?;
        #[cfg(any(unix, windows))]
        return self.inner.read_file(relative);
        #[cfg(not(any(unix, windows)))]
        bail!("safe native file reads are unsupported on this platform")
    }

    /// Observe a regular file through retained no-follow native parents without
    /// asking for payload read access. This is metadata, not content/readability
    /// proof; capture must still use `read_file` and validate the actual bytes.
    pub fn file_metadata(&self, relative: &str) -> Result<FileStamp> {
        validate_relative(relative)?;
        #[cfg(any(unix, windows))]
        return self.inner.file_metadata(relative);
        #[cfg(not(any(unix, windows)))]
        bail!("native no-follow file metadata is unsupported on this platform")
    }

    /// Open a real read-only native directory below this pinned root. Relative
    /// paths must be nonempty; no symlink/reparse component is ever followed.
    /// For the selected root itself use clone_root_directory_handle().
    pub fn open_directory(&self, relative: &str) -> Result<File> {
        validate_relative(relative)?;
        #[cfg(any(unix, windows))]
        return self.inner.open_directory(relative);
        #[cfg(not(any(unix, windows)))]
        bail!("native anchored directory opens are unsupported on this platform")
    }

    /// A fresh real handle to the pinned root, with namespace checks before and
    /// after. Its enumeration cursor is independent, not a dup-shared offset.
    pub fn clone_root_directory_handle(&self) -> Result<File> {
        #[cfg(any(unix, windows))]
        return self.inner.clone_root_directory_handle();
        #[cfg(not(any(unix, windows)))]
        bail!("native pinned root-directory handles are unsupported on this platform")
    }

    pub fn verify_file(&self, relative: &str, before: &FileStamp) -> Result<()> {
        let (_file, after) = self.read_file(relative)?;
        if before != &after {
            bail!("source file identity or contents changed: {relative}");
        }
        Ok(())
    }

    /// Cheap equality of pinned final native directory IDs. Unlike overlaps(),
    /// this does not scan descendants and does not equate parent/child roots.
    pub fn same_root(&self, other: &SafeRoot) -> Result<bool> {
        #[cfg(any(unix, windows))]
        {
            self.inner.check()?;
            other.inner.check()?;
            let same =
                self.inner.directory_identity(None)? == other.inner.directory_identity(None)?;
            self.inner.check()?;
            other.inner.check()?;
            Ok(same)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = other;
            bail!("native root-identity comparison is unsupported on this platform")
        }
    }

    pub fn identity(&self) -> Result<RootIdentity> {
        #[cfg(any(unix, windows))]
        {
            // The native root query already revalidates the full retained
            // chain before and after reading the live directory identity.
            let identity = self.inner.directory_identity(None)?;
            Ok(RootIdentity {
                device: identity.device,
                file_id: identity.file_id,
            })
        }
        #[cfg(not(any(unix, windows)))]
        bail!("native directory identity is unsupported on this platform")
    }

    /// Detects native directory overlap, not lexical path-prefix overlap.
    ///
    /// After an ancestor-ID fast path, both bounded trees are inspected and all
    /// native directory IDs are intersected. This also catches shared descendant
    /// directories exposed by bind mounts/firmlinks that skip physical ancestors
    /// in a selected pathname. Confined links are metadata-only and never
    /// traversed; unsupported/escaping entries fail as in metadata_entries().
    /// A disjoint result is never inferred from strings alone.
    ///
    /// This is a validated scan, not an atomic namespace lock. Callers must
    /// recheck before mutation/commit if the selected trees can change.
    pub fn overlaps(&self, other: &SafeRoot) -> Result<bool> {
        #[cfg(any(unix, windows))]
        {
            self.inner.check()?;
            other.inner.check()?;
            let result = (|| -> Result<bool> {
                if self.inner.ancestors_overlap(&other.inner) {
                    return Ok(true);
                }
                let left = self.directory_identities()?;
                let right = other.directory_identities()?;
                Ok(!left.is_disjoint(&right))
            })();
            // Revalidate both even after a scan error; never turn a stale root
            // into a negative overlap result.
            self.inner.check()?;
            other.inner.check()?;
            result
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = other;
            bail!("native directory-overlap detection is unsupported on this platform")
        }
    }

    /// Directory-identity approval only, NOT a capture/readability check.
    ///
    /// The receiver is the selected root and `protected` is the excluded root.
    /// After checking pinned ancestors, bounded native directory-only censuses
    /// detect shared descendants (including bind mounts/firmlinks). Files and
    /// symbolic links are not opened, followed, or read for their target text.
    /// Regular-file changes and directory timestamps are not stability evidence.
    /// Directory replacements, topology changes, inaccessible directories, and
    /// exhausted bounds fail with DirectoryIdentityInspectionFailure context,
    /// retaining the underlying native error and any known relative directory.
    ///
    /// No negative result is inferred from lexical prefixes or ancestors alone.
    /// Without an OS proof excluding descendant aliases, BOTH directory trees
    /// are inspected. Capture must still use the stricter traversal/read APIs.
    /// This is a validated census, not an atomic namespace or mount lock.
    pub fn overlaps_directory_identities(&self, protected: &SafeRoot) -> Result<bool> {
        #[cfg(any(unix, windows))]
        {
            use crate::DirectoryIdentityInspectionSide::{Protected, Selected};
            use crate::DirectoryIdentityInspectionStage::{
                RevalidatePinnedRoot, RevalidateRootIdentity, ValidatePinnedRoot,
            };
            DirectoryIdentityInspectionFailure::attach(
                self.inner.check(),
                Selected,
                ValidatePinnedRoot,
            )?;
            DirectoryIdentityInspectionFailure::attach(
                protected.inner.check(),
                Protected,
                ValidatePinnedRoot,
            )?;
            let result = (|| -> Result<bool> {
                if self.inner.ancestors_overlap(&protected.inner) {
                    return Ok(true);
                }
                let selected = overlap::directory_identities(&self.inner, Selected)?;
                let protected_identity = DirectoryIdentityInspectionFailure::attach(
                    protected.inner.directory_identity(None),
                    Protected,
                    RevalidateRootIdentity,
                )?;
                if selected.contains(&protected_identity) {
                    // A real descendant alias of the protected root is already
                    // proof of overlap; do not open its protected subtree again.
                    return Ok(true);
                }
                let excluded = overlap::directory_identities(&protected.inner, Protected)?;
                Ok(!selected.is_disjoint(&excluded))
            })();
            // Evaluate both checks, even when the census failed. A changed root
            // must never be converted into a disjoint result.
            let selected_check = DirectoryIdentityInspectionFailure::attach(
                self.inner.check(),
                Selected,
                RevalidatePinnedRoot,
            );
            let protected_check = DirectoryIdentityInspectionFailure::attach(
                protected.inner.check(),
                Protected,
                RevalidatePinnedRoot,
            );
            selected_check?;
            protected_check?;
            result
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = protected;
            DirectoryIdentityInspectionFailure::attach(
                Err(anyhow::anyhow!(
                    "native directory-identity approval is unsupported on this platform"
                )),
                DirectoryIdentityInspectionSide::Selected,
                DirectoryIdentityInspectionStage::UnsupportedPlatform,
            )
        }
    }

    /// Approval-only overlap check. On a verified Linux ext4 mount or macOS
    /// boot APFS Data layout, use native topology and pinned physical ancestry
    /// without enumerating either tree. Unsupported or ambiguous layouts fall
    /// back to the directory-ID census; a missing proof is not disjointness.
    /// This does not grant payload readability, capture consistency, or Saved.
    pub fn overlaps_for_approval(&self, protected: &SafeRoot) -> Result<bool> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use DirectoryIdentityInspectionSide::{Protected, Selected};
            use DirectoryIdentityInspectionStage::{
                NativeNamespaceProof, RevalidatePinnedRoot, ValidatePinnedRoot,
            };
            DirectoryIdentityInspectionFailure::attach(
                self.inner.check(),
                Selected,
                ValidatePinnedRoot,
            )?;
            DirectoryIdentityInspectionFailure::attach(
                protected.inner.check(),
                Protected,
                ValidatePinnedRoot,
            )?;
            #[cfg(target_os = "linux")]
            let native_proof = self.inner.ext4_overlap_proof(&protected.inner);
            #[cfg(target_os = "macos")]
            let native_proof = self.inner.apfs_data_overlap_proof(&protected.inner);
            let proof = DirectoryIdentityInspectionFailure::attach(
                native_proof,
                Protected,
                NativeNamespaceProof,
            );
            let selected_check = DirectoryIdentityInspectionFailure::attach(
                self.inner.check(),
                Selected,
                RevalidatePinnedRoot,
            );
            let protected_check = DirectoryIdentityInspectionFailure::attach(
                protected.inner.check(),
                Protected,
                RevalidatePinnedRoot,
            );
            selected_check?;
            protected_check?;
            if let Some(overlap) = proof? {
                return Ok(overlap);
            }
        }
        self.overlaps_directory_identities(protected)
    }

    /// Approval results in protected-input order, with no partial result on error.
    ///
    /// Windows reuses the selected census and any repeated references to the
    /// exact same protected pin only within this call, then completely reverifies
    /// recorded topology and pinned roots before returning. No lexical or
    /// cross-volume disjointness shortcut is used. At most 64 protected roots and 131,072 retained directory
    /// observations / 32 MiB summed relative paths across the batch are allowed.
    /// Existing per-walk work/depth limits also apply. This is not an atomic
    /// namespace lock or authority for a later capture; nothing is cached.
    ///
    /// Other platforms preserve the existing per-pair approval implementation.
    /// Errors add `ApprovalBatchFailure` without erasing inspection/native causes.
    /// Empty input returns an empty vector without inspecting the selected root.
    pub fn overlaps_for_approval_batch(&self, protected: &[&SafeRoot]) -> Result<Vec<bool>> {
        if protected.len() > 64 {
            return Err(
                anyhow::anyhow!("approval batch exceeds 64 protected roots").context(
                    ApprovalBatchFailure {
                        protected_index: None,
                    },
                ),
            );
        }
        if protected.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(windows)]
        {
            overlap::approval_batch(self, protected)
        }
        #[cfg(not(windows))]
        {
            protected
                .iter()
                .enumerate()
                .map(|(index, root)| {
                    self.overlaps_for_approval(root).map_err(|error| {
                        let protected_index = match error
                            .downcast_ref::<DirectoryIdentityInspectionFailure>()
                        {
                            Some(failure)
                                if failure.side == DirectoryIdentityInspectionSide::Selected =>
                            {
                                None
                            }
                            _ => Some(index),
                        };
                        error.context(ApprovalBatchFailure { protected_index })
                    })
                })
                .collect()
        }
    }

    /// Windows approval for a group of `(selected, protected)` pairs. Returns
    /// answers in input order or one typed error, never partial approval.
    /// One native census is recorded and then reverified for each exact pin
    /// that needs a census. Distinct pins are not merged by path or file ID.
    /// Positive native ancestry/root-ID proofs still need live pin checks.
    /// The batch inventory limits apply across the group; at most 64 distinct
    /// pins and 2,016 input pairs (including repeats) are admitted. A fresh
    /// group does fresh native work. This is not an atomic namespace lock.
    #[cfg(windows)]
    pub fn overlaps_for_approval_group(pairs: &[(&SafeRoot, &SafeRoot)]) -> Result<Vec<bool>> {
        if pairs.len() > 2_016 {
            return Err(anyhow::anyhow!("approval group exceeds 2016 input pairs")
                .context(ApprovalGroupFailure { pair_index: None }));
        }
        overlap::approval_group(pairs)
    }

    /// Finds a regular file with the same native device/file ID anywhere in this
    /// bounded tree, including hard-link and bind-mounted namespace aliases.
    ///
    /// Candidates are selected by the supplied length to bound unnecessary
    /// opens, then compared by device and file ID ONLY, not modification times.
    /// No file contents are read. The caller must independently verify a key's
    /// length/content/stability; this is an alias guard, not key verification.
    pub fn contains_file_identity(&self, stamp: &FileStamp) -> Result<bool> {
        #[cfg(any(unix, windows))]
        {
            self.inner.check()?;
            let result = (|| -> Result<bool> {
                for entry in self.metadata_entries()? {
                    if entry.kind != EntryKind::File || entry.stamp.size != stamp.size {
                        continue;
                    }
                    let (_file, current) = self.read_file(&entry.relative_path)?;
                    if current.device == stamp.device && current.file_id == stamp.file_id {
                        return Ok(true);
                    }
                }
                Ok(false)
            })();
            self.inner.check()?;
            result
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = stamp;
            bail!("native file-identity search is unsupported on this platform")
        }
    }

    #[cfg(any(unix, windows))]
    fn directory_identities(&self) -> Result<BTreeSet<DirectoryIdentity>> {
        let entries = self.metadata_entries()?;
        let mut identities = BTreeSet::new();
        identities.insert(self.inner.directory_identity(None)?);
        // Store entry indices rather than another copy of bounded path strings.
        let mut observed = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            if entry.kind == EntryKind::Directory {
                let identity = self.inner.directory_identity(Some(&entry.relative_path))?;
                identities.insert(identity);
                observed.push((index, identity));
            }
        }
        // Detect replacements between enumeration and identity collection,
        // including replacement by a directory with the same relative names.
        for (index, before) in observed {
            anyhow::ensure!(
                self.inner
                    .directory_identity(Some(&entries[index].relative_path))?
                    == before,
                "directory identity changed during overlap inspection"
            );
        }
        anyhow::ensure!(
            self.metadata_entries()? == entries,
            "tree changed during overlap inspection"
        );
        self.inner.check()?;
        Ok(identities)
    }

    /// Creates one directory (parents must exist). An existing, verified real
    /// directory is accepted. A symlink or any other existing object is not.
    pub fn create_dir(&self, relative: &str) -> Result<()> {
        validate_relative(relative)?;
        #[cfg(any(unix, windows))]
        return self.inner.create_dir(relative);
        #[cfg(not(any(unix, windows)))]
        bail!("safe native directory creation is unsupported on this platform")
    }

    /// Stage new bytes privately, run the entire callback, sync file data, then
    /// publish without replacing any existing name. The callback is responsible
    /// for content authentication/verification and must return Err if it fails.
    ///
    /// Temporary staging entries are not a commit. Concurrent writers to the
    /// same final name cannot overwrite each other. Flush errors are never
    /// ignored. Errors after publication may leave a complete new file present.
    pub fn write_new(
        &self,
        relative: &str,
        writer: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<()> {
        validate_relative(relative)?;
        #[cfg(any(unix, windows))]
        return self.inner.write_new(relative, writer);
        #[cfg(not(any(unix, windows)))]
        {
            let _ = writer;
            bail!("safe durable native writes are unsupported on this platform")
        }
    }
}

/// Creates missing components safely, but requires the final directory to be
/// private to the current user. Existing system ancestors may be shared/sticky.
/// Does not chmod, take ownership of, or otherwise repair an existing directory.
pub fn ensure_private_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    return unix::ensure_private_directory(path);
    #[cfg(windows)]
    return windows::ensure_private_directory(path);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        bail!("private native directory creation is unsupported on this platform")
    }
}

/// Requires a real regular file owned by the effective user and one native hard
/// link. Unix requires mode exactly 0600 and no extended ACL. Windows requires a
/// protected DACL containing only the current-user SID's explicit full-access
/// allow ACE. Inspection is handle-based; unknown ACL semantics fail explicitly.
///
/// Call before reading an external recovery key and again before trusting its
/// continued privacy. This checks privacy, not the key's length or contents.
pub fn verify_private_file(file: &File) -> Result<()> {
    #[cfg(unix)]
    return unix::verify_private_file(file);
    #[cfg(windows)]
    return windows::verify_private_file(file);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        bail!("native private-file ACL verification is unsupported on this platform")
    }
}

/// Metadata from the same pinned directory handle used for enumeration.
pub fn directory_stamp(file: &File) -> Result<FileStamp> {
    #[cfg(unix)]
    return unix::directory_stamp(file);
    #[cfg(windows)]
    return windows::metadata(file, true);
    #[cfg(not(any(unix, windows)))]
    bail!("native directory metadata is unsupported")
}

/// Computes OS-native application paths only. No directories or settings are
/// created, and no previous application state is loaded.
pub fn app_directories() -> Result<serde_json::Value> {
    directories::app_directories()
}

/// The smaller of available physical memory and available commit, in bytes.
/// This is a scheduling hint, not a reservation; failure is reported as `None`.
#[cfg(windows)]
pub fn windows_available_memory_bytes() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: Win32 receives a valid writable structure with the required length.
    if unsafe { GlobalMemoryStatusEx(&mut status) } == 0 {
        return None;
    }
    Some(status.ullAvailPhys.min(status.ullAvailPageFile))
}

/// Native account home discovery without reading application state or trusting
/// a process-provided HOME override.
pub fn home_directory() -> Result<std::path::PathBuf> {
    directories::home_directory()
}

pub fn capabilities() -> serde_json::Value {
    let unix_writes = cfg!(any(target_os = "macos", target_os = "linux"));
    let native_writes = unix_writes || cfg!(windows);
    serde_json::json!({
        "platform": std::env::consts::OS,
        "application": "QuickSave",
        "filesystem": {
            "native_directory_handles": cfg!(any(unix, windows)),
            "handle_anchored_reads": cfg!(any(unix, windows)),
            "reject_symlink_ancestors": cfg!(any(unix, windows)),
            "reject_symlinks_and_reparse_points": true,
            "confined_symlink_metadata": cfg!(any(unix, windows)),
            "confined_create_new_relative_symlink": native_writes,
            "symlink_traversal": false,
            "reject_special_files": true,
            "require_utf8_names": true,
            "source_identity_revalidation": cfg!(any(unix, windows)),
            "root_identity_revalidation": cfg!(any(unix, windows)),
            "native_tree_overlap_detection": cfg!(any(unix, windows)),
            "native_file_identity_search": cfg!(any(unix, windows)),
            "native_root_equality": cfg!(any(unix, windows)),
            "bounded_deterministic_tree_walk": cfg!(any(unix, windows)),
            "durable_create_new": native_writes,
            "durable_directory_creation": native_writes,
            "private_directory_creation": native_writes,
            "private_file_verification": native_writes,
            "native_private_file_verification": native_writes,
            "private_acl_policy": "Unix: reject extended ACLs; Windows: protected current-user-only DACL and matching owner; fail if unverifiable",
            "private_acl_filesystems": {
                "macos": ["apfs", "hfs"],
                "linux": ["ext2/ext3/ext4", "xfs", "btrfs", "tmpfs", "f2fs", "overlayfs"],
                "windows": ["NTFS", "ReFS"]
            },
            "new_file_unix_mode": if unix_writes { Some("0600") } else { None },
            "new_directory_unix_mode": if unix_writes { Some("0700") } else { None },
            "overwrite_existing": false,
            "application_atomic_snapshots": false,
            "capture_consistency": "validated stable-file capture, not application-atomic",
            "max_tree_entries": MAX_TREE_ENTRIES,
            "max_depth": MAX_DEPTH,
            "max_path_bytes": MAX_PATH_BYTES,
            "max_tree_path_bytes": MAX_TREE_PATH_BYTES,
            "windows_durable_write_status": "native NTFS/ReFS writes with protected current-user DACL; actual filesystem/volume flush required, unsupported semantics or privileges fail explicitly; native acceptance pending"
        },
        "app_directories_create_state": false,
        "native_vault": false,
        "external_recovery_key_required": true,
        "packaging_acceptance": {
            "macos": false,
            "windows": false,
            "linux": false
        }
    })
}

pub(crate) fn validate_relative(relative: &str) -> Result<Vec<&str>> {
    if relative.is_empty() || relative.len() > MAX_PATH_BYTES {
        bail!("relative path is empty or exceeds the {MAX_PATH_BYTES}-byte limit");
    }
    if relative.contains('\0') || (!cfg!(unix) && relative.contains(['\\', ':'])) {
        bail!("relative path contains a character unsupported by this native filesystem");
    }
    let components: Vec<_> = relative.split('/').collect();
    if components.len() > MAX_DEPTH {
        bail!("relative path exceeds the {MAX_DEPTH}-component depth limit");
    }
    for component in &components {
        validate_component(component)?;
    }
    Ok(components)
}

pub(crate) fn validate_component(component: &str) -> Result<()> {
    if component.is_empty()
        || component == "."
        || component == ".."
        || component.len() > 255
        || component.contains(['/', '\0'])
        || (!cfg!(unix) && component.contains(['\\', ':']))
    {
        bail!("invalid native path component");
    }
    Ok(())
}

/// This is lexical logical-root confinement, not target resolution. Resolving a
/// target here would widen capture and reject useful dangling framework links.
#[derive(Debug)]
pub struct LinkOutsideLogicalRoot;
impl std::fmt::Display for LinkOutsideLogicalRoot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("symlink target escapes logical root")
    }
}
impl std::error::Error for LinkOutsideLogicalRoot {}

/// The selected entry has a known unsupported reparse form. This does not
/// cover I/O, malformed link records, or changes to a pinned object.
#[cfg(windows)]
#[derive(Debug)]
pub enum UnsupportedWindowsReparse {
    DirectoryTag { tag: u32, prefix: String },
    EntryTag { tag: u32 },
    AbsoluteSymlink,
}

#[cfg(windows)]
impl std::fmt::Display for UnsupportedWindowsReparse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectoryTag { tag, prefix } => {
                write!(
                    f,
                    "unsupported directory alias/reparse tag {tag:#x} under {prefix:?}"
                )
            }
            Self::EntryTag { tag } => write!(f, "unsupported Windows reparse tag {tag:#x}"),
            Self::AbsoluteSymlink => {
                f.write_str("only native relative symbolic-link reparse data is supported")
            }
        }
    }
}

#[cfg(windows)]
impl std::error::Error for UnsupportedWindowsReparse {}

pub(crate) fn validate_link_target(relative: &str, target: &str) -> Result<()> {
    let components = validate_relative(relative)?;
    anyhow::ensure!(
        !target.is_empty()
            && target.len() <= MAX_PATH_BYTES
            && !target.starts_with('/')
            && !target.contains('\0')
            && (cfg!(unix) || !target.contains(['\\', ':'])),
        "symlink target must be a bounded relative logical-root path"
    );
    let mut depth = components.len() - 1;
    let mut count = 0usize;
    for component in target.split('/') {
        count += 1;
        anyhow::ensure!(count <= MAX_DEPTH, "symlink target exceeds depth limit");
        match component {
            "." => {}
            ".." => {
                depth = depth.checked_sub(1).ok_or(LinkOutsideLogicalRoot)?;
            }
            "" => bail!("symlink target contains an empty path component"),
            normal => {
                validate_component(normal)?;
                depth += 1;
                anyhow::ensure!(depth <= MAX_DEPTH, "symlink target exceeds depth limit");
            }
        }
    }
    Ok(())
}
