// SPDX-License-Identifier: GPL-3.0-only
//! Bounded, read-only stable-file capture. This is not an app-atomic snapshot.

use crate::{
    diagnostics::{
        InspectionSide, PolicyRootFailure, RootContext, ScopeGrantViolation, StageTimer,
    },
    model::{
        is_secret_component, validate_absolute, validate_relative, ApprovedRoot, BaselineReference,
        NativeMetadata, Node, RootIdentity, Snapshot, TrackedSoftware, TrackingPolicy,
        MAX_BASELINE_BYTES, MAX_FILES, MAX_PATH_BYTES,
    },
    sidecar, TrackingStore,
};
use anyhow::{bail, ensure, Context, Result};
#[cfg(windows)]
use quicksave_platform::{
    ApprovalGroupBudgetExceeded, ApprovalGroupFailure, DirectoryIdentityInspectionFailure,
    DirectoryIdentityInspectionSide, NativeLinkStamp, WindowsMetadataEntry, WindowsNativeMetadata,
};
use quicksave_platform::{EntryKind, FileStamp, MetadataEntry, SafeRoot};
use serde_json::Value;
use std::{
    collections::HashSet,
    fs::File,
    io::Read,
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

#[derive(Default)]
pub(crate) struct IoCounters {
    pub bytes_read: AtomicU64,
    pub files_hashed: AtomicU64,
    pub fs_walks: AtomicU64,
    pub metadata_nodes: AtomicU64,
    pub watch_walks: AtomicU64,
    pub watch_directories: AtomicU64,
    pub watch_fallbacks: AtomicU64,
    pub sessions: crate::scan_watch::Sessions,
}

impl IoCounters {
    pub(crate) fn value(&self) -> Value {
        serde_json::json!({
            "bytesRead": self.bytes_read.load(Ordering::Relaxed),
            "filesHashed": self.files_hashed.load(Ordering::Relaxed),
            "fsWalks": self.fs_walks.load(Ordering::Relaxed),
            "metadataNodes": self.metadata_nodes.load(Ordering::Relaxed),
            "watchWalks": self.watch_walks.load(Ordering::Relaxed),
            "watchDirectories": self.watch_directories.load(Ordering::Relaxed),
            "watchFallbacks": self.watch_fallbacks.load(Ordering::Relaxed),
        })
    }
}

#[derive(Debug)]
pub(crate) struct AuthorityChanged;
impl std::fmt::Display for AuthorityChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("approved root identity changed; new native approval is required")
    }
}
impl std::error::Error for AuthorityChanged {}

#[cfg(windows)]
#[derive(Debug)]
pub(crate) enum WindowsTreeOmission {
    ExcludedName,
    HardLink,
}

#[cfg(windows)]
impl std::fmt::Display for WindowsTreeOmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ExcludedName => "tracked tree contains excluded repository/cache/key material; select narrower roots",
            Self::HardLink => "An indexed entry has multiple hard links.",
        })
    }
}

#[cfg(windows)]
impl std::error::Error for WindowsTreeOmission {}

#[cfg(windows)]
pub(crate) fn windows_projection_root(error: &anyhow::Error) -> Option<&str> {
    if error.is::<WindowsTreeOmission>()
        || error.is::<quicksave_platform::UnsupportedWindowsReparse>()
        || error.is::<quicksave_platform::LinkOutsideLogicalRoot>()
    {
        RootContext::enumerated_windows_root(error)
    } else {
        None
    }
}

#[cfg(windows)]
pub(crate) fn project_windows_installation_leaves(
    root: &ApprovedRoot,
    pin: &PinnedRoot,
    stop: &AtomicBool,
) -> Result<std::collections::BTreeSet<String>> {
    stopped(stop)?;
    pin.check_approved(root)?;
    let leaves = pin.safe.project_windows_installation_leaves(
        &anchor::census_identity(&root.identity),
        4096,
        |name| !is_secret_component(name),
    )?;
    stopped(stop)?;
    ensure!(
        !leaves.is_empty(),
        "no eligible direct installation files remain"
    );
    Ok(leaves.into_iter().collect())
}

#[cfg(unix)]
mod anchor {
    use super::*;
    use rustix::fs::{fstat, open, openat, statat, AtFlags, FileType, Mode, OFlags, Stat};
    use std::{os::fd::OwnedFd, path::Component};

    struct Directory {
        fd: OwnedFd,
        name: Option<String>,
        identity: RootIdentity,
    }

    /// Independent no-follow native ID snapshot, including every ancestor edge.
    /// SafeRoot continues to perform all content and enumeration operations.
    pub(super) struct Anchor(Vec<Directory>);
    impl Anchor {
        pub(super) fn open(path: &Path) -> Result<Self> {
            validate_absolute(path)?;
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let fd = open("/", flags, Mode::empty())?;
            let root_identity = identity(&fstat(&fd)?)?;
            let mut anchor = Self(vec![Directory {
                fd,
                name: None,
                identity: root_identity,
            }]);
            for component in path.components() {
                if let Component::Normal(name) = component {
                    ensure!(
                        anchor.0.len() <= 128,
                        "root exceeds native handle depth bound"
                    );
                    let name = name.to_str().context("native root name is not UTF-8")?;
                    anchor.check()?;
                    let fd = openat(&anchor.0.last().unwrap().fd, name, flags, Mode::empty())?;
                    let identity = identity(&fstat(&fd)?)?;
                    anchor.0.push(Directory {
                        fd,
                        name: Some(name.to_owned()),
                        identity,
                    });
                }
            }
            anchor.check()?;
            Ok(anchor)
        }

        #[cfg(target_os = "linux")]
        pub(super) fn directory_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            use std::os::fd::AsFd;
            self.0.last().unwrap().fd.as_fd()
        }

        pub(super) fn identity(&self) -> RootIdentity {
            self.0.last().unwrap().identity.clone()
        }

        pub(super) fn inside(&self, other: &Self) -> bool {
            let other_id = other.identity();
            self.0
                .iter()
                .any(|directory| directory.identity == other_id)
        }

        pub(super) fn check(&self) -> Result<()> {
            for (i, directory) in self.0.iter().enumerate() {
                ensure!(
                    identity(&fstat(&directory.fd)?)? == directory.identity,
                    AuthorityChanged
                );
                if let Some(name) = &directory.name {
                    let current =
                        statat(&self.0[i - 1].fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)?;
                    ensure!(identity(&current)? == directory.identity, AuthorityChanged);
                }
            }
            Ok(())
        }

        pub(super) fn metadata(
            &self,
            relative: Option<&str>,
            expected: Option<&FileStamp>,
        ) -> Result<NativeMetadata> {
            self.check()?;
            let stat = if let Some(relative) = relative {
                validate_relative(relative)?;
                let names: Vec<_> = relative.split('/').collect();
                let mut parents = Self(vec![Directory {
                    fd: self.0.last().unwrap().fd.try_clone()?,
                    name: None,
                    identity: self.identity(),
                }]);
                for name in &names[..names.len() - 1] {
                    parents.check()?;
                    let fd = openat(
                        &parents.0.last().unwrap().fd,
                        *name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?;
                    let identity = identity(&fstat(&fd)?)?;
                    parents.0.push(Directory {
                        fd,
                        name: Some((*name).to_owned()),
                        identity,
                    });
                }
                parents.check()?;
                let stat = statat(
                    &parents.0.last().unwrap().fd,
                    *names.last().unwrap(),
                    AtFlags::SYMLINK_NOFOLLOW,
                )?;
                parents.check()?;
                stat
            } else {
                fstat(&self.0.last().unwrap().fd)?
            };
            if let Some(expected) = expected {
                #[allow(clippy::unnecessary_cast)]
                let same = stat.st_dev as u64 == expected.device
                    && [stat.st_ino as u64, 0] == expected.file_id;
                ensure!(same, "native metadata identity changed during capture");
            }
            self.check()?;
            #[allow(clippy::unnecessary_cast)]
            Ok(NativeMetadata::Unix(crate::model::UnixMetadata {
                mode: stat.st_mode as u32,
                owner: stat.st_uid as u32,
                group: stat.st_gid as u32,
                link_count: stat.st_nlink as u64,
            }))
        }

        pub(super) fn trusted_change_stamps(&self) -> Result<bool> {
            self.check()?;
            let filesystem = rustix::fs::fstatfs(&self.0.last().unwrap().fd)?;
            #[cfg(target_os = "macos")]
            let trusted = {
                let name: Vec<u8> = filesystem
                    .f_fstypename
                    .iter()
                    .copied()
                    .take_while(|byte| *byte != 0)
                    .map(|byte| byte as u8)
                    .collect();
                // Darwin MNT_LOCAL. HFS/network/FUSE timestamp semantics are
                // not assumed equivalent to native APFS high-resolution stamps.
                name == b"apfs" && filesystem.f_flags & 0x1000 != 0
            };
            #[cfg(target_os = "linux")]
            let trusted = {
                // ext2/3/4 share a magic despite different inode timestamp
                // precision. Overlay/network/FUSE remain uncertain as well.
                matches!(
                    filesystem.f_type as u64,
                    0x5846_5342 | 0x9123_683e | 0x0102_1994 | 0xf2f5_2010
                )
            };
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            let trusted = {
                let _ = filesystem;
                false
            };
            self.check()?;
            Ok(trusted)
        }

        pub(super) fn root_stamp(&self) -> Result<FileStamp> {
            use std::os::unix::fs::MetadataExt;
            self.check()?;
            let file = File::from(self.0.last().unwrap().fd.try_clone()?);
            let metadata = file.metadata()?;
            ensure!(
                metadata.is_dir()
                    && (0..1_000_000_000).contains(&metadata.mtime_nsec())
                    && (0..1_000_000_000).contains(&metadata.ctime_nsec()),
                "native root timestamps are not exactly representable"
            );
            let stamp = FileStamp {
                device: metadata.dev(),
                file_id: [metadata.ino(), 0],
                size: metadata.len(),
                modified_seconds: metadata.mtime(),
                modified_nanoseconds: metadata.mtime_nsec() as u32,
                changed_seconds: metadata.ctime(),
                changed_nanoseconds: metadata.ctime_nsec() as u32,
            };
            ensure!(
                stamp.device == self.identity().device && stamp.file_id == self.identity().file_id,
                "native root identity changed while reading its stamp"
            );
            self.check()?;
            Ok(stamp)
        }
    }

    fn identity(stat: &Stat) -> Result<RootIdentity> {
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::Directory,
            "root/ancestor is not a real native directory"
        );
        #[allow(clippy::unnecessary_cast)]
        Ok(RootIdentity {
            device: stat.st_dev as u64,
            file_id: [stat.st_ino as u64, 0],
        })
    }
}

#[cfg(windows)]
#[path = "windows_anchor.rs"]
mod anchor;

#[cfg(not(any(unix, windows)))]
mod anchor {
    use super::*;
    pub(super) struct Anchor;
    impl Anchor {
        pub(super) fn open(_: &Path) -> Result<Self> {
            bail!("native tracking root identity snapshots are unsupported on this platform")
        }
        pub(super) fn identity(&self) -> RootIdentity {
            unreachable!("unsupported native root construction always fails")
        }
        pub(super) fn check(&self) -> Result<()> {
            bail!("native tracking root identity snapshots are unsupported on this platform")
        }
        pub(super) fn inside(&self, _: &Self) -> bool {
            false // Construction always fails on unsupported platforms.
        }
        pub(super) fn metadata(
            &self,
            _: Option<&str>,
            _: Option<&FileStamp>,
        ) -> Result<NativeMetadata> {
            bail!("native source ownership/permission metadata is unsupported on this platform")
        }
        pub(super) fn trusted_change_stamps(&self) -> Result<bool> {
            Ok(false)
        }
        pub(super) fn root_stamp(&self) -> Result<FileStamp> {
            bail!("native directory-root stamps are unsupported on this platform")
        }
    }
}

pub(crate) struct PinnedRoot {
    pub safe: SafeRoot,
    anchor: anchor::Anchor,
    path: std::path::PathBuf,
}

impl PinnedRoot {
    pub(crate) fn open(root: &ApprovedRoot) -> Result<Self> {
        root.validate()?;
        let anchor = anchor::Anchor::open(&root.path)?;
        ensure!(anchor.identity() == root.identity, AuthorityChanged);
        let safe = SafeRoot::open(&root.path)?;
        let pinned = Self {
            safe,
            anchor,
            path: root.path.clone(),
        };
        pinned.check()?;
        Ok(pinned)
    }

    pub(crate) fn identity(&self) -> RootIdentity {
        self.anchor.identity()
    }

    pub(crate) fn check(&self) -> Result<()> {
        self.anchor.check()?;
        self.check_safe_identity()
    }

    fn check_safe_identity(&self) -> Result<()> {
        let safe = self.safe.identity()?;
        let anchor = self.identity();
        ensure!(
            safe.device == anchor.device && safe.file_id == anchor.file_id,
            AuthorityChanged
        );
        Ok(())
    }

    pub(crate) fn check_approved(&self, root: &ApprovedRoot) -> Result<()> {
        self.check_path(&root.path)?;
        ensure!(self.identity() == root.identity, AuthorityChanged);
        self.check()
    }

    fn check_path(&self, path: &Path) -> Result<()> {
        ensure!(self.path.as_os_str() == path.as_os_str(), AuthorityChanged);
        Ok(())
    }

    pub(crate) fn metadata(
        &self,
        relative: Option<&str>,
        expected: Option<&FileStamp>,
    ) -> Result<NativeMetadata> {
        self.anchor.metadata(relative, expected)
    }

    pub(crate) fn is_inside(&self, base: &Self) -> Result<bool> {
        self.check()?;
        base.check()?;
        Ok(self.anchor.inside(&base.anchor))
    }

    pub(crate) fn root_stamp(&self) -> Result<FileStamp> {
        self.anchor.root_stamp()
    }
}

pub(crate) fn qualified_change_stamps(roots: &[ApprovedRoot], previous: &Snapshot) -> Result<bool> {
    for root in roots {
        let pinned = PinnedRoot::open(root)?;
        if !pinned.anchor.trusted_change_stamps()? {
            return Ok(false);
        }
        if previous
            .nodes
            .values()
            .filter(|node| node.root_id == root.id)
            .any(|node| {
                node.stamp
                    .as_ref()
                    .is_none_or(|stamp| stamp.device != root.identity.device)
            })
        {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn approve_root_identity(
    path: &Path,
    policy: &TrackingPolicy,
    manual_leaves: bool,
) -> Result<RootIdentity> {
    Ok(check_policy_mode(path, policy, manual_leaves, true)?.identity())
}

#[derive(Clone, Copy)]
pub(crate) enum CandidateScope {
    Tree,
    SelectedLeaves,
}

/// Retain the same checked pins for candidate normalization and later audit.
/// This establishes provenance and ancestry only. Every retained root still
/// needs the complete native anti-alias proof before indexing or granting it.
pub(crate) fn pin_candidate_root(
    path: &Path,
    policy: &TrackingPolicy,
    scope: CandidateScope,
) -> Result<PinnedRoot> {
    check_policy_mode(
        path,
        policy,
        matches!(scope, CandidateScope::SelectedLeaves),
        false,
    )
}

#[cfg(test)]
fn pin_identity(path: &Path) -> Result<RootIdentity> {
    let pinned = PinnedRoot {
        safe: SafeRoot::open(path)?,
        anchor: anchor::Anchor::open(path)?,
        path: path.to_owned(),
    };
    pinned.check()?;
    Ok(pinned.identity())
}

pub(crate) fn check_policy(
    path: &Path,
    policy: &TrackingPolicy,
    manual_leaves: bool,
) -> Result<()> {
    check_policy_with_pin(path, policy, manual_leaves, None)
}

/// Reuse only the exact retained selected pin, never path-only authority. The
/// caller must still honor its approved scope and any later capture checks.
pub(crate) fn check_policy_with_pin(
    path: &Path,
    policy: &TrackingPolicy,
    manual_leaves: bool,
    existing: Option<&PinnedRoot>,
) -> Result<()> {
    let Some(pinned) = existing else {
        return check_policy_mode(path, policy, manual_leaves, true).map(drop);
    };
    let _timing = StageTimer::new("tracking_policy_audit", 1, 0);
    validate_policy_selection(path, policy)?;
    pinned.check_path(path)?;
    selected_policy_step(path, policy, "pin_policy_selected_root", || {
        pinned.check_safe_identity()
    })?;
    selected_policy_step(path, policy, "pin_policy_selected_anchor", || {
        pinned.anchor.check()
    })?;
    audit_policy(pinned, policy, manual_leaves, true)
}

// Stored and enrollment policies each allow 128 exclusions. Their effective
// union can contain 256 raw entries, plus data_dir. Bound before dedup/I/O.
const MAX_POLICY_EXCLUSIONS: usize = 256;
const POLICY_EXCLUSIONS_BOUND_ERROR: &str = "too many effective protected paths";

fn validate_policy_selection(path: &Path, policy: &TrackingPolicy) -> Result<()> {
    ensure!(
        policy.excluded_paths.len() <= MAX_POLICY_EXCLUSIONS,
        POLICY_EXCLUSIONS_BOUND_ERROR
    );
    validate_absolute(path)?;
    for component in path.components() {
        if let std::path::Component::Normal(text) = component {
            ensure!(
                !is_secret_component(text.to_str().context("non-UTF8 root component")?),
                "repository/cache/credential/key roots are excluded"
            );
        }
    }
    Ok(())
}

fn check_policy_mode(
    path: &Path,
    policy: &TrackingPolicy,
    manual_leaves: bool,
    full_audit: bool,
) -> Result<PinnedRoot> {
    let _timing = StageTimer::new("tracking_policy_audit", 1, 0);
    validate_policy_selection(path, policy)?;
    let safe = selected_policy_step(path, policy, "pin_policy_selected_root", || {
        #[cfg(all(test, windows))]
        policy_batch_tests::SELECTED_ROOT_OPENS
            .set(policy_batch_tests::SELECTED_ROOT_OPENS.get() + 1);
        SafeRoot::open(path)
    })?;
    let anchor = selected_policy_step(path, policy, "pin_policy_selected_anchor", || {
        #[cfg(all(test, windows))]
        policy_batch_tests::SELECTED_ANCHOR_OPENS
            .set(policy_batch_tests::SELECTED_ANCHOR_OPENS.get() + 1);
        anchor::Anchor::open(path)
    })?;
    let pinned = PinnedRoot {
        safe,
        anchor,
        path: path.to_owned(),
    };
    audit_policy(&pinned, policy, manual_leaves, full_audit)?;
    Ok(pinned)
}

fn selected_policy_step<T>(
    path: &Path,
    policy: &TrackingPolicy,
    stage: &'static str,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    PolicyRootFailure::new(path, None, InspectionSide::Selected, stage).run(policy, operation)
}

fn policy_protected_paths(policy: &TrackingPolicy) -> Vec<&Path> {
    // `Path` equality normalizes some spellings. Only equal raw OsStr inputs
    // share a proof. Keep first-seen order and the path for failure attribution.
    let mut seen = HashSet::new();
    std::iter::once(&policy.data_dir)
        .chain(&policy.excluded_paths)
        .filter(|denied| seen.insert(denied.as_os_str()))
        .map(|denied| denied.as_path())
        .collect()
}

fn reject_lexical_policy_overlap(path: &Path, denied: &Path, manual_leaves: bool) -> Result<()> {
    ensure!(
        !path.starts_with(denied) && (manual_leaves || !denied.starts_with(path)),
        ScopeGrantViolation(
            "selected root overlaps excluded QuickSave/repository/config/key material"
        )
    );
    Ok(())
}

fn reject_native_policy_overlap(overlap: bool) -> Result<()> {
    ensure!(
        !overlap,
        ScopeGrantViolation("selected native root aliases an excluded root")
    );
    Ok(())
}

fn audit_policy(
    pinned: &PinnedRoot,
    policy: &TrackingPolicy,
    manual_leaves: bool,
    full_audit: bool,
) -> Result<()> {
    let path = pinned.path.as_path();
    let safe = &pinned.safe;
    let anchor = &pinned.anchor;
    let protected_timing = StageTimer::new(
        "tracking_policy_protected_proof",
        1 + policy.excluded_paths.len(),
        0,
    );
    let denied_paths = policy_protected_paths(policy);
    #[cfg(windows)]
    let mut protected = Vec::new();
    let lexical_preflight = cfg!(windows) && full_audit && !manual_leaves;
    if lexical_preflight {
        // Keep lexical rejection ahead of any protected pin/census in a full batch audit.
        for &denied in &denied_paths {
            reject_lexical_policy_overlap(path, denied, false)?;
        }
    }
    for denied in denied_paths {
        if !lexical_preflight {
            reject_lexical_policy_overlap(path, denied, manual_leaves)?;
        }
        if manual_leaves || !full_audit || cfg!(target_os = "macos") {
            // On macOS, excluded contents are not inventory inputs. Verify
            // pinned ancestry without recursively enumerating protected trees.
            // This deliberately does not perform a descendant directory-alias
            // census. Selected roots still undergo their own capture checks.
            // Manual leaves likewise never scan unapproved siblings.
            let excluded = match PolicyRootFailure::new(
                path,
                Some(denied),
                InspectionSide::Protected,
                "pin_policy_protected_anchor",
            )
            .run(policy, || anchor::Anchor::open(denied))
            {
                Ok(excluded) => excluded,
                Err(error) if is_missing(&error) => continue,
                Err(error) => return Err(error),
            };
            ensure!(
                !anchor.inside(&excluded) && (manual_leaves || !excluded.inside(anchor)),
                ScopeGrantViolation(
                    "selected native root/parent has a forbidden protected ancestor relationship"
                )
            );
            PolicyRootFailure::new(
                path,
                Some(denied),
                InspectionSide::Protected,
                "verify_policy_protected_anchor",
            )
            .run(policy, || excluded.check())?;
        } else {
            let excluded = match PolicyRootFailure::new(
                path,
                Some(denied),
                InspectionSide::Protected,
                "pin_policy_protected_root",
            )
            .run(policy, || SafeRoot::open(denied))
            {
                Ok(excluded) => excluded,
                Err(error) if is_missing(&error) => continue,
                Err(error) => return Err(error),
            };
            #[cfg(windows)]
            {
                // Compact indices belong to successfully pinned inputs, not the
                // original exclusions list (which can contain missing paths).
                protected.push((denied, excluded));
                if protected.len() == POLICY_BATCH_ROOTS {
                    inspect_policy_batch(path, policy, safe, &protected)?;
                    // Release this chunk before opening any more protected roots.
                    // Successful chunks are not approval: every exclusion and
                    // the final selected anchor check must still succeed.
                    protected.clear();
                }
            }
            #[cfg(not(windows))]
            {
                let overlap = PolicyRootFailure::new(
                    path,
                    Some(denied),
                    InspectionSide::Both,
                    "inspect_policy_overlap",
                )
                .run(policy, || safe.overlaps_for_approval(&excluded))?;
                reject_native_policy_overlap(overlap)?;
            }
        }
    }
    #[cfg(windows)]
    if full_audit && !manual_leaves && !protected.is_empty() {
        inspect_policy_batch(path, policy, safe, &protected)?;
    }
    drop(protected_timing);
    verify_policy_selected(pinned, policy)
}

fn verify_policy_selected(pinned: &PinnedRoot, policy: &TrackingPolicy) -> Result<()> {
    let path = pinned.path.as_path();
    selected_policy_step(path, policy, "verify_policy_selected_anchor", || {
        pinned.anchor.check()
    })?;
    selected_policy_step(path, policy, "verify_policy_selected_root", || {
        pinned.check_safe_identity()
    })
}

#[cfg(all(test, windows))]
#[path = "policy_batch_tests.rs"]
mod policy_batch_tests;

#[cfg(windows)]
const POLICY_BATCH_ROOTS: usize = 64;

#[cfg(windows)]
fn inspect_policy_batch(
    selected: &Path,
    policy: &TrackingPolicy,
    safe: &SafeRoot,
    protected: &[(&Path, SafeRoot)],
) -> Result<()> {
    ensure!(
        protected.len() <= POLICY_BATCH_ROOTS,
        "oversized native policy approval chunk"
    );
    #[cfg(test)]
    policy_batch_tests::BATCH_COUNTS.with(|counts| {
        let (calls, max_roots, total_roots) = counts.get();
        counts.set((
            calls + 1,
            max_roots.max(protected.len()),
            total_roots + protected.len(),
        ));
    });
    let handles: Vec<_> = protected.iter().map(|(_, root)| root).collect();
    let overlaps = match safe.overlaps_for_approval_batch(&handles) {
        Ok(overlaps) => overlaps,
        Err(error) => {
            let denied = error
                .downcast_ref::<quicksave_platform::ApprovalBatchFailure>()
                .and_then(|failure| failure.protected_index)
                .and_then(|index| protected.get(index))
                .map(|(path, _)| *path);
            // Both permits the native inspection marker to refine side/stage/path.
            // None (selected/batch-wide) must never be attributed to an arbitrary
            // protected path. Preserve every original typed/native cause.
            return PolicyRootFailure::new(
                selected,
                denied,
                InspectionSide::Both,
                "inspect_policy_overlap",
            )
            .run(policy, || Err(error));
        }
    };
    ensure!(
        overlaps.len() == protected.len(),
        "incomplete native policy approval batch"
    );
    reject_native_policy_overlap(overlaps.into_iter().any(|overlap| overlap))
}

// At most 64 distinct pins and 32 * 32 pairs are inspected per native group.
// Release each protected chunk before opening the next.
#[cfg(windows)]
const STARTUP_POLICY_GROUP_SIDE: usize = POLICY_BATCH_ROOTS / 2;

/// Check authenticated saved roots independently, in input order. Return the
/// exact selected pins for revalidation just before hydration uses each app's
/// sidecars. Protected pins do not outlive the proof, which does not authorize
/// later capture.
#[cfg(windows)]
pub(crate) fn check_startup_root_policies(
    roots: &[&ApprovedRoot],
    policy: &TrackingPolicy,
) -> Vec<Result<PinnedRoot>> {
    if roots.is_empty() {
        return Vec::new();
    }
    if policy.excluded_paths.len() > MAX_POLICY_EXCLUSIONS {
        return roots
            .iter()
            .map(|_| Err(anyhow::anyhow!(POLICY_EXCLUSIONS_BOUND_ERROR)))
            .collect();
    }
    let _timing = StageTimer::new("tracking_policy_audit", roots.len(), 0);
    let denied_paths = policy_protected_paths(policy);
    roots
        .chunks(STARTUP_POLICY_GROUP_SIDE)
        .flat_map(|roots| check_startup_policy_chunk(roots, policy, &denied_paths))
        .collect()
}

#[cfg(windows)]
fn check_startup_policy_chunk(
    roots: &[&ApprovedRoot],
    policy: &TrackingPolicy,
    denied_paths: &[&Path],
) -> Vec<Result<PinnedRoot>> {
    let pins: Vec<Result<PinnedRoot>> = roots
        .iter()
        .map(|&root| {
            let path = &root.path;
            validate_policy_selection(path, policy)?;
            let pin = selected_policy_step(path, policy, "pin_policy_selected_root", || {
                PinnedRoot::open(root)
            })?;
            if root.allowed_files.is_some() {
                // The protected-descendant exception and ancestry-only proof
                // apply to approved leaves, not to their parent's entire tree.
                audit_policy(&pin, policy, true, true)?;
            } else {
                for &denied in denied_paths {
                    reject_lexical_policy_overlap(path, denied, false)?;
                }
            }
            Ok(pin)
        })
        .collect();

    // Collect inspection outcomes separately while the groups borrow pins.
    let mut results: Vec<_> = roots.iter().map(|_| Ok(())).collect();
    'chunks: for denied_chunk in denied_paths.chunks(STARTUP_POLICY_GROUP_SIDE) {
        let active: Vec<_> = pins
            .iter()
            .enumerate()
            .filter(|(index, _)| roots[*index].allowed_files.is_none() && results[*index].is_ok())
            .filter_map(|(index, pin)| pin.as_ref().ok().map(|pin| (index, pin)))
            .collect();
        let Some(&(_, first)) = active.first() else {
            break;
        };
        let mut protected = Vec::new();
        for &denied in denied_chunk {
            const STAGE: &str = "pin_policy_protected_root";
            let opened =
                PolicyRootFailure::new(&first.path, Some(denied), InspectionSide::Protected, STAGE)
                    .run(policy, || SafeRoot::open(denied));
            match opened {
                Ok(pin) => protected.push((denied, pin)),
                Err(error) if is_missing(&error) => continue,
                Err(error) => {
                    fail_startup_policy_group(
                        &active,
                        &mut results,
                        policy,
                        Some(denied),
                        STAGE,
                        error,
                    );
                    break 'chunks;
                }
            }
        }
        if !protected.is_empty() {
            inspect_startup_policy_group(&active, &mut results, policy, &protected);
        }
    }
    pins.into_iter()
        .zip(results)
        .zip(roots)
        .map(|((pin, result), root)| {
            let pin = pin?;
            result?;
            if root.allowed_files.is_none() {
                // Leaf audits already verified their selected pins. Tree pins
                // still need verification even if every protection was missing.
                verify_policy_selected(&pin, policy)?;
            }
            Ok(pin)
        })
        .collect()
}

#[cfg(windows)]
fn inspect_startup_policy_group(
    selected: &[(usize, &PinnedRoot)],
    results: &mut [Result<()>],
    policy: &TrackingPolicy,
    protected: &[(&Path, SafeRoot)],
) {
    const STAGE: &str = "inspect_policy_overlap";
    let pairs: Vec<_> = selected
        .iter()
        .flat_map(|(_, pin)| protected.iter().map(move |(_, denied)| (&pin.safe, denied)))
        .collect();
    #[cfg(test)]
    policy_batch_tests::STARTUP_GROUP_COUNTS.with(|counts| {
        let (calls, max_pairs, total_pairs) = counts.get();
        counts.set((
            calls + 1,
            max_pairs.max(pairs.len()),
            total_pairs + pairs.len(),
        ));
    });
    match SafeRoot::overlaps_for_approval_group(&pairs) {
        Ok(overlaps) if overlaps.len() == pairs.len() => {
            for (&(index, _), row) in selected.iter().zip(overlaps.chunks_exact(protected.len())) {
                results[index] = reject_native_policy_overlap(row.iter().any(|&overlap| overlap));
            }
            return;
        }
        Ok(_) => {
            fail_startup_policy_group(
                selected,
                results,
                policy,
                None,
                STAGE,
                anyhow::anyhow!("incomplete native policy approval group"),
            );
            return;
        }
        Err(error) if error.is::<ApprovalGroupBudgetExceeded>() => {
            // Aggregate capacity is not a native failure. Each pair must
            // still pass the complete, independently bounded native proof.
        }
        Err(error) => {
            let at = error
                .downcast_ref::<ApprovalGroupFailure>()
                .and_then(|failure| failure.pair_index)
                .filter(|&at| at < pairs.len());
            if let Some(at) = at.filter(|_| startup_failure_is_selected(&error)) {
                let (index, pin) = selected[at / protected.len()];
                results[index] =
                    PolicyRootFailure::new(&pin.path, None, InspectionSide::Both, STAGE)
                        .run(policy, || Err(error));
                // No partial answers were returned. Keep this root's exact
                // failure, and prove the other selected roots independently.
            } else {
                let denied = at.map(|at| protected[at % protected.len()].0);
                fail_startup_policy_group(selected, results, policy, denied, STAGE, error);
                return;
            }
        }
    }

    for &(index, pin) in selected {
        if results[index].is_err() {
            continue;
        }
        for (denied, guard) in protected {
            match pin.safe.overlaps_for_approval(guard) {
                Ok(false) => continue,
                Ok(true) => results[index] = reject_native_policy_overlap(true),
                Err(error) if startup_failure_is_selected(&error) => {
                    results[index] =
                        PolicyRootFailure::new(&pin.path, None, InspectionSide::Both, STAGE)
                            .run(policy, || Err(error));
                }
                Err(error) => {
                    fail_startup_policy_group(
                        selected,
                        results,
                        policy,
                        Some(denied),
                        STAGE,
                        error,
                    );
                    return;
                }
            }
            break;
        }
    }
}

#[cfg(windows)]
fn startup_failure_is_selected(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<DirectoryIdentityInspectionFailure>()
        .is_some_and(|failure| failure.side == DirectoryIdentityInspectionSide::Selected)
}

#[cfg(windows)]
fn fail_startup_policy_group(
    selected: &[(usize, &PinnedRoot)],
    results: &mut [Result<()>],
    policy: &TrackingPolicy,
    denied: Option<&Path>,
    stage: &'static str,
    error: anyhow::Error,
) {
    #[derive(Debug, Clone)]
    struct SharedFailure(std::sync::Arc<anyhow::Error>);
    impl std::fmt::Display for SharedFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("shared startup policy proof failed")
        }
    }
    impl std::error::Error for SharedFailure {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0.as_ref().as_ref())
        }
    }

    // Fan out the failure without losing its original cause or the markers
    // used by anyhow downcasts to locate a native group failure.
    let group = error.downcast_ref::<ApprovalGroupFailure>().cloned();
    let native = error
        .downcast_ref::<DirectoryIdentityInspectionFailure>()
        .cloned();
    let shared = SharedFailure(std::sync::Arc::new(error));
    for &(index, pin) in selected {
        if results[index].is_err() {
            continue;
        }
        let mut error = anyhow::Error::new(shared.clone());
        if let Some(failure) = &group {
            error = error.context(failure.clone());
        }
        let mut side = if denied.is_some() {
            InspectionSide::Protected
        } else {
            InspectionSide::Both
        };
        if let Some(failure) = &native {
            // Do not classify an invalid/unattributed selected error as the
            // selected-side failure of every other root in the group.
            if failure.side == DirectoryIdentityInspectionSide::Protected {
                side = InspectionSide::Both;
                error = error.context(failure.clone());
            }
        }
        results[index] =
            PolicyRootFailure::new(&pin.path, denied, side, stage).run(policy, || Err(error));
    }
}

fn stopped(stop: &AtomicBool) -> Result<()> {
    ensure!(!stop.load(Ordering::Acquire), "tracking worker is stopping");
    Ok(())
}

/// Hashes at most a fixed buffer at a time, checking stop and source identity.
#[cfg(test)]
pub(crate) fn capture(
    roots: &[ApprovedRoot],
    previous: Option<&Snapshot>,
    force_hash: bool,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
) -> Result<Snapshot> {
    capture_index(
        roots,
        previous,
        force_hash,
        true,
        policy,
        stop,
        &IoCounters::default(),
    )
}

enum CaptureListing {
    SelectedLeaves,
    Tree(Vec<MetadataEntry>),
    #[cfg(windows)]
    WindowsMetadata(usize, MetadataCensus),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetadataCensus {
    Tracking,
    #[cfg(windows)]
    WindowsSource,
}

#[derive(Clone, Copy)]
pub(crate) enum CaptureMode {
    Metadata(MetadataCensus),
    Content,
}

impl CaptureMode {
    pub(crate) fn tracking(hash_content: bool) -> Self {
        if hash_content {
            Self::Content
        } else {
            Self::Metadata(MetadataCensus::Tracking)
        }
    }
}

#[cfg(windows)]
impl MetadataCensus {
    fn visit_tree(
        self,
        safe: &SafeRoot,
        expected: &quicksave_platform::RootIdentity,
        visit: impl FnMut(WindowsMetadataEntry) -> Result<()>,
    ) -> Result<WindowsNativeMetadata> {
        match self {
            Self::Tracking => safe.visit_windows_metadata(expected, visit),
            Self::WindowsSource => safe.visit_windows_source_metadata(expected, visit),
        }
    }

    fn visit_leaves<'a>(
        self,
        safe: &SafeRoot,
        expected: &quicksave_platform::RootIdentity,
        leaves: impl IntoIterator<Item = &'a str>,
        visit: impl FnMut(&str, Result<Option<WindowsNativeMetadata>>) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::Tracking => safe.visit_windows_file_metadata(expected, leaves, visit),
            Self::WindowsSource => safe.visit_windows_source_file_metadata(expected, leaves, visit),
        }
    }
}

/// Metadata-only inventory never reads payload bytes. Content hashing is an
/// explicit capture operation, not a side effect of status or UI pagination.
#[allow(clippy::too_many_arguments)]
pub(crate) fn capture_index(
    roots: &[ApprovedRoot],
    previous: Option<&Snapshot>,
    force_hash: bool,
    hash_content: bool,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
) -> Result<Snapshot> {
    capture_index_mode(
        roots,
        previous,
        force_hash,
        CaptureMode::tracking(hash_content),
        policy,
        stop,
        counters,
    )
}

pub(crate) fn capture_index_mode(
    roots: &[ApprovedRoot],
    previous: Option<&Snapshot>,
    force_hash: bool,
    mode: CaptureMode,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
) -> Result<Snapshot> {
    capture_index_observed_with_pin(
        roots,
        previous,
        force_hash,
        mode,
        policy,
        stop,
        counters,
        None,
        #[cfg(target_os = "linux")]
        None,
    )
    .map(|(snapshot, _fence)| snapshot)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn capture_index_observed_with_pin(
    roots: &[ApprovedRoot],
    previous: Option<&Snapshot>,
    force_hash: bool,
    mode: CaptureMode,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
    retained: Option<&PinnedRoot>,
    #[cfg(target_os = "linux")] _budget: Option<&crate::scan_watch::WatchBudget>,
) -> Result<(Snapshot, crate::scan_watch::ScanFence)> {
    capture_inventory(
        roots,
        previous,
        force_hash,
        mode,
        policy,
        stop,
        counters,
        retained,
        |snapshot| {
            snapshot.validate(roots)?;
            if !cfg!(unix) || matches!(mode, CaptureMode::Content) {
                snapshot.identity()?;
            }
            Ok(())
        },
    )
    .map(|(snapshot, fence, ())| (snapshot, fence))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn capture_inventory<T>(
    roots: &[ApprovedRoot],
    previous: Option<&Snapshot>,
    force_hash: bool,
    mode: CaptureMode,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
    retained: Option<&PinnedRoot>,
    finish: impl FnOnce(&Snapshot) -> Result<T>,
) -> Result<(Snapshot, crate::scan_watch::ScanFence, T)> {
    ensure!(
        retained.is_none() || roots.len() == 1,
        "retained pin requires one approved root"
    );
    let hash_content = matches!(mode, CaptureMode::Content);
    let capture_timing =
        crate::diagnostics::StageTimer::new("tracking_capture_observe", roots.len(), 0);
    let mut snapshot = Snapshot {
        content_captured: hash_content
            || (!force_hash && previous.is_some_and(|previous| previous.content_captured)),
        ..Snapshot::default()
    };
    let mut path_bytes = 0_usize;
    let mut pinned = Vec::new();
    let mut listings = Vec::new();
    let mut watches = Vec::new();
    #[cfg(target_os = "linux")]
    let mut watch_budget = counters.sessions.budget.clone();
    for root in roots {
        stopped(stop)?;
        let owned = RootContext::approved(root, None, "pin_root").run(policy, || {
            if let Some(pin) = retained {
                pin.check_approved(root)?;
                Ok(None)
            } else {
                PinnedRoot::open(root).map(Some)
            }
        })?;
        pinned.push(owned);
        let handle = retained
            .or_else(|| pinned.last()?.as_ref())
            .context("missing approved root pin")?;
        let watch = counters.sessions.acquire(root).unwrap_or_else(|| {
            let installed = crate::scan_watch::ScanWatch::begin(
                root,
                #[cfg(target_os = "linux")]
                handle.anchor.directory_fd(),
                stop,
                counters,
                #[cfg(target_os = "linux")]
                &mut watch_budget,
            )
            .ok();
            crate::scan_watch::Session::new(root, installed)
        });
        stopped(stop)?;
        handle.check()?;
        watches.push(crate::scan_watch::Lease::begin(watch)?);
        // Initial inventory is metadata-only even without watcher coverage.
        // Payload verification belongs to a subsequent content capture.
        let mut hash_content = hash_content;
        let mut force_hash = force_hash || !watches.last().unwrap().covered();
        #[cfg(windows)]
        if let CaptureMode::Metadata(census) = mode {
            if watches.last().unwrap().covered() {
                let count = observe_windows_metadata(
                    &mut snapshot,
                    &mut path_bytes,
                    root,
                    handle,
                    previous,
                    force_hash,
                    policy,
                    stop,
                    counters,
                    census,
                )?;
                handle.check()?;
                listings.push(CaptureListing::WindowsMetadata(count, census));
                continue;
            }
        }
        if let Some(leaves) = &root.allowed_files {
            for leaf in leaves {
                stopped(stop)?;
                let observed = RootContext::approved(root, Some(leaf), "observe_file_metadata")
                    .run(policy, || {
                        handle.safe.file_metadata(leaf).map(|stamp| (None, stamp))
                    });
                match observed {
                    Ok(opened) => {
                        add_file(
                            &mut snapshot,
                            &mut path_bytes,
                            root,
                            handle,
                            leaf,
                            opened,
                            previous,
                            force_hash,
                            hash_content,
                            policy,
                            stop,
                            counters,
                        )?;
                    }
                    Err(error) if is_missing(&error) => {} // Absence is compared to the baseline.
                    Err(error) => return Err(error),
                }
            }
            listings.push(CaptureListing::SelectedLeaves);
        } else {
            let mut metadata = RootContext::approved(root, None, "read_root_metadata")
                .run(policy, || handle.metadata(None, None))?;
            metadata.retain_read_time(
                previous.and_then(|snapshot| snapshot.root_metadata.get(&root.id)),
            );
            snapshot.root_metadata.insert(root.id.clone(), metadata);
            snapshot.root_stamps.insert(
                root.id.clone(),
                RootContext::approved(root, None, "read_root_stamp")
                    .run(policy, || handle.root_stamp())?,
            );
            counters.fs_walks.fetch_add(1, Ordering::Relaxed);
            let entries =
                RootContext::approved(root, None, "enumerate_metadata").run(policy, || {
                    #[cfg(target_os = "linux")]
                    {
                        use std::os::fd::AsFd;
                        handle.safe.metadata_entries_with_directory_visitor(
                            |relative, directory| {
                                watches
                                    .last_mut()
                                    .expect("current root watch")
                                    .register_directory(
                                        relative,
                                        directory.as_fd(),
                                        stop,
                                        counters,
                                        &mut watch_budget,
                                    )
                            },
                        )
                    }
                    #[cfg(not(target_os = "linux"))]
                    handle.safe.metadata_entries()
                })?;
            if !watches.last().unwrap().covered() {
                hash_content = matches!(mode, CaptureMode::Content);
                force_hash = true;
            }
            counters
                .metadata_nodes
                .fetch_add(entries.len() as u64, Ordering::Relaxed);
            ensure!(
                entries.len() <= MAX_FILES.saturating_sub(snapshot.nodes.len()),
                "tracking entry bound exceeded"
            );
            for entry in &entries {
                stopped(stop)?;
                ensure!(
                    !entry.relative_path.split('/').any(is_secret_component),
                    "tracked tree contains excluded repository/cache/key material; select narrower roots"
                );
                match entry.kind {
                    EntryKind::File => {
                        add_file(
                            &mut snapshot,
                            &mut path_bytes,
                            root,
                            handle,
                            &entry.relative_path,
                            (None, entry.stamp.clone()),
                            previous,
                            force_hash,
                            hash_content,
                            policy,
                            stop,
                            counters,
                        )?;
                    }
                    EntryKind::Directory | EntryKind::Symlink => {
                        reserve_path(&snapshot, &mut path_bytes, &entry.relative_path)?;
                        let link = if entry.kind == EntryKind::Symlink {
                            let link = entry
                                .link
                                .as_ref()
                                .context("native link lacks target evidence")?;
                            RootContext::approved(
                                root,
                                Some(&entry.relative_path),
                                "verify_link_metadata",
                            )
                            .run(policy, || {
                                handle.safe.verify_link(&entry.relative_path, link)
                            })?;
                            Some(link.clone())
                        } else {
                            ensure!(entry.link.is_none(), "directory has invalid link metadata");
                            None
                        };
                        let mut metadata = RootContext::approved(
                            root,
                            Some(&entry.relative_path),
                            "read_required_metadata",
                        )
                        .run(policy, || {
                            handle.metadata(Some(&entry.relative_path), Some(&entry.stamp))
                        })?;
                        metadata.retain_read_time(
                            previous
                                .and_then(|snapshot| {
                                    snapshot
                                        .nodes
                                        .get(&crate::file_id(&root.id, &entry.relative_path))
                                })
                                .and_then(|node| node.metadata.as_ref()),
                        );
                        let node = Node {
                            root_id: root.id.clone(),
                            path: entry.relative_path.clone(),
                            directory: entry.kind == EntryKind::Directory,
                            size: 0,
                            stamp: Some(entry.stamp.clone()),
                            hash: None,
                            link,
                            metadata: Some(metadata),
                        };
                        ensure!(
                            snapshot.nodes.insert(node.id(), node).is_none(),
                            "duplicate native node"
                        );
                    }
                }
            }
            if !cfg!(unix) || hash_content {
                listings.push(CaptureListing::Tree(entries));
            }
        }
        if !watches.last().unwrap().covered() {
            counters.watch_fallbacks.fetch_add(1, Ordering::Relaxed);
        }
        handle.check()?;
    }
    drop(capture_timing);
    if cfg!(unix) && matches!(mode, CaptureMode::Metadata(_)) {
        // Match No Land's inventory semantics: one metadata walk. This index
        // remains VERIFY_REQUIRED, not a stable-file capture or saved backup.
        let result = finish(&snapshot)?;
        let fence = crate::scan_watch::ScanFence::from_watches(watches)?;
        fence.retain(&counters.sessions);
        return Ok((snapshot, fence, result));
    }
    let verify_timing = crate::diagnostics::StageTimer::new(
        "tracking_capture_verify",
        roots.len(),
        snapshot.nodes.len(),
    );
    // A second exact listing detects deletions/additions/renames during the pass.
    // Manual files never enumerate or read neighboring, unapproved files.
    for (((root, owned), listing), watch) in roots.iter().zip(&pinned).zip(listings).zip(&watches) {
        stopped(stop)?;
        let hash_content = hash_content || !watch.covered();
        let force_hash = force_hash || !watch.covered();
        let handle = retained
            .or(owned.as_ref())
            .context("missing approved root pin")?;
        #[cfg(windows)]
        if let CaptureListing::WindowsMetadata(count, census) = listing {
            verify_windows_metadata(
                &snapshot, root, handle, count, policy, stop, counters, census,
            )?;
            RootContext::approved(root, None, "verify_root_identity")
                .run(policy, || handle.check())?;
            continue;
        }
        if let CaptureListing::Tree(before) = listing {
            counters.fs_walks.fetch_add(1, Ordering::Relaxed);
            let after = RootContext::approved(root, None, "verify_namespace")
                .run(policy, || handle.safe.metadata_entries())?;
            ensure!(after == before, "source tree changed during reconciliation");
            let metadata = RootContext::approved(root, None, "verify_root_metadata")
                .run(policy, || handle.metadata(None, None))?;
            ensure!(
                snapshot.root_metadata.get(&root.id) == Some(&metadata),
                "source root ownership/permissions changed during reconciliation"
            );
            let stamp = RootContext::approved(root, None, "verify_root_stamp")
                .run(policy, || handle.root_stamp())?;
            ensure!(
                snapshot.root_stamps.get(&root.id) == Some(&stamp),
                "source root namespace/timestamps changed during reconciliation"
            );
        } else {
            for leaf in root.allowed_files.as_ref().unwrap() {
                let id = crate::file_id(&root.id, leaf);
                if !snapshot.nodes.contains_key(&id) {
                    match RootContext::approved(root, Some(leaf), "verify_absent_manual_metadata")
                        .run(policy, || handle.safe.file_metadata(leaf))
                    {
                        Err(error) if is_missing(&error) => {}
                        Err(error) => return Err(error),
                        Ok(_) => bail!("manual file appeared during reconciliation"),
                    }
                }
            }
        }
        for node in snapshot
            .nodes
            .values()
            .filter(|node| node.root_id == root.id)
        {
            stopped(stop)?;
            if let Some(link) = &node.link {
                RootContext::approved(root, Some(&node.path), "verify_link_metadata")
                    .run(policy, || handle.safe.verify_link(&node.path, link))?;
            } else if !node.directory {
                let stamp = node.stamp.as_ref().context("file stamp is missing")?;
                let reads_payload = hash_content
                    && cached_content_hash(
                        previous,
                        &node.id(),
                        stamp,
                        force_hash || !reusable_installation_path(root, &node.path),
                    )
                    .is_none();
                verify_regular(root, handle, &node.path, stamp, reads_payload, policy)?;
            }
            let metadata =
                RootContext::approved(root, Some(&node.path), "verify_required_metadata")
                    .run(policy, || {
                        handle.metadata(Some(&node.path), node.stamp.as_ref())
                    })?;
            ensure!(
                node.metadata.as_ref() == Some(&metadata),
                "source native ownership/permissions changed during reconciliation"
            );
        }
        RootContext::approved(root, None, "verify_root_identity").run(policy, || handle.check())?;
    }
    drop(verify_timing);
    let _timing = crate::diagnostics::StageTimer::new(
        "tracking_capture_validate",
        roots.len(),
        snapshot.nodes.len(),
    );
    let result = finish(&snapshot)?;
    // Keep every root watched until all roots and the independent inventory
    // have been verified. Kernel silence is not a replacement for that pass.
    let fence = crate::scan_watch::ScanFence::from_watches(watches)?;
    fence.retain(&counters.sessions);
    Ok((snapshot, fence, result))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn observe_windows_metadata(
    snapshot: &mut Snapshot,
    path_bytes: &mut usize,
    root: &ApprovedRoot,
    handle: &PinnedRoot,
    previous: Option<&Snapshot>,
    force_hash: bool,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
    census: MetadataCensus,
) -> Result<usize> {
    let initial_count = snapshot.nodes.len();
    let expected = anchor::census_identity(&root.identity);
    let mut record = |entry: WindowsMetadataEntry| -> Result<()> {
        stopped(stop)?;
        let WindowsMetadataEntry {
            relative_path,
            native,
            link,
        } = entry;
        ensure!(
            !relative_path.split('/').any(is_secret_component),
            WindowsTreeOmission::ExcludedName
        );
        ensure!(
            native.kind != EntryKind::File || native.link_count == 1,
            WindowsTreeOmission::HardLink
        );
        reserve_path(snapshot, path_bytes, &relative_path)?;
        let id = crate::file_id(&root.id, &relative_path);
        let size = if native.kind == EntryKind::File {
            ensure!(
                native.stamp.size <= policy.max_file_bytes,
                "file exceeds configured streaming bound"
            );
            native.stamp.size
        } else {
            0
        };
        let hash = if native.kind == EntryKind::File {
            cached_content_hash(previous, &id, &native.stamp, force_hash)
        } else {
            None
        };
        if let Some(link) = &link {
            RootContext::approved(root, Some(&relative_path), "verify_link_metadata").run(
                policy,
                || {
                    ensure!(
                        link.stamp == native.stamp,
                        "native link stamp differs from census metadata"
                    );
                    Ok(())
                },
            )?;
        }
        let mut metadata =
            RootContext::approved(root, Some(&relative_path), "read_required_metadata")
                .run(policy, || anchor::census_metadata(&native))?;
        metadata.retain_read_time(
            previous
                .and_then(|old| old.nodes.get(&id))
                .and_then(|node| node.metadata.as_ref()),
        );
        let node = Node {
            root_id: root.id.clone(),
            path: relative_path,
            directory: native.kind == EntryKind::Directory,
            size,
            stamp: Some(native.stamp),
            hash,
            link,
            metadata: Some(metadata),
        };
        ensure!(
            snapshot.nodes.insert(id, node).is_none(),
            "duplicate native node"
        );
        Ok(())
    };
    if let Some(leaves) = &root.allowed_files {
        census.visit_leaves(
            &handle.safe,
            &expected,
            leaves.iter().map(String::as_str),
            |name, observed| {
                stopped(stop)?;
                if let Some(native) =
                    RootContext::approved(root, Some(name), "observe_file_metadata")
                        .run(policy, || observed)?
                {
                    record(WindowsMetadataEntry {
                        relative_path: name.to_owned(),
                        native,
                        link: None,
                    })?;
                }
                Ok(())
            },
        )?;
    } else {
        counters.fs_walks.fetch_add(1, Ordering::Relaxed);
        let native = RootContext::approved(root, None, "enumerate_metadata").run(policy, || {
            census.visit_tree(&handle.safe, &expected, record)
        })?;
        let mut metadata = RootContext::approved(root, None, "read_root_metadata")
            .run(policy, || anchor::census_metadata(&native))?;
        metadata.retain_read_time(previous.and_then(|old| old.root_metadata.get(&root.id)));
        snapshot.root_metadata.insert(root.id.clone(), metadata);
        snapshot.root_stamps.insert(
            root.id.clone(),
            RootContext::approved(root, None, "read_root_stamp")
                .run(policy, || Ok(native.stamp))?,
        );
        counters.metadata_nodes.fetch_add(
            (snapshot.nodes.len() - initial_count) as u64,
            Ordering::Relaxed,
        );
    }
    Ok(snapshot.nodes.len() - initial_count)
}

#[cfg(windows)]
pub(crate) fn verify_windows_projected_leaves(
    snapshot: &Snapshot,
    root: &ApprovedRoot,
    pin: &PinnedRoot,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
    census: MetadataCensus,
) -> Result<()> {
    let count = root
        .allowed_files
        .as_ref()
        .context("projection has no exact leaves")?
        .len();
    pin.check_approved(root)?;
    verify_windows_metadata(snapshot, root, pin, count, policy, stop, counters, census)?;
    pin.check_approved(root)
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn verify_windows_metadata(
    snapshot: &Snapshot,
    root: &ApprovedRoot,
    handle: &PinnedRoot,
    expected_count: usize,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
    census: MetadataCensus,
) -> Result<()> {
    let expected = anchor::census_identity(&root.identity);
    let lookup = |path: &str| snapshot.nodes.get(&crate::file_id(&root.id, path));
    let compare = |path: &str,
                   native: &WindowsNativeMetadata,
                   link: Option<&NativeLinkStamp>|
     -> Result<()> {
        stopped(stop)?;
        let node =
            lookup(path).context("source tree changed during reconciliation: unexpected entry")?;
        ensure!(
            node.root_id == root.id
                && node.path == path
                && node.stamp.as_ref() == Some(&native.stamp),
            "source tree changed during reconciliation"
        );
        if node.link.is_some() || link.is_some() {
            RootContext::approved(root, Some(path), "verify_link_metadata").run(policy, || {
                ensure!(
                    node.link.as_ref() == link,
                    "source link changed during reconciliation"
                );
                Ok(())
            })?;
        }
        RootContext::approved(root, Some(path), "verify_required_metadata").run(policy, || {
            ensure!(
                node.metadata.as_ref() == Some(&anchor::census_metadata(native)?),
                "source native metadata changed during reconciliation"
            );
            Ok(())
        })
    };
    if let Some(leaves) = &root.allowed_files {
        census.visit_leaves(
            &handle.safe,
            &expected,
            leaves.iter().map(String::as_str),
            |name, observed| {
                stopped(stop)?;
                if lookup(name).is_some() {
                    RootContext::approved(root, Some(name), "verify_file_metadata").run(
                        policy,
                        || {
                            let native = observed?
                                .context("manual file disappeared during reconciliation")?;
                            compare(name, &native, None)
                        },
                    )
                } else {
                    RootContext::approved(root, Some(name), "verify_absent_manual_metadata").run(
                        policy,
                        || {
                            ensure!(
                                observed?.is_none(),
                                "manual file appeared during reconciliation"
                            );
                            Ok(())
                        },
                    )
                }
            },
        )?;
    } else {
        counters.fs_walks.fetch_add(1, Ordering::Relaxed);
        let mut seen = 0;
        let native = RootContext::approved(root, None, "verify_namespace").run(policy, || {
            let native = census.visit_tree(&handle.safe, &expected, |entry| {
                compare(&entry.relative_path, &entry.native, entry.link.as_ref())?;
                seen += 1;
                Ok(())
            })?;
            // The platform walk guarantees unique paths. Exact lookup plus the
            // count also rejects missing entries, without storing a new listing.
            ensure!(
                seen == expected_count,
                "source tree changed during reconciliation: missing entries"
            );
            Ok(native)
        })?;
        RootContext::approved(root, None, "verify_root_metadata").run(policy, || {
            ensure!(
                snapshot.root_metadata.get(&root.id) == Some(&anchor::census_metadata(&native)?),
                "source root metadata changed during reconciliation"
            );
            Ok(())
        })?;
        RootContext::approved(root, None, "verify_root_stamp").run(policy, || {
            ensure!(
                snapshot.root_stamps.get(&root.id) == Some(&native.stamp),
                "source root namespace/timestamps changed during reconciliation"
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[cfg(all(test, windows))]
#[path = "windows_census_tests.rs"]
mod windows_census_tests;

fn reserve_path(snapshot: &Snapshot, path_bytes: &mut usize, path: &str) -> Result<()> {
    validate_relative(path)?;
    ensure!(
        snapshot.nodes.len() < MAX_FILES,
        "tracking entry bound exceeded"
    );
    *path_bytes = path_bytes
        .checked_add(path.len())
        .context("path count overflow")?;
    ensure!(
        *path_bytes <= MAX_PATH_BYTES,
        "tracking path-memory bound exceeded"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_file(
    snapshot: &mut Snapshot,
    path_bytes: &mut usize,
    root: &ApprovedRoot,
    handle: &PinnedRoot,
    relative: &str,
    (mut file, stamp): (Option<File>, quicksave_platform::FileStamp),
    previous: Option<&Snapshot>,
    force_hash: bool,
    hash_content: bool,
    policy: &TrackingPolicy,
    stop: &AtomicBool,
    counters: &IoCounters,
) -> Result<()> {
    reserve_path(snapshot, path_bytes, relative)?;
    ensure!(
        stamp.size <= policy.max_file_bytes,
        "file exceeds configured streaming bound"
    );
    let id = crate::file_id(&root.id, relative);
    // Metadata-only receipt verification compares the already captured bytes;
    // it is not a new capture reusing old payloads. Its caller verifies the
    // owned publication receipt first. Background scans force cache invalidation.
    let cached = cached_content_hash(
        previous,
        &id,
        &stamp,
        force_hash || (hash_content && !reusable_installation_path(root, relative)),
    );
    let reads_payload = hash_content && cached.is_none();
    if reads_payload && file.is_none() {
        let (opened, current) = RootContext::approved(root, Some(relative), "open_payload")
            .run(policy, || handle.safe.read_file(relative))?;
        ensure!(current == stamp, "file changed after native enumeration");
        file = Some(opened);
    }
    #[cfg(windows)]
    let verify_payload = |file: Option<&File>| -> Result<()> {
        if reads_payload {
            RootContext::approved(root, Some(relative), "verify_held_payload").run(
                policy,
                || {
                    anchor::verify_payload_handle(
                        file.context("missing held Windows payload")?,
                        &stamp,
                    )
                },
            )?;
        }
        Ok(())
    };
    #[cfg(windows)]
    verify_payload(file.as_ref())?;
    let hash = if let Some(hash) = cached {
        Some(hash)
    } else if !hash_content {
        None
    } else {
        let file = file
            .as_mut()
            .context("actual content capture has no readable native file handle")?;
        let mut hash = blake3::Hasher::new();
        let mut buffer = [0_u8; 128 * 1024];
        let mut total = 0_u64;
        loop {
            stopped(stop)?;
            let read = file.read(&mut buffer).map_err(|error| {
                RootContext::approved(root, Some(relative), "read_payload").attach(error.into())
            })?;
            if read == 0 {
                break;
            }
            total = total
                .checked_add(read as u64)
                .context("source size overflow")?;
            ensure!(
                total <= stamp.size && total <= policy.max_file_bytes,
                "source grew during reconciliation"
            );
            hash.update(&buffer[..read]);
            counters
                .bytes_read
                .fetch_add(read as u64, Ordering::Relaxed);
        }
        ensure!(total == stamp.size, "source shrank during reconciliation");
        counters.files_hashed.fetch_add(1, Ordering::Relaxed);
        Some(hash.finalize().to_hex().to_string())
    };
    verify_regular(root, handle, relative, &stamp, reads_payload, policy)?;
    #[cfg(windows)]
    verify_payload(file.as_ref())?;
    handle.check()?;
    let mut metadata = RootContext::approved(root, Some(relative), "read_required_metadata")
        .run(policy, || handle.metadata(Some(relative), Some(&stamp)))?;
    metadata.retain_read_time(
        previous
            .and_then(|snapshot| snapshot.nodes.get(&id))
            .and_then(|node| node.metadata.as_ref()),
    );
    let node = Node {
        root_id: root.id.clone(),
        path: relative.to_owned(),
        directory: false,
        size: stamp.size,
        stamp: Some(stamp),
        hash,
        link: None,
        metadata: Some(metadata),
    };
    snapshot.nodes.insert(id, node);
    Ok(())
}

// Same exclusions as the pinned Docker reusable_hash path, with native root
// roles standing in for its installation/required-root classification.
fn reusable_installation_path(root: &ApprovedRoot, relative: &str) -> bool {
    noland_state_core::native_scope::reusable_installation_path(&root.role, relative)
}

fn cached_content_hash(
    previous: Option<&Snapshot>,
    id: &str,
    stamp: &FileStamp,
    force_hash: bool,
) -> Option<String> {
    if force_hash {
        return None;
    }
    previous
        .and_then(|s| s.nodes.get(id))
        .filter(|old| old.stamp.as_ref() == Some(stamp))
        .and_then(|old| old.hash.clone())
}

fn verify_regular(
    root: &ApprovedRoot,
    handle: &PinnedRoot,
    relative: &str,
    before: &FileStamp,
    hash_content: bool,
    policy: &TrackingPolicy,
) -> Result<()> {
    RootContext::approved(
        root,
        Some(relative),
        if hash_content {
            "verify_payload_stamp"
        } else {
            "verify_file_metadata"
        },
    )
    .run(policy, || {
        if hash_content {
            #[cfg(windows)]
            {
                let (file, _) = handle.safe.read_file(relative)?;
                anchor::verify_payload_handle(&file, before)
            }
            #[cfg(not(windows))]
            handle.safe.verify_file(relative, before)
        } else {
            ensure!(
                handle.safe.file_metadata(relative)? == *before,
                "native metadata-only file identity/size/write/change stamp changed"
            );
            Ok(())
        }
    })
}

fn is_missing(error: &anyhow::Error) -> bool {
    crate::diagnostics::os_error(error) == Some(2)
        || error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        })
}

pub(crate) fn save_baseline(
    snapshot: &Snapshot,
    record: &TrackedSoftware,
    store: &dyn TrackingStore,
    policy: &TrackingPolicy,
) -> Result<BaselineReference> {
    snapshot.validate_content(&record.roots)?;
    let name = format!("baseline-{}.json", uuid::Uuid::new_v4());
    let root = SafeRoot::open(&policy.baseline_dir())?;
    let hash = sidecar::write_json(
        &root,
        &name,
        snapshot,
        MAX_BASELINE_BYTES,
        "tracking baseline exceeds metadata guard",
    )
    .context("write bounded tracking baseline")?;
    bind_baseline(record, store, name, hash)
}

pub(crate) fn bind_baseline(
    record: &TrackedSoftware,
    store: &dyn TrackingStore,
    name: String,
    hash: String,
) -> Result<BaselineReference> {
    let scope = record.baseline_scope(&name, &hash);
    let grant = store.issue_grant("tracking_baseline", &scope)?;
    ensure!(
        store.verify_grant("tracking_baseline", &scope, &grant)?,
        "store did not issue an authenticated tracking baseline sidecar"
    );
    Ok(BaselineReference { name, hash, grant })
}

pub(crate) fn load_baseline(
    record: &TrackedSoftware,
    store: &dyn TrackingStore,
    policy: &TrackingPolicy,
) -> Result<Option<Snapshot>> {
    let Some(reference) = &record.baseline else {
        return Ok(None);
    };
    let _timing = StageTimer::new("tracking_saved_baseline_load", record.roots.len(), 0);
    validate_relative(&reference.name)?;
    ensure!(
        !reference.name.contains('/'),
        "invalid baseline sidecar reference"
    );
    let grant_timing = StageTimer::new("tracking_saved_baseline_grant", record.roots.len(), 0);
    ensure!(
        store.verify_grant(
            "tracking_baseline",
            &record.baseline_scope(&reference.name, &reference.hash),
            &reference.grant,
        )?,
        "tracking baseline authority is invalid or revoked"
    );
    drop(grant_timing);
    let directory = if reference.name.starts_with("index-") {
        policy.bundle_dir()
    } else {
        policy.baseline_dir()
    };
    let root = SafeRoot::open(&directory)?;
    let (file, stamp) = root.read_file(&reference.name)?;
    ensure!(
        stamp.size <= MAX_BASELINE_BYTES,
        "tracking baseline exceeds metadata guard"
    );
    let mut bytes = Vec::new();
    file.take(MAX_BASELINE_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == stamp.size,
        "tracking baseline size changed"
    );
    ensure!(
        blake3::hash(&bytes).to_hex().as_str() == reference.hash,
        "tracking baseline integrity check failed"
    );
    root.verify_file(&reference.name, &stamp)?;
    let _decode_timing = StageTimer::new("tracking_saved_baseline_decode", record.roots.len(), 0);
    let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
    drop(bytes);
    snapshot.validate_content(&record.roots)?;
    Ok(Some(snapshot))
}

pub(crate) fn root_request(root: &ApprovedRoot) -> Value {
    let mut value = root.authority();
    if let Some(source) = &root.source {
        value["source"] = source.clone();
    }
    value
}

#[cfg(test)]
mod isolated_capture_tests {
    use super::*;

    #[test]
    fn installation_hash_cache_is_metadata_first_but_never_native_continuity_authority() {
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        let path = base.join("source");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("asset.bin"), b"installation fixture").unwrap();
        let root = ApprovedRoot {
            id: "fixture".into(),
            identity: pin_identity(&path).unwrap(),
            path,
            role: "installation".into(),
            allowed_files: None,
            source: None,
        };
        let policy = TrackingPolicy::new(base.join("state"));
        let counters = IoCounters::default();
        let stop = AtomicBool::new(false);
        let first = capture_index(
            std::slice::from_ref(&root),
            None,
            true,
            true,
            &policy,
            &stop,
            &counters,
        )
        .unwrap();
        // Exercise the internal cache mechanism with an explicitly supplied
        // reuse gate; production capture_reconcile cannot grant this today.
        let before = counters.bytes_read.load(Ordering::Relaxed);
        policy
            .faults
            .deny(&root.path, "open_payload", Some("asset.bin"), 5);
        let reused = capture_index(
            std::slice::from_ref(&root),
            Some(&first),
            false,
            true,
            &policy,
            &stop,
            &counters,
        )
        .unwrap();
        assert_eq!(first, reused);
        assert_eq!(counters.bytes_read.load(Ordering::Relaxed), before);
        assert!(capture_index(
            std::slice::from_ref(&root),
            Some(&first),
            true,
            true,
            &policy,
            &stop,
            &counters
        )
        .is_err());
        policy.faults.clear();
        for relative in [
            "saves/slot",
            "Config/settings",
            "game/SLOT.SAV",
            "savegames/a",
            ".config/a",
        ] {
            assert!(!reusable_installation_path(&root, relative));
        }
        assert!(reusable_installation_path(&root, "assets/texture"));
        let mut personal = root.clone();
        for role in ["save", "config", "runtime", "manual", "data", "installer"] {
            personal.role = role.into();
            assert!(!reusable_installation_path(&personal, "assets/texture"));
        }
    }

    #[test]
    fn single_pass_inventory_rejects_authority_and_metadata_read_failures() {
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        let path = base.join("source");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("data"), b"fixture").unwrap();
        let policy = TrackingPolicy::new(base.join("state"));
        let root = ApprovedRoot {
            id: "fixture-root".into(),
            identity: pin_identity(&path).unwrap(),
            path,
            role: "save".into(),
            allowed_files: None,
            source: None,
        };
        let stop = AtomicBool::new(false);
        let counters = IoCounters::default();
        let first = capture_index(
            std::slice::from_ref(&root),
            None,
            true,
            false,
            &policy,
            &stop,
            &counters,
        )
        .unwrap();
        let walks = if cfg!(windows) { 2 } else { 1 };
        assert_eq!(
            counters.value(),
            serde_json::json!({"bytesRead":0,"filesHashed":0,"fsWalks":walks,"metadataNodes":1,
                            "watchWalks": 0, "watchDirectories":1, "watchFallbacks":0})
        );
        // Preserve incidental read/access time exactly as normal reconciliation does.
        let second = capture_index(
            std::slice::from_ref(&root),
            Some(&first),
            true,
            false,
            &policy,
            &stop,
            &counters,
        )
        .unwrap();
        assert_eq!(first.identity().unwrap(), second.identity().unwrap());
        assert_eq!(counters.fs_walks.load(Ordering::Relaxed), 2 * walks);
        for stage in ["enumerate_metadata", "read_required_metadata"] {
            policy.faults.deny(
                &root.path,
                stage,
                if stage == "read_required_metadata" {
                    Some("data")
                } else {
                    None
                },
                5,
            );
            assert!(capture_index(
                std::slice::from_ref(&root),
                None,
                true,
                false,
                &policy,
                &stop,
                &counters
            )
            .is_err());
            policy.faults.clear();
        }
        let mut wrong = root.clone();
        wrong.identity.file_id[0] ^= 1;
        assert!(capture_index(&[wrong], None, true, false, &policy, &stop, &counters).is_err());
        let session = counters.sessions.acquire(&root);
        let revision = session
            .as_ref()
            .map(|session| session.test_revision().unwrap());
        std::fs::write(root.path.join("data"), b"changed fixture").unwrap();
        if let (Some(session), Some(revision)) = (session, revision) {
            session.wait_for_test_revision(revision).unwrap();
        }
        let changed = capture_index(
            &[root],
            Some(&first),
            true,
            false,
            &policy,
            &stop,
            &counters,
        )
        .unwrap();
        assert_ne!(first.identity().unwrap(), changed.identity().unwrap());
        assert_eq!(counters.bytes_read.load(Ordering::Relaxed), 0);
    }
}
