// SPDX-License-Identifier: GPL-3.0-only
//! Windows root authority uses the audited fork's native handles. Metadata-only
//! capture uses the platform census; neither path invokes snapshot-copy APIs.

use super::{
    validate_absolute, validate_relative, AuthorityChanged, FileStamp, NativeMetadata, RootIdentity,
};
use crate::model::{WindowsMetadata, WindowsMetadataPlatform};
use anyhow::{ensure, Context, Result};
use noland_snapshot::{
    NativeEntryKind, NativeIdentity, SourcePath, WindowsMetadata as ObservedMetadata,
};
use quicksave_platform::{EntryKind, WindowsNativeMetadata};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

pub(super) struct Anchor {
    path: PathBuf,
    source: SourcePath,
    handle: File,
    identity: RootIdentity,
    ancestors: Vec<RootIdentity>,
}

fn root_identity(identity: NativeIdentity) -> RootIdentity {
    RootIdentity {
        device: identity.volume,
        file_id: identity.file_id,
    }
}

fn native_identity(identity: &RootIdentity) -> NativeIdentity {
    NativeIdentity {
        volume: identity.device,
        file_id: identity.file_id,
    }
}

fn stamp(metadata: &ObservedMetadata) -> Result<FileStamp> {
    let native_time = |ticks: i64| -> Result<(i64, u32)> {
        let seconds = ticks
            .div_euclid(10_000_000)
            .checked_sub(11_644_473_600)
            .context("Windows native timestamp exceeds representable range")?;
        Ok((seconds, ticks.rem_euclid(10_000_000) as u32 * 100))
    };
    let modified = native_time(metadata.last_write_time)?;
    let changed = native_time(metadata.change_time)?;
    Ok(FileStamp {
        device: metadata.identity.volume,
        file_id: metadata.identity.file_id,
        size: metadata.size,
        modified_seconds: modified.0,
        modified_nanoseconds: modified.1,
        changed_seconds: changed.0,
        changed_nanoseconds: changed.1,
    })
}

/// Check the exact no-follow handle returned by `SafeRoot::read_file`, before
/// hashing or using a cached hash and again before accepting the result.
pub(super) fn verify_payload_handle(file: &File, expected: &FileStamp) -> Result<()> {
    let native =
        ObservedMetadata::from_file(file).context("query Windows payload handle metadata")?;
    ensure!(
        native.kind == NativeEntryKind::File,
        "Windows source payload is not a regular file"
    );
    // A confined name and a matching file stamp do not rule out an unapproved alias.
    ensure!(
        native.number_of_links == 1,
        "Windows source payload must have exactly one hard link"
    );
    ensure!(
        &stamp(&native)? == expected,
        "Windows source payload handle stamp changed"
    );
    Ok(())
}

fn required_metadata(metadata: &ObservedMetadata) -> NativeMetadata {
    NativeMetadata::Windows(WindowsMetadata {
        platform: WindowsMetadataPlatform::Windows,
        identity: root_identity(metadata.identity),
        kind: match metadata.kind {
            NativeEntryKind::File => quicksave_platform::EntryKind::File,
            NativeEntryKind::Directory => quicksave_platform::EntryKind::Directory,
            NativeEntryKind::Symlink => quicksave_platform::EntryKind::Symlink,
        },
        size: metadata.size,
        creation_time: metadata.creation_time,
        last_access_time: metadata.last_access_time,
        last_write_time: metadata.last_write_time,
        change_time: metadata.change_time,
        attributes: metadata.attributes,
        link_count: metadata.number_of_links,
        reparse_tag: metadata.reparse_tag,
    })
}

pub(super) fn census_identity(identity: &RootIdentity) -> quicksave_platform::RootIdentity {
    quicksave_platform::RootIdentity {
        device: identity.device,
        file_id: identity.file_id,
    }
}

pub(super) fn census_metadata(native: &WindowsNativeMetadata) -> Result<NativeMetadata> {
    let value = NativeMetadata::Windows(WindowsMetadata {
        platform: WindowsMetadataPlatform::Windows,
        identity: RootIdentity {
            device: native.stamp.device,
            file_id: native.stamp.file_id,
        },
        kind: native.kind,
        size: native.stamp.size,
        creation_time: native.creation_time,
        last_access_time: native.last_access_time,
        last_write_time: native.last_write_time,
        change_time: native.change_time,
        attributes: native.attributes,
        link_count: native.link_count,
        reparse_tag: native.reparse_tag,
    });
    value.validate(
        match native.kind {
            EntryKind::File => "file",
            EntryKind::Directory => "directory",
            EntryKind::Symlink => "symlink",
        },
        Some(&native.stamp),
    )?;
    Ok(value)
}

#[cfg(test)]
thread_local! {
    pub(super) static LEGACY_DESCENDANT_PATHS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Anchor {
    pub(super) fn open(path: &Path) -> Result<Self> {
        validate_absolute(path)?;
        let source = SourcePath::new(path)?;
        let handle = source.open_directory()?;
        let observed = ObservedMetadata::from_file(&handle)?;
        ensure!(
            observed.kind == NativeEntryKind::Directory,
            "native root is not a real directory"
        );
        let identity = root_identity(observed.identity);
        // SourcePath already retains/rechecks every ancestor without delete
        // sharing. Reuse that checked handle chain instead of reconstructing each
        // absolute prefix from the volume root (quadratic in path depth).
        let mut ancestors = source
            .retained_ancestor_identities()?
            .into_iter()
            .map(root_identity)
            .collect::<Vec<_>>();
        ensure!(
            ancestors.len() < 128,
            "native root ancestor count exceeds bound"
        );
        // Preserve the previous containment semantics: the selected directory
        // itself is an ancestor of descendants opened by another Anchor.
        ancestors.push(identity.clone());
        let anchor = Self {
            path: path.to_owned(),
            source,
            handle,
            identity,
            ancestors,
        };
        anchor.check()?;
        Ok(anchor)
    }

    pub(super) fn identity(&self) -> RootIdentity {
        self.identity.clone()
    }

    pub(super) fn inside(&self, other: &Self) -> bool {
        self.ancestors
            .iter()
            .any(|identity| identity == &other.identity)
    }

    pub(super) fn check(&self) -> Result<()> {
        let held = ObservedMetadata::from_file(&self.handle)?;
        let named = self.source.native_metadata()?;
        ensure!(
            held.kind == NativeEntryKind::Directory
                && named.kind == NativeEntryKind::Directory
                && root_identity(held.identity) == self.identity
                && root_identity(named.identity) == self.identity,
            AuthorityChanged
        );
        Ok(())
    }

    pub(super) fn metadata(
        &self,
        relative: Option<&str>,
        expected: Option<&FileStamp>,
    ) -> Result<NativeMetadata> {
        self.check()?;
        let native = if let Some(relative) = relative {
            validate_relative(relative)?;
            #[cfg(test)]
            LEGACY_DESCENDANT_PATHS.set(LEGACY_DESCENDANT_PATHS.get() + 1);
            SourcePath::new_beneath_native(
                &self.path.join(relative),
                &self.path,
                native_identity(&self.identity),
            )?
            .native_metadata()?
        } else {
            self.source.native_metadata()?
        };
        if let Some(expected) = expected {
            ensure!(
                &stamp(&native)? == expected,
                "Windows no-follow metadata stamp changed"
            );
        }
        let value = required_metadata(&native);
        value.validate(
            match native.kind {
                NativeEntryKind::File => "file",
                NativeEntryKind::Directory => "directory",
                NativeEntryKind::Symlink => "symlink",
            },
            Some(&stamp(&native)?),
        )?;
        self.check()?;
        Ok(value)
    }

    pub(super) fn root_stamp(&self) -> Result<FileStamp> {
        self.check()?;
        let native = self.source.native_metadata()?;
        ensure!(
            native.kind == NativeEntryKind::Directory
                && root_identity(native.identity) == self.identity,
            AuthorityChanged
        );
        let value = stamp(&native)?;
        self.check()?;
        Ok(value)
    }

    pub(super) fn trusted_change_stamps(&self) -> Result<bool> {
        self.check()?;
        // Native notify alone is not a USN/change-journal proof. Until that
        // receipt is integrated, Windows performs real source capture instead
        // of pretending unchanged bytes from matching times/event silence.
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Read};

    fn payload_fixture() -> (tempfile::TempDir, PathBuf, quicksave_platform::SafeRoot) {
        let temporary = tempfile::tempdir().unwrap();
        let sandbox = fs::canonicalize(temporary.path()).unwrap();
        let approved = sandbox.join("approved");
        fs::create_dir(&approved).unwrap();
        fs::write(approved.join("data"), b"Windows payload fixture").unwrap();
        let safe = quicksave_platform::SafeRoot::open(&approved).unwrap();
        (temporary, sandbox, safe)
    }

    #[test]
    fn payload_handle_guard_accepts_one_link_and_requires_the_expected_stamp() {
        let (_temporary, sandbox, safe) = payload_fixture();
        fs::write(sandbox.join("approved/other"), b"Windows payload fixture").unwrap();
        let other_stamp = safe.file_metadata("other").unwrap();
        let (mut file, observed) = safe.read_file("data").unwrap();
        verify_payload_handle(&file, &observed).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"Windows payload fixture");
        verify_payload_handle(&file, &observed).unwrap();
        let error = verify_payload_handle(&file, &other_stamp).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Windows source payload handle stamp changed"
        );
    }

    #[test]
    fn payload_handle_guard_rejects_out_of_root_hard_link_with_matching_stamp() {
        let (_temporary, sandbox, safe) = payload_fixture();
        fs::hard_link(sandbox.join("approved/data"), sandbox.join("outside")).unwrap();
        let (file, observed) = safe.read_file("data").unwrap();
        assert_eq!(safe.file_metadata("data").unwrap(), observed);
        let error = verify_payload_handle(&file, &observed).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Windows source payload must have exactly one hard link"
        );
    }

    #[test]
    fn payload_handle_guard_rechecks_link_count_after_read_on_the_same_handle() {
        let (_temporary, sandbox, safe) = payload_fixture();
        let (mut file, observed) = safe.read_file("data").unwrap();
        verify_payload_handle(&file, &observed).unwrap();
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        fs::hard_link(sandbox.join("approved/data"), sandbox.join("outside")).unwrap();
        let error = verify_payload_handle(&file, &observed).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Windows source payload must have exactly one hard link"
        );
    }

    #[test]
    fn payload_handle_guard_rejects_a_directory_with_its_own_stamp() {
        let (_temporary, sandbox, _safe) = payload_fixture();
        let root = Anchor::open(&sandbox.join("approved")).unwrap();
        let error = verify_payload_handle(&root.handle, &root.root_stamp().unwrap()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "Windows source payload is not a regular file"
        );
    }

    #[test]
    fn real_windows_handles_agree_on_full_root_and_leaf_metadata() {
        let temporary = tempfile::tempdir().unwrap();
        // Canonicalize ONLY this isolated fixture, never a real user path.
        let sandbox = std::fs::canonicalize(temporary.path()).unwrap();
        let path = sandbox.join("approved");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("data"), b"native Windows fixture").unwrap();
        let root = Anchor::open(&path).unwrap();
        let safe = quicksave_platform::SafeRoot::open(&path).unwrap();
        let identity = safe.identity().unwrap();
        assert_eq!(
            root.identity(),
            RootIdentity {
                device: identity.device,
                file_id: identity.file_id
            }
        );
        let (_, observed) = safe.read_file("data").unwrap();
        let metadata = root.metadata(Some("data"), Some(&observed)).unwrap();
        let NativeMetadata::Windows(metadata) = metadata else {
            panic!("Windows metadata cannot use UID/GID");
        };
        assert_eq!(metadata.identity.file_id, observed.file_id);
        assert_eq!(metadata.stamp().unwrap(), observed);
        assert_eq!(root.root_stamp().unwrap().file_id, identity.file_id);
        assert!(!root.trusted_change_stamps().unwrap());
        let parent = Anchor::open(&sandbox).unwrap();
        assert!(root.inside(&parent));
        assert!(!parent.inside(&root));
        assert!(root.metadata(Some("../outside"), None).is_err());
        root.check().unwrap();
    }
}
