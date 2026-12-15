// SPDX-License-Identifier: GPL-3.0-only
//! Windows native metadata adaptation moved from
//! quicksave-noland/src/windows/full_scope.rs. Full FILE_ID_128 identities and
//! raw FILETIME metadata are preserved; Unix ownership is never invented.
use super::*;
use noland_snapshot::{NativeEntryKind, WindowsMetadata};
use quicksave_platform::{EntryKind, FileStamp, RootIdentity, WindowsNativeMetadata};

// Native boundary only: preserve every FILE_ID_128 and timestamp bit while
// sharing the source capture contract with the desktop's pinned-handle adapter.
impl From<FileStamp> for NativeCaptureStamp {
    fn from(stamp: FileStamp) -> Self {
        Self {
            device: stamp.device,
            file_id: stamp.file_id,
            size: stamp.size,
            modified_seconds: stamp.modified_seconds,
            modified_nanoseconds: stamp.modified_nanoseconds,
            changed_seconds: stamp.changed_seconds,
            changed_nanoseconds: stamp.changed_nanoseconds,
        }
    }
}

impl From<NativeCaptureStamp> for FileStamp {
    fn from(stamp: NativeCaptureStamp) -> Self {
        Self {
            device: stamp.device,
            file_id: stamp.file_id,
            size: stamp.size,
            modified_seconds: stamp.modified_seconds,
            modified_nanoseconds: stamp.modified_nanoseconds,
            changed_seconds: stamp.changed_seconds,
            changed_nanoseconds: stamp.changed_nanoseconds,
        }
    }
}

impl PartialEq<FileStamp> for NativeCaptureStamp {
    fn eq(&self, other: &FileStamp) -> bool {
        self == &Self::from(other.clone())
    }
}

impl PartialEq<NativeCaptureStamp> for FileStamp {
    fn eq(&self, other: &NativeCaptureStamp) -> bool {
        other == self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Platform {
    Windows,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeMetadata {
    platform: Platform,
    pub identity: RootIdentity,
    kind: EntryKind,
    size: u64,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    attributes: u32,
    link_count: u32,
    reparse_tag: u32,
}

impl NativeMetadata {
    pub fn from_native(native: &WindowsMetadata) -> Self {
        Self {
            platform: Platform::Windows,
            identity: RootIdentity {
                device: native.identity.volume,
                file_id: native.identity.file_id,
            },
            kind: match native.kind {
                NativeEntryKind::File => EntryKind::File,
                NativeEntryKind::Directory => EntryKind::Directory,
                NativeEntryKind::Symlink => EntryKind::Symlink,
            },
            size: native.size,
            creation_time: native.creation_time,
            last_access_time: native.last_access_time,
            last_write_time: native.last_write_time,
            change_time: native.change_time,
            attributes: native.attributes,
            link_count: native.number_of_links,
            reparse_tag: native.reparse_tag,
        }
    }

    pub fn from_census(native: &WindowsNativeMetadata) -> Self {
        Self {
            platform: Platform::Windows,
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
        }
    }

    pub fn same_state(&self, other: &Self) -> bool {
        self.platform == other.platform
            && self.identity == other.identity
            && self.kind == other.kind
            && self.size == other.size
            && self.creation_time == other.creation_time
            && self.last_write_time == other.last_write_time
            && self.change_time == other.change_time
            && self.attributes == other.attributes
            && self.link_count == other.link_count
            && self.reparse_tag == other.reparse_tag
    }

    pub fn stamp(&self) -> Result<FileStamp> {
        let time = |ticks: i64| -> Result<(i64, u32)> {
            Ok((
                ticks
                    .div_euclid(10_000_000)
                    .checked_sub(11_644_473_600)
                    .ok_or_else(|| {
                        StateError::Invalid("native Windows timestamp is out of range".into())
                    })?,
                ticks.rem_euclid(10_000_000) as u32 * 100,
            ))
        };
        let modified = time(self.last_write_time)?;
        let changed = time(self.change_time)?;
        Ok(FileStamp {
            device: self.identity.device,
            file_id: self.identity.file_id,
            size: self.size,
            modified_seconds: modified.0,
            modified_nanoseconds: modified.1,
            changed_seconds: changed.0,
            changed_nanoseconds: changed.1,
        })
    }

    pub fn validate(&self, stamp: &FileStamp, kind: EntryKind) -> Result<()> {
        let mtime = i64::try_from(
            stamp.modified_seconds as i128 * 1_000_000_000 + i128::from(stamp.modified_nanoseconds),
        );
        if self.identity.file_id == [0; 2]
            // Validate payload aliases on the opened Windows handle instead
            // of enumerating the source and private trees during registration.
            || (if kind == EntryKind::Directory { self.link_count == 0 } else { self.link_count != 1 })
            || self.kind != kind
            || &self.stamp()? != stamp
            || self.attributes & 0x40 != 0
            || stamp.modified_nanoseconds >= 1_000_000_000
            || mtime.is_err()
            || !(if kind == EntryKind::Symlink {
                self.reparse_tag == 0xa000000c && self.attributes & 0x400 != 0
            } else {
                self.reparse_tag == 0
                    && self.attributes & 0x400 == 0
                    && (self.attributes & 0x10 != 0) == (kind == EntryKind::Directory)
            })
        {
            return Err(StateError::Integrity(
                "full-scope metadata lacks its exact real native kind/128-bit identity/stamp"
                    .into(),
            ));
        }
        Ok(())
    }

    pub(super) fn validate_capture(&self, stamp: &NativeCaptureStamp, kind: &str) -> Result<()> {
        let kind = match kind {
            "file" => EntryKind::File,
            "directory" => EntryKind::Directory,
            "symlink" => EntryKind::Symlink,
            _ => {
                return Err(StateError::Invalid(
                    "unsupported Windows capture node kind".into(),
                ))
            }
        };
        self.validate(
            &FileStamp {
                device: stamp.device,
                file_id: stamp.file_id,
                size: stamp.size,
                modified_seconds: stamp.modified_seconds,
                modified_nanoseconds: stamp.modified_nanoseconds,
                changed_seconds: stamp.changed_seconds,
                changed_nanoseconds: stamp.changed_nanoseconds,
            },
            kind,
        )
    }

    pub(super) fn matches_manifest(&self, file: &ManifestFile) -> bool {
        file.mode.is_none() && file.uid.is_none() && file.gid.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RootCapture {
    pub id: String,
    pub logical_root: String,
    kind: String,
    pub stamp: NativeCaptureStamp,
    metadata: Option<NativeMetadata>,
    allowed_files: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata_scope: Option<Value>,
}

impl RootCapture {
    fn scope(pin: &NativeApprovedPin) -> Result<Option<Value>> {
        pin.allowed_files
            .as_ref()
            .map(|leaves| {
                Ok::<_, StateError>(json!({
                    "version": 1,
                    "kind": "manual_leaves_only",
                    "sourceRootId": pin.id,
                    "sourceRootIdentity": {
                        "device": pin.identity.device,
                        "fileId": pin.identity.file_id,
                    },
                    "allowedFilesDigest": metadata_digest(leaves)?,
                }))
            })
            .transpose()
    }

    pub(super) fn validate_pin(&self, pin: &NativeApprovedPin) -> Result<()> {
        if self.id != pin.id
            || self.logical_root != pin.logical_root
            || self.kind != "directory"
            || self.allowed_files != pin.allowed_files
            || self.stamp.device != pin.identity.device
            || self.stamp.file_id != pin.identity.file_id
            || self.metadata_scope != Self::scope(pin)?
        {
            return Err(StateError::Integrity(
                "Windows root capture lost its original approved scope".into(),
            ));
        }
        match (&self.allowed_files, &self.metadata) {
            (Some(_), None) => Ok(()),
            (None, Some(metadata)) => metadata.validate_capture(&self.stamp, "directory"),
            _ => Err(StateError::Integrity(
                "Windows root metadata exceeds its approved scope".into(),
            )),
        }
    }

    pub(super) fn capture(pin: &NativeApprovedPin) -> Result<Self> {
        pin.check()?;
        let native = WindowsMetadata::from_file(&pin.handle)?;
        let metadata = NativeMetadata::from_native(&native);
        let stamp =
            NativeCaptureStamp::from_source_metadata(&SourceMetadata::from_windows(&native))?;
        metadata.validate_capture(&stamp, "directory")?;
        let metadata_scope = Self::scope(pin)?;
        Ok(Self {
            id: pin.id.clone(),
            logical_root: pin.logical_root.clone(),
            kind: "directory".into(),
            stamp,
            metadata: pin.allowed_files.is_none().then_some(metadata),
            allowed_files: pin.allowed_files.clone(),
            metadata_scope,
        })
    }

    pub(super) fn with_frozen_metadata(
        &self,
        stamp: NativeCaptureStamp,
        metadata: NativeMetadata,
    ) -> Result<Self> {
        metadata.validate_capture(&stamp, "directory")?;
        let mut frozen = self.clone();
        frozen.stamp = stamp;
        frozen.metadata = Some(metadata);
        Ok(frozen)
    }

    pub(super) fn matches_before_capture(&self, live: &Self, _: bool) -> bool {
        self.id == live.id
            && self.logical_root == live.logical_root
            && self.kind == live.kind
            && self.stamp == live.stamp
            && self.allowed_files == live.allowed_files
            && self.metadata_scope == live.metadata_scope
            && match (&self.metadata, &live.metadata) {
                (Some(frozen), Some(actual)) => frozen.same_state(actual),
                (None, None) => true,
                _ => false,
            }
    }
}
