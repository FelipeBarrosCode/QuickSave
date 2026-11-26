// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::RootIdentity;

/// Complete no-follow Windows metadata. Times are raw 100 ns FILETIME ticks
/// since 1601; `stamp` also carries the converted write/change times.
#[derive(Clone, Debug)]
pub struct WindowsNativeMetadata {
    pub kind: EntryKind,
    pub stamp: FileStamp,
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub attributes: u32,
    pub link_count: u32,
    pub reparse_tag: u32,
}

impl WindowsNativeMetadata {
    pub(super) fn from_info(
        file: &File,
        kind: EntryKind,
        basic: FILE_BASIC_INFO,
        standard: FILE_STANDARD_INFO,
        reparse_tag: u32,
    ) -> Result<Self> {
        let id: FILE_ID_INFO = query_info(file, FileIdInfo)?;
        ensure!(
            id.FileId.Identifier != [0; 16],
            "filesystem did not provide a stable native file ID"
        );
        let modified = native_time(basic.LastWriteTime);
        let changed = native_time(basic.ChangeTime);
        Ok(Self {
            kind,
            stamp: FileStamp {
                device: id.VolumeSerialNumber,
                file_id: id_parts(id.FileId.Identifier),
                size: u64::try_from(standard.EndOfFile).context("negative native file size")?,
                modified_seconds: modified.0,
                modified_nanoseconds: modified.1,
                changed_seconds: changed.0,
                changed_nanoseconds: changed.1,
            },
            creation_time: basic.CreationTime,
            last_access_time: basic.LastAccessTime,
            last_write_time: basic.LastWriteTime,
            change_time: basic.ChangeTime,
            attributes: basic.FileAttributes,
            link_count: standard.NumberOfLinks,
            reparse_tag,
        })
    }

    /// Access time is recorded, but is not a stability signal.
    pub(super) fn same_state(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.stamp == other.stamp
            && self.creation_time == other.creation_time
            && self.last_write_time == other.last_write_time
            && self.change_time == other.change_time
            && self.attributes == other.attributes
            && self.link_count == other.link_count
            && self.reparse_tag == other.reparse_tag
    }
}

#[derive(Debug)]
pub struct WindowsMetadataEntry {
    pub relative_path: String,
    pub native: WindowsNativeMetadata,
    pub link: Option<NativeLinkStamp>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CensusAccess {
    Tracking,
    Source,
}

impl Root {
    pub(crate) fn with_windows_target_metadata<T>(
        &self,
        expected: &RootIdentity,
        inspect: impl FnOnce(
            &mut dyn FnMut(&str, EntryKind) -> Result<WindowsNativeMetadata>,
        ) -> Result<T>,
    ) -> Result<T> {
        let check_root = || -> Result<()> {
            self.check_with(open_target_parent)?;
            self.ensure_census_root_identity(expected)
        };
        check_root()?;
        let mut parents = Vec::new();
        let result = inspect(&mut |relative, kind| {
            let result = self.target_metadata(relative, kind, expected.device, &mut parents);
            if result.is_err() {
                parents.clear();
            }
            result
        });
        drop(parents);
        let result = result?;
        check_root()?;
        Ok(result)
    }

    fn target_metadata(
        &self,
        relative: &str,
        kind: EntryKind,
        volume: u64,
        parents: &mut Vec<Directory>,
    ) -> Result<WindowsNativeMetadata> {
        let directory = match kind {
            EntryKind::File => false,
            EntryKind::Directory => true,
            EntryKind::Symlink => bail!("targeted metadata does not support symbolic links"),
        };
        let components = validate_relative(relative)?;
        self.check_census_path(relative.len(), components.len())?;
        let (name, path) = components.split_last().unwrap();
        validate_windows_component(name)?;
        if parents
            .iter()
            .map(|dir| dir.name.as_deref().unwrap())
            .eq(path.iter().copied())
        {
            // The no-delete pins stay live, but the directory's metadata can
            // change in place. Check the held chain before using it again.
            for directory in &*parents {
                ensure!(
                    identity(&metadata(&directory.file, true)?) == directory.identity,
                    "pinned relative parent changed"
                );
            }
        } else {
            // Release the old chain before opening another. Only exact sibling
            // paths share handles; no case folding or alias-based reuse.
            parents.clear();
            *parents = self.pin_relative_parents(path, open_target_parent)?;
        }
        let parent = parents.last().map_or_else(|| self.file(), |dir| &dir.file);
        observe_target(
            directory,
            volume,
            || open_target_child(parent, name, directory),
            || self.check_relative_parents_with(parents, open_target_parent),
        )
    }

    pub(crate) fn project_windows_installation_leaves(
        &self,
        expected: &RootIdentity,
        limit: usize,
        mut allowed_name: impl FnMut(&str) -> bool,
    ) -> Result<Vec<String>> {
        self.check_census_root(expected)?;
        let parent = self.file();
        let before = rich_metadata(parent, true)?;
        let list = || -> Result<Vec<Record>> {
            let mut records = directory_records(
                &open_dot(parent)?,
                "",
                &mut Budget::default(),
                DirectoryRecordMode::InstallationProjection,
            )?;
            records.sort_unstable_by(|a, b| a.name.cmp(&b.name));
            Ok(records)
        };
        let records = list()?;
        ensure!(
            records.windows(2).all(|pair| pair[0].name != pair[1].name),
            "duplicate native directory record"
        );
        for record in &records {
            self.check_census_path(record.name.len(), 1)?;
        }
        // Finish predicate calls before opening candidates so a later call
        // cannot invalidate an earlier positive file observation.
        let candidates = records
            .iter()
            .filter(|record| {
                record.reparse_tag == 0
                    && ordinary_installation_attributes(record.attributes)
                    && allowed_name(&record.name)
            })
            .collect::<Vec<_>>();

        let access = CensusAccess::Tracking;
        let mut leaves = Vec::new();
        for Record {
            name,
            id,
            attributes,
            ..
        } in candidates
        {
            let held = open_metadata_child(parent, name, false, access)?;
            let native = rich_metadata(&held, false)?;
            ensure!(
                native.stamp.file_id == *id && native.stamp.device == expected.device,
                "native installation leaf was replaced"
            );
            ensure!(
                native.attributes == *attributes,
                "native installation leaf attributes changed"
            );
            reconfirm(parent, name, &native, access)?;
            ensure!(
                native.same_state(&rich_metadata(&held, false)?),
                "native installation leaf changed during inspection"
            );
            if native.link_count == 1 {
                ensure!(leaves.len() < limit, "installation leaf limit exceeded");
                leaves.push(name.clone());
            }
        }
        // Windows can defer directory timestamp updates. Compare the immediate
        // namespace as well, without opening newly seen or excluded entries.
        let namespace_unchanged = list()? == records;
        self.check_census_root(expected)?;
        ensure!(
            namespace_unchanged && before.same_state(&rich_metadata(parent, true)?),
            "directory changed during installation projection"
        );
        Ok(leaves)
    }

    pub(crate) fn visit_windows_metadata(
        &self,
        expected: &RootIdentity,
        access: CensusAccess,
        mut visit: impl FnMut(WindowsMetadataEntry) -> Result<()>,
    ) -> Result<WindowsNativeMetadata> {
        self.check_census_root(expected)?;
        let before = rich_metadata(self.file(), true)?;
        self.walk_census(
            self.file(),
            "",
            0,
            &before,
            access,
            &mut Budget::default(),
            &mut visit,
        )?;
        self.check_census_root(expected)?;
        Ok(before)
    }

    pub(crate) fn visit_windows_file_metadata<'a>(
        &self,
        expected: &RootIdentity,
        leaves: impl IntoIterator<Item = &'a str>,
        access: CensusAccess,
        mut visit: impl FnMut(&str, Result<Option<WindowsNativeMetadata>>) -> Result<()>,
    ) -> Result<()> {
        self.check_census_root(expected)?;
        for name in leaves {
            visit(name, self.census_file(name, expected.device, access))?;
        }
        self.check_census_root(expected)
    }

    fn check_census_root(&self, expected: &RootIdentity) -> Result<()> {
        self.check()?;
        self.ensure_census_root_identity(expected)
    }

    fn ensure_census_root_identity(&self, expected: &RootIdentity) -> Result<()> {
        let pinned = self.ancestors.last().unwrap().identity;
        ensure!(
            pinned.volume == expected.device && pinned.id == expected.file_id,
            "pinned metadata root does not match expected native identity"
        );
        Ok(())
    }

    fn check_census_path(&self, bytes: usize, depth: usize) -> Result<()> {
        // Preserve the former absolute metadata lookup's limits without
        // reconstructing or resolving its absolute path.
        ensure!(
            self.absolute_prefix_bytes + bytes <= MAX_PATH_BYTES
                && self.ancestors.len() - 1 + depth <= MAX_DEPTH,
            "native metadata path exceeds depth/path limit"
        );
        Ok(())
    }

    fn census_file(
        &self,
        name: &str,
        volume: u64,
        access: CensusAccess,
    ) -> Result<Option<WindowsNativeMetadata>> {
        validate_windows_component(name)?;
        self.check_census_path(name.len(), 1)?;
        let held = match open_metadata_child(self.file(), name, false, access) {
            Ok(file) => file,
            Err(error)
                if error
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let before = rich_metadata(&held, false)?;
        ensure!(
            before.stamp.device == volume,
            "metadata leaf is on another volume"
        );
        reconfirm(self.file(), name, &before, access)?;
        Ok(Some(before))
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_census(
        &self,
        directory: &File,
        prefix: &str,
        depth: usize,
        before: &WindowsNativeMetadata,
        access: CensusAccess,
        budget: &mut Budget,
        visit: &mut impl FnMut(WindowsMetadataEntry) -> Result<()>,
    ) -> Result<()> {
        let scanner = open_dot(directory)?;
        let mut records =
            directory_records(&scanner, prefix, budget, DirectoryRecordMode::Symlinks)?;
        drop(scanner);
        // Uniqueness is needed for streaming exact comparison by path and count.
        // Sorting is only per directory; no second tree-sized listing is needed.
        records.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        ensure!(
            records.windows(2).all(|pair| pair[0].name != pair[1].name),
            "duplicate native directory record"
        );
        for record in records {
            let relative = if prefix.is_empty() {
                record.name.clone()
            } else {
                format!("{prefix}/{}", record.name)
            };
            self.check_census_path(relative.len(), depth + 1)?;
            let is_directory = record.attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
            let check_identity = |native: &WindowsNativeMetadata| -> Result<()> {
                ensure!(
                    native.stamp.device == before.stamp.device && native.stamp.file_id == record.id,
                    "native metadata entry was replaced"
                );
                Ok(())
            };
            let (native, link) = if record.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                let (native, link) = links::read_rich(directory, &record.name, &relative)?;
                check_identity(&native)?;
                ensure!(
                    link.target_is_directory == Some(is_directory),
                    "native symbolic link kind changed"
                );
                budget.path_bytes = budget
                    .path_bytes
                    .checked_add(link.target.len())
                    .context("link budget overflow")?;
                ensure!(
                    budget.path_bytes <= MAX_TREE_PATH_BYTES,
                    "metadata exceeds memory limit"
                );
                (native, Some(link))
            } else {
                let child = open_metadata_child(directory, &record.name, is_directory, access)?;
                let native = rich_metadata(&child, is_directory)?;
                check_identity(&native)?;
                if is_directory {
                    self.walk_census(&child, &relative, depth + 1, &native, access, budget, visit)?;
                }
                // Reconfirm the named object while the original no-delete handle
                // and all its parents are still pinned, without a prefix replay.
                reconfirm(directory, &record.name, &native, access)?;
                (native, None)
            };
            visit(WindowsMetadataEntry {
                relative_path: relative,
                native,
                link,
            })?;
        }
        ensure!(
            before.same_state(&rich_metadata(directory, true)?),
            "directory changed during rich metadata census"
        );
        Ok(())
    }
}

fn ordinary_installation_attributes(attributes: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_ENCRYPTED,
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_INTEGRITY_STREAM, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_NO_SCRUB_DATA, FILE_ATTRIBUTE_READONLY,
        FILE_ATTRIBUTE_SPARSE_FILE, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY,
    };
    // Do not open unknown attributes or placeholders (including recall-on-open).
    const ORDINARY: u32 = FILE_ATTRIBUTE_ARCHIVE
        | FILE_ATTRIBUTE_COMPRESSED
        | FILE_ATTRIBUTE_ENCRYPTED
        | FILE_ATTRIBUTE_HIDDEN
        | FILE_ATTRIBUTE_INTEGRITY_STREAM
        | FILE_ATTRIBUTE_NORMAL
        | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
        | FILE_ATTRIBUTE_NO_SCRUB_DATA
        | FILE_ATTRIBUTE_READONLY
        | FILE_ATTRIBUTE_SPARSE_FILE
        | FILE_ATTRIBUTE_SYSTEM
        | FILE_ATTRIBUTE_TEMPORARY;
    attributes != 0 && attributes & !ORDINARY == 0
}

fn open_target_parent(parent: &File, name: &str) -> Result<File> {
    open_target_child(parent, name, true)
}

fn open_target_child(parent: &File, name: &str, directory: bool) -> Result<File> {
    // FILE_TRAVERSE makes directory opens participate in share checking; an
    // attributes-only open is not a no-delete pin. Neither kind needs data/list
    // access, and each open is relative to a held handle with reparse disabled.
    open_options(
        parent,
        name,
        Some(directory),
        FILE_READ_ATTRIBUTES
            | READ_CONTROL
            | SYNCHRONIZE
            | if directory { FILE_TRAVERSE } else { 0 },
        FILE_OPEN,
        ptr::null(),
        false,
        false,
    )
}

fn observe_target(
    directory: bool,
    volume: u64,
    mut open: impl FnMut() -> Result<File>,
    reconfirm_parents: impl FnOnce() -> Result<()>,
) -> Result<WindowsNativeMetadata> {
    let held = open()?;
    let before = rich_metadata(&held, directory)?;
    ensure!(
        before.stamp.device == volume,
        "metadata target is on another volume"
    );
    let second = open()?;
    ensure!(
        before.same_state(&rich_metadata(&second, directory)?),
        "native metadata or identity changed during inspection"
    );
    reconfirm_parents()?;
    Ok(before)
}

fn open_metadata_child(
    parent: &File,
    name: &str,
    directory: bool,
    access: CensusAccess,
) -> Result<File> {
    open_options(
        parent,
        name,
        Some(directory),
        FILE_READ_ATTRIBUTES
            | SYNCHRONIZE
            | if directory || access == CensusAccess::Source {
                READ_CONTROL
            } else {
                0
            }
            | if directory {
                FILE_LIST_DIRECTORY | FILE_TRAVERSE
            } else {
                0 // No payload read access for files.
            },
        FILE_OPEN,
        ptr::null(),
        false,
        false,
    )
}

fn reconfirm(
    parent: &File,
    name: &str,
    before: &WindowsNativeMetadata,
    access: CensusAccess,
) -> Result<()> {
    let directory = before.kind == EntryKind::Directory;
    let second = open_metadata_child(parent, name, directory, access)?;
    ensure!(
        before.same_state(&rich_metadata(&second, directory)?),
        "native metadata or identity changed during inspection"
    );
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(super) static ROOT_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RELATIVE_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static DISK_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static DIRECTORY_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static LISTING_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static PAYLOAD_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeMap, fs};

    #[test]
    fn installation_projection_only_opens_metadata_for_accepted_ordinary_names() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::create_dir(temp.path().join("directory"))?;
        fs::write(temp.path().join("directory/nested"), b"nested")?;
        fs::write(temp.path().join("accepted"), b"data")?;
        fs::write(temp.path().join("rejected"), b"data")?;
        let root = Root::open(temp.path())?;
        let identity = root.ancestors.last().unwrap().identity;
        let expected = RootIdentity {
            device: identity.volume,
            file_id: identity.id,
        };
        ROOT_CHECKS.set(0);
        RELATIVE_OPENS.set(0);
        DIRECTORY_SCANS.set(0);
        PAYLOAD_OPENS.set(0);
        let leaves = root.project_windows_installation_leaves(&expected, 1, |name| {
            assert!(matches!(name, "accepted" | "rejected"));
            name == "accepted"
        })?;
        assert_eq!(leaves, ["accepted"]);
        assert_eq!(ROOT_CHECKS.get(), 2);
        assert_eq!(DIRECTORY_SCANS.get(), 2);
        assert_eq!(PAYLOAD_OPENS.get(), 0);
        // Two root-chain checks, two listing cursors, two metadata opens for one leaf.
        assert_eq!(RELATIVE_OPENS.get(), 2 * (root.ancestors.len() - 1) + 4);
        Ok(())
    }

    #[test]
    fn installation_projection_charges_slots_it_will_not_open() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::create_dir(temp.path().join("directory"))?;
        let root = Root::open(temp.path())?;
        let scan = |budget: &mut Budget| {
            directory_records(
                &open_dot(root.file())?,
                "",
                budget,
                DirectoryRecordMode::InstallationProjection,
            )
        };
        let mut budget = Budget::default();
        let records = scan(&mut budget)?;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "directory");
        assert!(!ordinary_installation_attributes(records[0].attributes));
        assert!(budget.count > 0 && budget.path_bytes >= "directory".len());
        for mut nearly_full in [
            Budget {
                count: MAX_TREE_ENTRIES - budget.count + 1,
                ..Budget::default()
            },
            Budget {
                path_bytes: MAX_TREE_PATH_BYTES - budget.path_bytes + 1,
                ..Budget::default()
            },
        ] {
            assert!(
                matches!(scan(&mut nearly_full), Err(error) if error.to_string().contains("tree exceeds entry or memory limits"))
            );
        }
        Ok(())
    }

    #[test]
    fn targeted_metadata_reuses_root_checks_and_never_lists_or_opens_payloads() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let nested = temp.path().join("nested");
        fs::create_dir(&nested)?;
        fs::write(nested.join("save.dat"), b"synthetic")?;
        fs::write(temp.path().join("unrelated"), b"untouched")?;
        // This hard link is out of scope, and would be rejected if checked as a target.
        fs::hard_link(temp.path().join("unrelated"), temp.path().join("alias"))?;
        let root = crate::SafeRoot::open(temp.path())?;
        let dir = root.inner.open_directory("nested")?;
        let expected_dir = rich_metadata(&dir, true)?;
        let expected_file = root.file_metadata("nested/save.dat")?;
        let identity = root.identity()?;
        for counter in [
            &ROOT_CHECKS,
            &RELATIVE_OPENS,
            &DISK_OPENS,
            &DIRECTORY_SCANS,
            &LISTING_OPENS,
            &PAYLOAD_OPENS,
        ] {
            counter.set(0);
        }
        root.with_windows_target_metadata(&identity, |inspect| {
            let directory = inspect("nested", EntryKind::Directory)?;
            assert!(directory.same_state(&expected_dir));
            let file = inspect("nested/save.dat", EntryKind::File)?;
            assert_eq!(file.kind, EntryKind::File);
            assert_eq!(file.stamp, expected_file);
            assert_eq!(file.link_count, 1);
            assert_eq!(file.reparse_tag, 0);
            Ok(())
        })?;
        assert_eq!(ROOT_CHECKS.get(), 2);
        assert_eq!(
            RELATIVE_OPENS.get(),
            2 * (root.inner.ancestors.len() - 1) + 2 + 4
        );
        assert_eq!(DISK_OPENS.get(), 0);
        assert_eq!(DIRECTORY_SCANS.get(), 0);
        assert_eq!(LISTING_OPENS.get(), 0);
        assert_eq!(PAYLOAD_OPENS.get(), 0);

        root.with_windows_target_metadata(&identity, |inspect| {
            assert_eq!(inspect("alias", EntryKind::File)?.link_count, 2);
            for (path, kind) in [
                ("unrelated", EntryKind::Directory),
                ("nested", EntryKind::File),
                ("nested", EntryKind::Symlink),
                ("nested/missing", EntryKind::File),
                ("nested/../unrelated", EntryKind::File),
                ("nested/save.dat:stream", EntryKind::File),
            ] {
                assert!(inspect(path, kind).is_err(), "{path}");
            }
            Ok(())
        })?;
        let wrong_identity = RootIdentity {
            file_id: [identity.file_id[0] ^ 1, identity.file_id[1]],
            ..identity
        };
        assert!(root
            .with_windows_target_metadata(&wrong_identity, |_| -> Result<()> {
                panic!("unapproved root inspected")
            })
            .is_err());
        Ok(())
    }

    #[test]
    fn targeted_metadata_counts_native_opens_for_a_sibling_run() -> Result<()> {
        const DEPTH: usize = 3;
        const SIBLINGS: usize = 12;
        let temp = tempfile::tempdir()?;
        let prefix = "one/two/three";
        fs::create_dir_all(temp.path().join(prefix))?;
        let targets: Vec<_> = (0..SIBLINGS)
            .map(|i| {
                (
                    format!("{prefix}/node-{i}"),
                    if i == 0 {
                        EntryKind::Directory
                    } else {
                        EntryKind::File
                    },
                )
            })
            .collect();
        for (relative, kind) in &targets {
            if *kind == EntryKind::Directory {
                fs::create_dir(temp.path().join(relative))?;
            } else {
                fs::write(temp.path().join(relative), b"same-size payload")?;
            }
        }
        let root = crate::SafeRoot::open(temp.path())?;
        let expected = root.identity()?;
        let root_opens = 2 * (root.inner.ancestors.len() - 1);

        // Replay the pre-grouping targeted lookup through the same native open
        // seam, including both root checks and both target observations.
        RELATIVE_OPENS.set(0);
        root.inner.check_census_root(&expected)?;
        let mut baseline = Vec::new();
        for (relative, kind) in &targets {
            let (parents, name) = root.inner.relative_parents(&validate_relative(relative)?)?;
            let parent = &parents.last().unwrap().file;
            let directory = *kind == EntryKind::Directory;
            baseline.push(observe_target(
                directory,
                expected.device,
                || open_metadata_child(parent, &name, directory, CensusAccess::Source),
                || root.inner.check_relative_parents(&parents),
            )?);
        }
        root.inner.check_census_root(&expected)?;
        let baseline_opens = RELATIVE_OPENS.get();
        assert_eq!(baseline_opens, root_opens + SIBLINGS * (2 + 2 * DEPTH));

        for counter in [
            &ROOT_CHECKS,
            &RELATIVE_OPENS,
            &DISK_OPENS,
            &DIRECTORY_SCANS,
            &LISTING_OPENS,
            &PAYLOAD_OPENS,
        ] {
            counter.set(0);
        }
        root.with_windows_target_metadata(&expected, |inspect| {
            for ((relative, kind), before) in targets.iter().zip(&baseline) {
                assert!(inspect(relative, *kind)?.same_state(before), "{relative}");
            }
            Ok(())
        })?;
        let grouped_opens = RELATIVE_OPENS.get();
        assert_eq!(grouped_opens, root_opens + DEPTH + SIBLINGS * (2 + DEPTH));
        assert_eq!(baseline_opens - grouped_opens, (SIBLINGS - 1) * DEPTH);
        assert_eq!(ROOT_CHECKS.get(), 2);
        assert_eq!(DISK_OPENS.get(), 0);
        assert_eq!(DIRECTORY_SCANS.get(), 0);
        assert_eq!(LISTING_OPENS.get(), 0);
        assert_eq!(PAYLOAD_OPENS.get(), 0);
        eprintln!("{SIBLINGS} siblings, depth {DEPTH}: {baseline_opens} -> {grouped_opens} NtCreateFile calls (including {root_opens} root reconfirmation opens)");
        Ok(())
    }

    #[test]
    fn targeted_metadata_pins_only_the_current_exact_parent_group() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let first = temp.path().join("First");
        let moved = temp.path().join("moved");
        let second = temp.path().join("second");
        fs::create_dir(&first)?;
        fs::create_dir(&second)?;
        fs::write(first.join("a"), b"a")?;
        fs::write(second.join("b"), b"b")?;
        let root = crate::SafeRoot::open(temp.path())?;
        root.with_windows_target_metadata(&root.identity()?, |inspect| {
            let before = inspect("First/a", EntryKind::File)?;
            assert!(fs::rename(&first, &moved).is_err(), "parent was not pinned");
            RELATIVE_OPENS.set(0);
            let alias = inspect("first/a", EntryKind::File)?;
            assert_eq!(before.stamp, alias.stamp);
            assert_eq!(RELATIVE_OPENS.get(), 4, "case aliases must not share a pin");

            inspect("second/b", EntryKind::File)?;
            fs::rename(&first, &moved)?;
            assert!(inspect("second/missing", EntryKind::File).is_err());
            fs::rename(&second, &first)?; // A handled lookup failure releases the chain.

            let replacement = inspect("First/b", EntryKind::File)?;
            assert_ne!(before.stamp.file_id, replacement.stamp.file_id);
            Ok(())
        })?;
        fs::rename(&first, &second)?; // Callback exit also releases the chain.
        Ok(())
    }

    #[test]
    fn targeted_metadata_rejects_mismatched_target_or_parent_observations() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for dir in ["first", "replacement"] {
            fs::create_dir(temp.path().join(dir))?;
            fs::write(temp.path().join(dir).join("save"), b"same bytes")?;
        }
        let root = crate::SafeRoot::open(temp.path())?;
        let parents = root
            .inner
            .pin_relative_parents(&["first"], open_target_parent)?;
        let parent = &parents[0].file;
        let replacement = open_target_parent(root.inner.file(), "replacement")?;
        let volume = root.identity()?.device;
        // Supply two real handles for the two target opens, simulating a
        // namespace replacement without a timing-dependent filesystem race.
        let mut observations = [parent, &replacement].into_iter();
        let error = observe_target(
            false,
            volume,
            || open_target_child(observations.next().unwrap(), "save", false),
            || panic!("target mismatch should fail before parent reconfirmation"),
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("identity changed during inspection"));

        // Both target opens agree, but the fresh parent-name open returns the
        // synthetic replacement. A pinned chain alone cannot accept this.
        let error = observe_target(
            false,
            volume,
            || open_target_child(parent, "save", false),
            || {
                root.inner
                    .check_relative_parents_with(&parents, |parent, _| {
                        open_target_parent(parent, "replacement")
                    })
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("relative parent was replaced"));
        Ok(())
    }

    #[test]
    fn windows_source_census_requires_read_control_but_never_payload_access() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::{LocalFree, ERROR_ACCESS_DENIED},
            Security::{
                Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SetKernelObjectSecurity, DACL_SECURITY_INFORMATION,
            },
            Storage::FileSystem::WRITE_DAC,
        };

        let temp = tempfile::tempdir()?;
        let leaf = temp.path().join("selected");
        fs::write(&leaf, b"isolated metadata fixture")?;
        // An OWNER RIGHTS ACE suppresses the owner's implicit READ_CONTROL.
        // The fixture stays owner-only and retains WRITE_DAC/DELETE for cleanup.
        let acl = fs::OpenOptions::new().access_mode(WRITE_DAC).open(&leaf)?;
        let deny = |mask: &str| -> Result<()> {
            let sddl: Vec<_> = format!("D:P(D;;{mask};;;OW)(A;;FA;;;OW)")
                .encode_utf16()
                .chain(Some(0))
                .collect();
            let mut descriptor = ptr::null_mut();
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            let applied = unsafe {
                SetKernelObjectSecurity(acl.as_raw_handle(), DACL_SECURITY_INFORMATION, descriptor)
            };
            let error = io::Error::last_os_error();
            unsafe { LocalFree(descriptor) };
            ensure!(applied != 0, "set isolated fixture DACL: {error}");
            Ok(())
        };
        let root = crate::SafeRoot::open(temp.path())?;
        let expected = root.identity()?;
        deny("0x1")?; // FILE_READ_DATA
        assert!(root.read_file("selected").is_err());
        assert_eq!(
            root.project_windows_installation_leaves(&expected, 1, |_| true)?,
            ["selected"]
        );
        let mut visited = 0;
        root.visit_windows_source_metadata(&expected, |entry| {
            assert_eq!(entry.relative_path, "selected");
            visited += 1;
            Ok(())
        })?;
        assert_eq!(visited, 1);
        root.visit_windows_source_file_metadata(
            &expected,
            ["selected", "missing"],
            |leaf, result| {
                assert_eq!(result?.is_some(), leaf == "selected");
                Ok(())
            },
        )?;

        deny("RC")?;
        root.visit_windows_metadata(&expected, |_| Ok(()))?;
        root.visit_windows_file_metadata(&expected, ["selected"], |_, result| {
            assert!(result?.is_some());
            Ok(())
        })?;
        for error in [
            root.visit_windows_source_metadata(&expected, |_| {
                panic!("unauthorized file was observed")
            })
            .unwrap_err(),
            root.visit_windows_source_file_metadata(&expected, ["selected"], |_, result| {
                result.map(|_| ())
            })
            .unwrap_err(),
        ] {
            assert_eq!(
                error
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::raw_os_error),
                Some(ERROR_ACCESS_DENIED as i32),
            );
        }
        Ok(())
    }

    #[test]
    fn rich_census_rejects_replacement_between_listing_and_open() -> Result<()> {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("a"), b"first")?;
        fs::write(temp.path().join("z"), b"enumerated")?;
        let root = crate::SafeRoot::open(temp.path())?;
        let mut seen = Vec::new();
        let error = root
            .visit_windows_source_metadata(&root.identity()?, |entry| {
                if entry.relative_path == "a" {
                    fs::rename(temp.path().join("z"), temp.path().join("moved"))?;
                    fs::write(temp.path().join("z"), b"replacement")?;
                }
                seen.push(entry.relative_path);
                Ok(())
            })
            .unwrap_err();
        assert_eq!(seen, ["a"]);
        assert!(format!("{error:#}").contains("native metadata entry was replaced"));
        Ok(())
    }

    #[test]
    fn deep_rich_census_counts_native_opens_and_matches_the_existing_walk() -> Result<()> {
        const DEPTH: usize = 24;
        const FILES_PER_DIRECTORY: usize = 3;
        let temp = tempfile::tempdir()?;
        let mut directory = temp.path().join("root");
        fs::create_dir(&directory)?;
        let root = Root::open(&directory)?;
        for _ in 0..DEPTH {
            directory.push("d");
            fs::create_dir(&directory)?;
            for i in 0..FILES_PER_DIRECTORY {
                fs::write(directory.join(format!("f{i}")), [10, 20])?;
            }
        }
        let identity = root.ancestors.last().unwrap().identity;
        let expected = RootIdentity {
            device: identity.volume,
            file_id: identity.id,
        };
        let count = DEPTH * (FILES_PER_DIRECTORY + 1);
        let old_listing = root.metadata_entries()?;
        RELATIVE_OPENS.set(0);
        ROOT_CHECKS.set(0);
        for entry in old_listing
            .iter()
            .filter(|entry| entry.kind == EntryKind::File)
        {
            assert_eq!(root.file_metadata(&entry.relative_path)?, entry.stamp);
        }
        let path_lookup_opens = RELATIVE_OPENS.get();
        assert_eq!(ROOT_CHECKS.get(), 2 * DEPTH * FILES_PER_DIRECTORY);
        RELATIVE_OPENS.set(0);
        ROOT_CHECKS.set(0);
        DISK_OPENS.set(0);
        let mut captured = BTreeMap::new();
        let before = root.visit_windows_metadata(&expected, CensusAccess::Tracking, |entry| {
            assert!(captured.insert(entry.relative_path, entry.native).is_none());
            Ok(())
        })?;
        let mut checked = 0;
        let after = root.visit_windows_metadata(&expected, CensusAccess::Source, |entry| {
            assert!(entry.native.same_state(&captured[&entry.relative_path]));
            checked += 1;
            Ok(())
        })?;
        assert!(before.same_state(&after));
        assert_eq!(checked, count);
        assert_eq!(ROOT_CHECKS.get(), 4);
        assert_eq!(DISK_OPENS.get(), 0);
        let census_opens = RELATIVE_OPENS.get();
        // Each pass: two root-chain checks, one fresh cursor per directory,
        // and two opens for each named entry (checked while the first is held).
        assert_eq!(
            census_opens,
            2 * (2 * (root.ancestors.len() - 1) + DEPTH + 1 + 2 * count)
        );
        assert!(census_opens < path_lookup_opens);
        eprintln!("{count} nodes: {census_opens} relative opens for two rich passes vs {path_lookup_opens} for per-file metadata lookups alone");
        assert_eq!(captured.len(), old_listing.len());
        for entry in old_listing {
            let rich = &captured[&entry.relative_path];
            assert_eq!(rich.stamp, entry.stamp);
            assert_eq!(rich.kind, entry.kind);
        }
        let wrong = RootIdentity {
            file_id: [expected.file_id[0], expected.file_id[1] ^ 1],
            ..expected
        };
        assert!(root
            .visit_windows_metadata(&wrong, CensusAccess::Source, |_| panic!(
                "unapproved root was visited"
            ))
            .is_err());
        Ok(())
    }
}
