// SPDX-License-Identifier: GPL-3.0-only
//! Native directory-identity approval, separate from payload/link capture.
//! Known symbolic links are ignored without reading reparse target data.
//! Junctions/unknown directory reparse tags fail: they are not disjointness.

use super::*;
use crate::overlap::{with_census_location, CensusBudget};

#[derive(PartialEq, Eq)]
struct Child {
    name: String,
    id: [u64; 2],
}

impl Root {
    pub(crate) fn visit_directory_identities(
        &self,
        visit: &mut impl FnMut(&[u8], DirectoryIdentity) -> Result<()>,
    ) -> Result<()> {
        #[cfg(test)]
        CENSUS_WALKS.set(CENSUS_WALKS.get() + 1);
        let mut relative = String::new();
        let result = (|| {
            let root_identity = census_identity(self.file())?;
            walk(
                self,
                &mut Vec::new(),
                root_identity,
                &mut relative,
                &mut CensusBudget::default(),
                &mut CensusBudget::default(),
                visit,
            )
        })();
        // Recheck the pinned absolute root even when discovery failed.
        self.check()?;
        with_census_location(result, relative.as_bytes())
    }
}

fn current_directory<'a>(root: &'a Root, parents: &'a [Directory]) -> &'a File {
    parents
        .last()
        .map(|directory| &directory.file)
        .unwrap_or_else(|| root.file())
}

fn walk(
    root: &Root,
    parents: &mut Vec<Directory>,
    own: Identity,
    relative: &mut String,
    discovery: &mut CensusBudget,
    confirmation: &mut CensusBudget,
    visit: &mut impl FnMut(&[u8], DirectoryIdentity) -> Result<()>,
) -> Result<()> {
    #[cfg(test)]
    record_avoided_parent_check(root, parents);
    #[cfg(test)]
    DIRECTORY_VISITS.set(DIRECTORY_VISITS.get() + 1);
    visit(
        relative.as_bytes(),
        DirectoryIdentity {
            device: own.volume,
            file_id: own.id,
        },
    )?;
    let children = directory_children(current_directory(root, parents), own, relative, discovery)
        .with_context(|| format!("enumerate directory {relative:?}"))?;
    for child in &children {
        ensure!(
            parents.len() < MAX_DEPTH,
            "directory-identity census exceeds depth limit at {relative:?}"
        );
        let length = relative.len();
        if length != 0 {
            relative.push('/');
        }
        relative.push_str(&child.name);
        #[cfg(test)]
        record_avoided_parent_check(root, parents);
        let (file, before_identity) =
            pin_child(current_directory(root, parents), child, own.volume)
                .with_context(|| format!("open read-only no-reparse directory {relative:?}"))?;
        ensure!(
            before_identity != root.ancestors.last().unwrap().identity
                && parents
                    .iter()
                    .all(|ancestor| ancestor.identity != before_identity),
            "directory alias cycle during identity approval at {relative:?}"
        );

        parents.push(Directory {
            file,
            identity: before_identity,
            name: Some(child.name.clone()),
        });
        walk(
            root,
            parents,
            before_identity,
            relative,
            discovery,
            confirmation,
            visit,
        )?;
        #[cfg(test)]
        record_avoided_parent_check(root, parents);
        parents.pop();
        relative.truncate(length);
    }
    #[cfg(test)]
    record_avoided_parent_check(root, parents);
    let after = directory_children(
        current_directory(root, parents),
        own,
        relative,
        confirmation,
    )
    .with_context(|| format!("recheck directory children {relative:?}"))?;
    ensure!(
        after == children,
        "directory children changed during identity approval at {relative:?}"
    );
    #[cfg(test)]
    record_avoided_parent_check(root, parents);
    Ok(())
}

// Root and DFS-parent handles exclude FILE_SHARE_DELETE and remain retained.
// Freshly reopen each child edge and each enumeration cursor once, validate its
// no-reparse full identity once, and retain child handles through recursion.
// Initial/final Root::check, both child enumerations, and record+verify censuses
// remain independent; this purpose-specific path does not alter capture APIs.
fn pin_child(parent: &File, child: &Child, volume: u64) -> Result<(File, Identity)> {
    #[cfg(test)]
    EDGE_OPENS.set(EDGE_OPENS.get() + 1);
    let (file, observed) = open_census_directory(parent, &child.name)?;
    ensure!(
        observed.volume == volume && observed.id == child.id,
        "directory enumeration/open identity changed"
    );
    Ok((file, observed))
}

fn open_census_directory(parent: &File, name: &str) -> Result<(File, Identity)> {
    let file = open_options(
        parent,
        name,
        Some(true),
        FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE | FILE_LIST_DIRECTORY | FILE_TRAVERSE,
        FILE_OPEN,
        ptr::null(),
        false,
        false,
    )?;
    let observed = census_identity(&file)?;
    Ok((file, observed))
}

fn census_identity(file: &File) -> Result<Identity> {
    #[cfg(test)]
    CENSUS_METADATA_SNAPSHOTS.set(CENSUS_METADATA_SNAPSHOTS.get() + 1);
    Ok(identity(&metadata(file, true)?))
}

#[cfg(test)]
fn record_avoided_parent_check(root: &Root, parents: &[Directory]) {
    // Former check_parents reopened every named absolute-root edge and every
    // retained DFS edge. Count exact eliminated fresh opens at the old sites.
    let reopened = root.ancestors.len().saturating_sub(1) + parents.len();
    AVOIDED_ANCESTRY_REOPENS.set(AVOIDED_ANCESTRY_REOPENS.get() + reopened);
}

#[cfg(test)]
thread_local! {
    static EDGE_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DIRECTORY_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CENSUS_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CENSUS_METADATA_SNAPSHOTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ENUMERATION_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static AVOIDED_ANCESTRY_REOPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn directory_children(
    directory: &File,
    expected: Identity,
    prefix: &str,
    budget: &mut CensusBudget,
) -> Result<Vec<Child>> {
    // Independent fresh cursor, opened relative to the retained directory with
    // no delete sharing. Never use an unanchored std::fs::read_dir path.
    #[cfg(test)]
    ENUMERATION_OPENS.set(ENUMERATION_OPENS.get() + 1);
    let (enumeration, observed) = open_census_directory(directory, "")?;
    ensure!(observed == expected, "directory stream identity changed");
    let mut children = Vec::new();
    let mut first = true;
    loop {
        let mut storage = [0u64; 8192];
        let mut io_status = IO_STATUS_BLOCK::default();
        let status = unsafe {
            NtQueryDirectoryFile(
                enumeration.as_raw_handle(),
                ptr::null_mut(),
                None,
                ptr::null(),
                &mut io_status,
                storage.as_mut_ptr().cast(),
                size_of_val(&storage) as u32,
                FileIdExtdDirectoryInformation,
                false,
                ptr::null(),
                first,
            )
        };
        first = false;
        if status == STATUS_NO_MORE_FILES {
            break;
        }
        nt_result(status)?;
        let valid = io_status.Information;
        ensure!(
            valid > 0 && valid <= size_of_val(&storage),
            "invalid native directory-identity byte count"
        );
        let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), valid) };
        parse_records(bytes, prefix, budget, &mut children)?;
    }
    children.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    ensure!(
        children.windows(2).all(|pair| pair[0].name != pair[1].name),
        "duplicate native directory name during identity approval"
    );
    Ok(children)
}

fn parse_records(
    bytes: &[u8],
    prefix: &str,
    budget: &mut CensusBudget,
    children: &mut Vec<Child>,
) -> Result<()> {
    let mut offset = 0usize;
    let header = offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
    loop {
        let header_end = offset
            .checked_add(header)
            .context("directory-identity native offset overflow")?;
        ensure!(
            header_end <= bytes.len(),
            "truncated native directory-identity header"
        );
        // Only copy fields inside the returned byte count. A short filename
        // need not include Rust's trailing struct padding or FileName[0].
        let mut record = MaybeUninit::<FILE_ID_EXTD_DIR_INFORMATION>::zeroed();
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr().add(offset),
                record.as_mut_ptr().cast::<u8>(),
                header,
            );
        }
        let record = unsafe { record.assume_init() };
        let length = record.FileNameLength as usize;
        ensure!(
            length > 0 && length.is_multiple_of(2) && length <= 510,
            "invalid native directory-identity name byte count"
        );
        let name_end = header_end
            .checked_add(length)
            .context("directory-identity native name overflow")?;
        ensure!(
            name_end <= bytes.len(),
            "native directory-identity name exceeds returned byte count"
        );
        let native_name = &bytes[header_end..name_end];
        let dot = native_name == [b'.', 0] || native_name == [b'.', 0, b'.', 0];
        if !dot {
            // Count ignored names as work, but never decode/store them or open a
            // payload handle. Invalid UTF-16 on a file is not an alias directory.
            budget.entry(prefix.len(), length)?;
            if record.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                if record.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                    ensure!(
                        record.ReparsePointTag == links::SYMLINK_TAG,
                        crate::UnsupportedWindowsReparse::DirectoryTag {
                            tag: record.ReparsePointTag,
                            prefix: prefix.to_owned(),
                        }
                    );
                } else {
                    ensure!(
                        record.FileAttributes & FILE_ATTRIBUTE_DEVICE == 0,
                        "unsupported native device directory under {prefix:?}"
                    );
                    let encoded: Vec<u16> = native_name
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect();
                    let name = String::from_utf16(&encoded)
                        .context("non-Unicode native directory name")?;
                    validate_windows_component(&name)?;
                    let id = id_parts(record.FileId.Identifier);
                    ensure!(
                        id != [0, 0],
                        "native directory-identity record lacks a full file ID"
                    );
                    budget
                        .directory(prefix.len() + usize::from(!prefix.is_empty()) + name.len())?;
                    children.push(Child { name, id });
                }
            }
        }
        if record.NextEntryOffset == 0 {
            break;
        }
        let next = record.NextEntryOffset as usize;
        let next_offset = offset
            .checked_add(next)
            .context("directory-identity native record offset overflow")?;
        ensure!(
            next >= header + length && next.is_multiple_of(8) && next_offset < bytes.len(),
            "invalid native directory-identity record offset"
        );
        offset = next_offset;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_census_uses_one_validated_snapshot_per_fresh_handle() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let selected_path = temp.path().join("selected");
        std::fs::create_dir(&selected_path)?;
        for index in 0..64 {
            std::fs::create_dir(selected_path.join(format!("d{index}")))?;
        }
        let selected = crate::SafeRoot::open(&selected_path)?;
        let mut protected = Vec::new();
        for index in 0..4 {
            let path = temp.path().join(format!("protected{index}"));
            std::fs::create_dir(&path)?;
            for child in 0..16 {
                std::fs::create_dir(path.join(format!("d{child}")))?;
            }
            protected.push(crate::SafeRoot::open(&path)?);
        }
        reset_work_counters();
        for excluded in &protected {
            assert!(!selected.overlaps_for_approval(excluded)?);
        }
        let walks = CENSUS_WALKS.get();
        let visits = DIRECTORY_VISITS.get();
        let edges = EDGE_OPENS.get();
        let enumerations = ENUMERATION_OPENS.get();
        let snapshots = CENSUS_METADATA_SNAPSHOTS.get();
        let avoided_ancestry = AVOIDED_ANCESTRY_REOPENS.get();
        assert_eq!((walks, visits, edges, enumerations), (16, 656, 640, 1312));
        assert_eq!(snapshots, walks + edges + enumerations);
        assert!(avoided_ancestry > visits);

        // Former code took one current-directory snapshot, five snapshots per
        // enumeration, and three per child edge. The retained-handle census uses
        // one root snapshot plus one per fresh child/enumeration handle.
        let former_snapshots = 11 * visits + 3 * edges;
        assert_eq!(former_snapshots, 9136);
        assert_eq!(snapshots, 1968);
        eprintln!(
            "isolated approval census: metadata snapshots former={former_snapshots} current={snapshots}; eliminated ancestry edge reopens={avoided_ancestry}; walks={walks} visits={visits}"
        );
        Ok(())
    }

    fn reset_work_counters() {
        EDGE_OPENS.set(0);
        ENUMERATION_OPENS.set(0);
        DIRECTORY_VISITS.set(0);
        CENSUS_WALKS.set(0);
        CENSUS_METADATA_SNAPSHOTS.set(0);
        AVOIDED_ANCESTRY_REOPENS.set(0);
    }

    #[test]
    fn approval_batch_reduces_complete_census_walks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut roots = Vec::new();
        for (index, count) in [64, 16, 16, 16, 16].into_iter().enumerate() {
            let path = temp.path().join(format!("root{index}"));
            std::fs::create_dir(&path)?;
            for child in 0..count {
                std::fs::create_dir(path.join(format!("d{child}")))?;
            }
            roots.push(crate::SafeRoot::open(&path)?);
        }
        let protected: Vec<_> = roots[1..].iter().collect();
        reset_work_counters();
        let before: Vec<_> = protected
            .iter()
            .map(|root| roots[0].overlaps_for_approval(root))
            .collect::<Result<_>>()?;
        let before_counts = (CENSUS_WALKS.get(), DIRECTORY_VISITS.get());
        reset_work_counters();
        let after = roots[0].overlaps_for_approval_batch(&protected)?;
        let after_counts = (CENSUS_WALKS.get(), DIRECTORY_VISITS.get());
        let after_work = (
            EDGE_OPENS.get(),
            ENUMERATION_OPENS.get(),
            CENSUS_METADATA_SNAPSHOTS.get(),
        );
        assert_eq!(before, vec![false; 4]);
        assert_eq!(after, before);
        assert_eq!(before_counts, (16, 656));
        assert_eq!(after_counts, (10, 266));
        assert_eq!(after_work, (256, 532, 798));
        eprintln!("isolated batch (complete census walks, directory visits): pairwise={before_counts:?} batch={after_counts:?}; batch child/enum/snapshot work={after_work:?}; all protected trees still recorded and verified; zero payload reads");
        // A fresh call must observe new topology, not reuse the previous proof.
        std::fs::create_dir(temp.path().join("root0/new"))?;
        reset_work_counters();
        assert_eq!(roots[0].overlaps_for_approval_batch(&protected)?, before);
        assert_eq!((CENSUS_WALKS.get(), DIRECTORY_VISITS.get()), (10, 268));
        assert_eq!(
            roots[0].overlaps_for_approval_batch(&[&roots[0], &roots[1]])?,
            vec![true, false]
        );
        assert!(roots[0].overlaps_for_approval_batch(&[])?.is_empty());
        let error = roots[0]
            .overlaps_for_approval_batch(&vec![&roots[1]; 65])
            .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<crate::ApprovalBatchFailure>()
                .unwrap()
                .protected_index,
            None
        );
        Ok(())
    }

    #[test]
    fn approval_group_counts_exact_pins_across_distinct_pairs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut roots = Vec::new();
        for index in 0..4 {
            let path = temp.path().join(format!("root{index}"));
            std::fs::create_dir(&path)?;
            for child in 0..index {
                std::fs::create_dir(path.join(format!("child{child}")))?;
            }
            roots.push(crate::SafeRoot::open(&path)?);
        }
        let pairs: Vec<_> = (0..roots.len())
            .flat_map(|right| (0..right).map(move |left| (left, right)))
            .map(|(left, right)| (&roots[left], &roots[right]))
            .chain([(&roots[0], &roots[1])])
            .collect();
        reset_work_counters();
        for &(left, right) in &pairs {
            assert!(!left.overlaps_for_approval(right)?);
        }
        assert_eq!((CENSUS_WALKS.get(), DIRECTORY_VISITS.get()), (28, 66));
        reset_work_counters();
        assert_eq!(
            crate::SafeRoot::overlaps_for_approval_group(&pairs)?,
            vec![false; pairs.len()]
        );
        assert_eq!((CENSUS_WALKS.get(), DIRECTORY_VISITS.get()), (8, 20));

        // Repeating a protected reference shares proof; separately opening
        // the same spelling yields another pin and another live verification.
        let reopened = crate::SafeRoot::open(&temp.path().join("root1"))?;
        reset_work_counters();
        assert_eq!(
            roots[0].overlaps_for_approval_batch(&[&roots[1], &roots[2], &roots[1], &reopened])?,
            vec![false; 4]
        );
        assert_eq!((CENSUS_WALKS.get(), DIRECTORY_VISITS.get()), (8, 16));
        assert!(
            crate::SafeRoot::overlaps_for_approval_group(&vec![(&roots[0], &roots[1]); 2017])
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn approval_group_bounds_distinct_pins_before_native_census() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let pins: Vec<_> = (0..65)
            .map(|_| crate::SafeRoot::open(temp.path()))
            .collect::<Result<_>>()?;
        let pairs: Vec<_> = pins[1..].iter().map(|pin| (&pins[0], pin)).collect();
        reset_work_counters();
        let error = crate::SafeRoot::overlaps_for_approval_group(&pairs).unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<crate::ApprovalGroupFailure>()
                .unwrap()
                .pair_index,
            None
        );
        assert_eq!(CENSUS_WALKS.get(), 0);
        assert_eq!(
            crate::SafeRoot::overlaps_for_approval_group(&pairs[..63])?,
            vec![true; 63]
        );
        assert_eq!(
            CENSUS_WALKS.get(),
            0,
            "native ancestor overlap needs no census"
        );
        Ok(())
    }

    #[test]
    fn census_first_handle_blocks_concurrent_rename_and_delete() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let child_path = temp.path().join("child");
        let moved_path = temp.path().join("moved");
        std::fs::create_dir(&child_path)?;
        let root = Root::open(temp.path())?;
        let mut checked = false;
        root.visit_directory_identities(&mut |relative, _| {
            if relative == b"child" {
                std::thread::scope(|scope| {
                    scope
                        .spawn(|| {
                            assert_eq!(
                                std::fs::rename(&child_path, &moved_path)
                                    .unwrap_err()
                                    .raw_os_error(),
                                Some(32)
                            );
                            assert_eq!(
                                std::fs::remove_dir(&child_path).unwrap_err().raw_os_error(),
                                Some(32)
                            );
                            assert_eq!(
                                std::fs::create_dir(&child_path).unwrap_err().kind(),
                                std::io::ErrorKind::AlreadyExists
                            );
                        })
                        .join()
                        .unwrap();
                });
                checked = true;
            }
            Ok(())
        })?;
        assert!(checked);
        // The failure above is a held-handle guarantee, not an ACL artifact.
        std::fs::rename(&child_path, &moved_path)?;
        std::fs::remove_dir(&moved_path)?;
        Ok(())
    }

    #[test]
    fn census_rejects_replacement_between_enumeration_and_first_open() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("child");
        std::fs::create_dir(&path)?;
        let root = Root::open(temp.path())?;
        let root_identity = census_identity(root.file())?;
        let children =
            directory_children(root.file(), root_identity, "", &mut CensusBudget::default())?;
        let volume = root_identity.volume;
        // Retain the old object under a different name so its ID cannot recycle.
        std::fs::rename(&path, temp.path().join("old"))?;
        std::fs::create_dir(&path)?;
        let error = pin_child(root.file(), &children[0], volume).unwrap_err();
        assert!(error
            .to_string()
            .contains("enumeration/open identity changed"));
        Ok(())
    }

    fn record(name: &[u16], attributes: u32, tag: u32, id: [u64; 2]) -> Vec<u8> {
        let header = offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileName);
        let mut bytes = vec![0u8; header + name.len() * 2];
        let length = offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileNameLength);
        bytes[length..length + 4].copy_from_slice(&((name.len() * 2) as u32).to_le_bytes());
        let flags = offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileAttributes);
        bytes[flags..flags + 4].copy_from_slice(&attributes.to_le_bytes());
        let reparse = offset_of!(FILE_ID_EXTD_DIR_INFORMATION, ReparsePointTag);
        bytes[reparse..reparse + 4].copy_from_slice(&tag.to_le_bytes());
        let file_id = offset_of!(FILE_ID_EXTD_DIR_INFORMATION, FileId);
        bytes[file_id..file_id + 8].copy_from_slice(&id[0].to_le_bytes());
        bytes[file_id + 8..file_id + 16].copy_from_slice(&id[1].to_le_bytes());
        for (pair, unit) in bytes[header..].chunks_exact_mut(2).zip(name) {
            pair.copy_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn directory_record_parser_preserves_both_id_halves_and_byte_bounds() -> Result<()> {
        let id = [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210];
        let bytes = record(&[b'd' as u16], FILE_ATTRIBUTE_DIRECTORY, 0, id);
        let mut children = Vec::new();
        parse_records(&bytes, "", &mut CensusBudget::default(), &mut children)?;
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].id, id);
        for end in 0..bytes.len() {
            assert!(parse_records(
                &bytes[..end],
                "",
                &mut CensusBudget::default(),
                &mut Vec::new()
            )
            .is_err());
        }
        let mut invalid_next = bytes.clone();
        invalid_next[..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(parse_records(
            &invalid_next,
            "",
            &mut CensusBudget::default(),
            &mut Vec::new()
        )
        .is_err());
        let missing_id = record(&[b'd' as u16], FILE_ATTRIBUTE_DIRECTORY, 0, [0, 0]);
        assert!(parse_records(
            &missing_id,
            "",
            &mut CensusBudget::default(),
            &mut Vec::new()
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn files_and_known_links_are_skipped_but_junctions_never_mean_disjoint() -> Result<()> {
        let mut children = Vec::new();
        // Unpaired surrogate payload filename: this purpose must not need it.
        let file = record(&[0xd800], FILE_ATTRIBUTE_REPARSE_POINT, 0xdead_beef, [0, 0]);
        parse_records(&file, "", &mut CensusBudget::default(), &mut children)?;
        let symlink = record(
            &[b'l' as u16],
            FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
            links::SYMLINK_TAG,
            [1, 2],
        );
        parse_records(&symlink, "", &mut CensusBudget::default(), &mut children)?;
        assert!(children.is_empty());
        let junction = record(
            &[b'j' as u16],
            FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
            0xa000_0003,
            [1, 2],
        );
        assert!(parse_records(&junction, "", &mut CensusBudget::default(), &mut children).is_err());
        Ok(())
    }
}
