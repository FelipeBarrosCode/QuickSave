// SPDX-License-Identifier: GPL-3.0-only
//! Approval censuses deliberately do not reuse capture metadata enumeration.
//! A negative answer needs directory topology, not payload readability, link
//! targets, file timestamps, or a claim that the application is stable.

use crate::{
    DirectoryIdentity, DirectoryIdentityInspectionFailure, DirectoryIdentityInspectionSide,
    DirectoryIdentityInspectionStage, MAX_PATH_BYTES, MAX_TREE_ENTRIES, MAX_TREE_PATH_BYTES,
};
use anyhow::{ensure, Context, Result};
use std::{collections::BTreeSet, path::PathBuf};

#[cfg(unix)]
type NativeRoot = crate::unix::Root;
#[cfg(windows)]
type NativeRoot = crate::windows::Root;

// Separate, explicit limits keep the recorded inventory and the native
// before/after child lists bounded even for file-heavy protected repositories.
// File names are counted for work limits but are never retained in this index.
const MAX_DIRECTORIES: usize = 131_072;
const MAX_DIRECTORY_PATH_BYTES: usize = 32 * 1024 * 1024;

/// Private native-location context, transferred to the public typed failure by
/// the approval boundary. No caller reconstructs it from formatted diagnostics.
#[derive(Debug)]
struct CensusLocation {
    relative_path: PathBuf,
}

impl std::fmt::Display for CensusLocation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "directory-identity native location {:?}",
            self.relative_path
        )
    }
}

impl std::error::Error for CensusLocation {}

pub(crate) fn with_census_location<T>(result: Result<T>, relative: &[u8]) -> Result<T> {
    if relative.is_empty() {
        return result;
    }
    #[cfg(unix)]
    let relative_path = {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(relative.to_vec()))
    };
    // The Windows visitor produces UTF-8 from validated native directory names.
    // An unavailable encoding must not be replaced with an invented lossy path.
    #[cfg(windows)]
    let relative_path = match std::str::from_utf8(relative) {
        Ok(relative) => PathBuf::from(relative),
        Err(_) => return result,
    };
    result.with_context(|| CensusLocation { relative_path })
}

pub(crate) fn failure_relative_path(error: &anyhow::Error) -> Option<PathBuf> {
    error
        .downcast_ref::<CensusLocation>()
        .map(|location| location.relative_path.clone())
}

#[derive(Default)]
pub(crate) struct CensusBudget {
    entries: usize,
    name_bytes: usize,
    directories: usize,
    directory_path_bytes: usize,
}

impl CensusBudget {
    pub(crate) fn entry(&mut self, prefix_bytes: usize, name_bytes: usize) -> Result<()> {
        let relative_bytes = prefix_bytes
            .checked_add(usize::from(prefix_bytes != 0))
            .and_then(|length| length.checked_add(name_bytes))
            .context("directory-identity name length overflow")?;
        self.entries = self
            .entries
            .checked_add(1)
            .context("directory-identity entry count overflow")?;
        self.name_bytes = self
            .name_bytes
            .checked_add(relative_bytes)
            .context("directory-identity name budget overflow")?;
        ensure!(
            self.entries <= MAX_TREE_ENTRIES && self.name_bytes <= MAX_TREE_PATH_BYTES,
            "directory-identity census exceeds bounded entry/name work limit"
        );
        Ok(())
    }

    pub(crate) fn directory(&mut self, relative_bytes: usize) -> Result<()> {
        ensure!(
            relative_bytes <= MAX_PATH_BYTES,
            "directory-identity relative path exceeds its bound"
        );
        self.directories = self
            .directories
            .checked_add(1)
            .context("directory-identity directory count overflow")?;
        self.directory_path_bytes = self
            .directory_path_bytes
            .checked_add(relative_bytes)
            .context("directory-identity path budget overflow")?;
        ensure!(
            self.directories < MAX_DIRECTORIES
                && self.directory_path_bytes <= MAX_DIRECTORY_PATH_BYTES,
            "directory-identity census exceeds bounded directory inventory limit"
        );
        Ok(())
    }
}

struct Observation {
    relative: Vec<u8>,
    identity: DirectoryIdentity,
}

struct Inventory {
    directories: Vec<Observation>,
}

impl Inventory {
    fn record(root: &NativeRoot) -> Result<Self> {
        Self::record_budgeted(root, |_| Ok(()))
    }

    fn record_budgeted(
        root: &NativeRoot,
        mut reserve: impl FnMut(usize) -> Result<()>,
    ) -> Result<Self> {
        let mut directories = Vec::new();
        root.visit_directory_identities(&mut |relative, identity| {
            ensure!(
                directories.len() < MAX_DIRECTORIES,
                "directory-identity census exceeds bounded directory inventory limit"
            );
            reserve(relative.len())?;
            directories.push(Observation {
                relative: relative.to_vec(),
                identity,
            });
            Ok(())
        })?;
        Ok(Self { directories })
    }

    fn verify(&self, root: &NativeRoot) -> Result<()> {
        let mut index = 0;
        root.visit_directory_identities(&mut |relative, identity| {
            let before = self.directories.get(index).with_context(|| {
                format!(
                    "directory added during identity approval at {:?}",
                    String::from_utf8_lossy(relative)
                )
            })?;
            ensure!(
                before.relative == relative && before.identity == identity,
                "directory namespace changed during identity approval: expected {:?}, observed {:?}",
                String::from_utf8_lossy(&before.relative),
                String::from_utf8_lossy(relative)
            );
            index += 1;
            Ok(())
        })?;
        if let Some(missing) = self.directories.get(index) {
            return with_census_location(
                Err(anyhow::anyhow!(
                    "directory removed during identity approval at {:?}",
                    String::from_utf8_lossy(&missing.relative)
                )),
                &missing.relative,
            );
        }
        Ok(())
    }
}

pub(crate) fn directory_identities(
    root: &NativeRoot,
    side: DirectoryIdentityInspectionSide,
) -> Result<BTreeSet<DirectoryIdentity>> {
    let inventory = DirectoryIdentityInspectionFailure::attach(
        Inventory::record(root),
        side,
        DirectoryIdentityInspectionStage::RecordDirectories,
    )?;
    // Verify against the existing inventory rather than allocating a second
    // tree. Native visitors retain each freshly identity-checked, non-delete-
    // shared directory handle and re-enumerate its children after descending.
    DirectoryIdentityInspectionFailure::attach(
        inventory.verify(root),
        side,
        DirectoryIdentityInspectionStage::VerifyDirectories,
    )?;
    Ok(inventory
        .directories
        .into_iter()
        .map(|directory| directory.identity)
        .collect())
}

#[cfg(windows)]
#[derive(Default)]
struct BatchBudget {
    directories: usize,
    path_bytes: usize,
}

#[cfg(windows)]
impl BatchBudget {
    fn reserve(&mut self, path_bytes: usize) -> Result<()> {
        let directories = self
            .directories
            .checked_add(1)
            .context("batch directory count overflow")?;
        let bytes = self
            .path_bytes
            .checked_add(path_bytes)
            .context("batch path byte count overflow")?;
        ensure!(
            directories <= MAX_DIRECTORIES && bytes <= MAX_DIRECTORY_PATH_BYTES,
            "approval batch exceeds shared directory inventory bound"
        );
        self.directories = directories;
        self.path_bytes = bytes;
        Ok(())
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
struct PairSide {
    pair_index: usize,
    side: DirectoryIdentityInspectionSide,
}

#[cfg(windows)]
impl PairSide {
    fn context<T>(self, result: Result<T>, stage: DirectoryIdentityInspectionStage) -> Result<T> {
        DirectoryIdentityInspectionFailure::attach(result, self.side, stage).map_err(|error| {
            error.context(crate::ApprovalGroupFailure {
                pair_index: Some(self.pair_index),
            })
        })
    }
}

#[cfg(windows)]
struct GroupRoot<'a> {
    root: &'a NativeRoot,
    first_use: PairSide,
    inventory: Option<(PairSide, Inventory)>,
    ids: Option<BTreeSet<DirectoryIdentity>>,
}

#[cfg(windows)]
impl GroupRoot<'_> {
    fn record(&mut self, budget: &mut BatchBudget, use_at: PairSide) -> Result<&Inventory> {
        if self.inventory.is_none() {
            let inventory = use_at.context(
                Inventory::record_budgeted(self.root, |bytes| {
                    budget
                        .reserve(bytes)
                        .context(crate::ApprovalGroupBudgetExceeded)
                }),
                DirectoryIdentityInspectionStage::RecordDirectories,
            )?;
            self.inventory = Some((use_at, inventory));
        }
        Ok(&self.inventory.as_ref().unwrap().1)
    }
}

#[cfg(windows)]
pub(crate) fn approval_batch(
    selected: &crate::SafeRoot,
    protected: &[&crate::SafeRoot],
) -> Result<Vec<bool>> {
    approval_batch_reconfirmed(selected, protected, || {})
}

#[cfg(windows)]
fn approval_batch_reconfirmed(
    selected: &crate::SafeRoot,
    protected: &[&crate::SafeRoot],
    before_reconfirmation: impl FnOnce(),
) -> Result<Vec<bool>> {
    let pairs: Vec<_> = protected.iter().map(|root| (selected, *root)).collect();
    approval_group_reconfirmed(&pairs, 65, before_reconfirmation).map_err(batch_failure)
}

#[cfg(windows)]
fn batch_failure(error: anyhow::Error) -> anyhow::Error {
    let protected_index = match error.downcast_ref::<DirectoryIdentityInspectionFailure>() {
        Some(failure) if failure.side == DirectoryIdentityInspectionSide::Protected => error
            .downcast_ref::<crate::ApprovalGroupFailure>()
            .and_then(|failure| failure.pair_index),
        _ => None,
    };
    error.context(crate::ApprovalBatchFailure { protected_index })
}

#[cfg(windows)]
pub(crate) fn approval_group(pairs: &[(&crate::SafeRoot, &crate::SafeRoot)]) -> Result<Vec<bool>> {
    approval_group_reconfirmed(pairs, 64, || {})
}

#[cfg(windows)]
fn approval_group_reconfirmed<'a>(
    pairs: &[(&'a crate::SafeRoot, &'a crate::SafeRoot)],
    max_roots: usize,
    before_reconfirmation: impl FnOnce(),
) -> Result<Vec<bool>> {
    use std::collections::HashMap;
    use DirectoryIdentityInspectionSide::{Protected, Selected};
    use DirectoryIdentityInspectionStage::*;

    // Only the exact same retained pin may share a census. Separate opens of
    // the same name or file ID can have different native ancestor chains.
    let mut unique = HashMap::new();
    let mut roots = Vec::new();
    let mut admit = |root: &'a NativeRoot, first_use| {
        let id = root as *const NativeRoot;
        if let Some(&index) = unique.get(&id) {
            return Ok(index);
        }
        if roots.len() == max_roots {
            return Err(anyhow::anyhow!("approval group exceeds native root bound")
                .context(crate::ApprovalGroupFailure { pair_index: None }));
        }
        let index = roots.len();
        unique.insert(id, index);
        roots.push(GroupRoot {
            root,
            first_use,
            inventory: None,
            ids: None,
        });
        Ok(index)
    };
    let indexed: Vec<_> = pairs
        .iter()
        .enumerate()
        .map(|(pair_index, (left, right))| {
            Ok((
                admit(
                    &left.inner,
                    PairSide {
                        pair_index,
                        side: Selected,
                    },
                )?,
                admit(
                    &right.inner,
                    PairSide {
                        pair_index,
                        side: Protected,
                    },
                )?,
            ))
        })
        .collect::<Result<_>>()?;

    let result = (|| {
        for root in &roots {
            root.first_use
                .context(root.root.check(), ValidatePinnedRoot)?;
        }
        let mut budget = BatchBudget::default();
        let mut answers = Vec::with_capacity(pairs.len());
        let mut compared = HashMap::new();
        for (pair_index, (left, right)) in indexed.into_iter().enumerate() {
            let answer = if let Some(&answer) = compared.get(&(left, right)) {
                answer
            } else if roots[left].root.ancestors_overlap(roots[right].root) {
                true
            } else {
                let selected = PairSide {
                    pair_index,
                    side: Selected,
                };
                let protected = PairSide {
                    pair_index,
                    side: Protected,
                };
                if roots[left].ids.is_none() {
                    let inventory = roots[left].record(&mut budget, selected)?;
                    roots[left].ids = Some(
                        inventory
                            .directories
                            .iter()
                            .map(|entry| entry.identity)
                            .collect(),
                    );
                }
                // Preserve the positive shortcut for a protected root already
                // observed inside the selected namespace. A recorded first
                // observation is the root and must later match the live census.
                let protected_id = match &roots[right].inventory {
                    Some((_, inventory)) => inventory.directories[0].identity,
                    None => protected.context(
                        roots[right].root.directory_identity(None),
                        RevalidateRootIdentity,
                    )?,
                };
                if roots[left].ids.as_ref().unwrap().contains(&protected_id) {
                    true
                } else {
                    roots[right].record(&mut budget, protected)?;
                    let selected_ids = roots[left].ids.as_ref().unwrap();
                    match &roots[right].ids {
                        Some(protected_ids) => !selected_ids.is_disjoint(protected_ids),
                        None => roots[right]
                            .inventory
                            .as_ref()
                            .unwrap()
                            .1
                            .directories
                            .iter()
                            .any(|entry| selected_ids.contains(&entry.identity)),
                    }
                }
            };
            compared.insert((left, right), answer);
            answers.push(answer);
        }
        // No result escapes until every recorded namespace is walked live again
        // after all the comparisons. Nothing from this group survives the call.
        before_reconfirmation();
        for root in &roots {
            if let Some((recorded_for, inventory)) = &root.inventory {
                recorded_for.context(inventory.verify(root.root), VerifyDirectories)?;
            }
        }
        Ok(answers)
    })();
    // Run every final pin check even when discovery/reconfirmation failed.
    let mut final_check = Ok(());
    for root in &roots {
        let check = root
            .first_use
            .context(root.root.check(), RevalidatePinnedRoot);
        if final_check.is_ok() {
            final_check = check;
        }
    }
    final_check?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn batch_reconfirms_selected_and_every_protected_inventory() -> Result<()> {
        for (changed, mutation) in
            (0..4).flat_map(|index| (0..3).map(move |mutation| (index, mutation)))
        {
            let temp = tempfile::tempdir()?;
            let mut roots = Vec::new();
            for index in 0..4 {
                let path = temp.path().join(format!("root{index}"));
                std::fs::create_dir(&path)?;
                std::fs::create_dir(path.join("child"))?;
                roots.push(crate::SafeRoot::open(&path)?);
            }
            let protected: Vec<_> = roots[1..].iter().collect();
            // Deterministic change after all recording, before reconfirmation.
            let error = approval_batch_reconfirmed(&roots[0], &protected, || {
                let path = temp.path().join(format!("root{changed}"));
                match mutation {
                    0 => std::fs::create_dir(path.join("added")).unwrap(),
                    1 => std::fs::remove_dir(path.join("child")).unwrap(),
                    _ => {
                        // Keep the old object alive outside the inspected roots,
                        // excluding file-ID recycling as a source of test luck.
                        std::fs::rename(path.join("child"), temp.path().join("old")).unwrap();
                        std::fs::create_dir(path.join("child")).unwrap();
                    }
                }
            })
            .unwrap_err()
            .context("caller context");
            let expected_index = if changed == 0 {
                None
            } else {
                Some(changed - 1)
            };
            assert_eq!(
                error
                    .downcast_ref::<crate::ApprovalBatchFailure>()
                    .unwrap()
                    .protected_index,
                expected_index
            );
            let inspection = error
                .downcast_ref::<DirectoryIdentityInspectionFailure>()
                .unwrap();
            assert_eq!(
                inspection.stage,
                DirectoryIdentityInspectionStage::VerifyDirectories
            );
            assert_eq!(
                inspection.side,
                if changed == 0 {
                    DirectoryIdentityInspectionSide::Selected
                } else {
                    DirectoryIdentityInspectionSide::Protected
                }
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn approval_group_reconfirms_mutations_in_each_distinct_namespace() -> Result<()> {
        use DirectoryIdentityInspectionSide::{Protected, Selected};
        for (changed, (expected_pair, expected_side)) in
            [(0, Selected), (0, Protected), (1, Protected)]
                .into_iter()
                .enumerate()
        {
            let temp = tempfile::tempdir()?;
            let mut roots = Vec::new();
            for index in 0..3 {
                let path = temp.path().join(format!("root{index}"));
                std::fs::create_dir(&path)?;
                std::fs::create_dir(path.join("child"))?;
                roots.push(crate::SafeRoot::open(&path)?);
            }
            let pairs = [
                (&roots[0], &roots[1]),
                (&roots[1], &roots[2]),
                (&roots[0], &roots[2]),
                (&roots[0], &roots[1]),
            ];
            let error = approval_group_reconfirmed(&pairs, 64, || {
                let path = temp.path().join(format!("root{changed}/child"));
                std::fs::rename(&path, temp.path().join("old")).unwrap();
                std::fs::create_dir(&path).unwrap();
            })
            .unwrap_err();
            assert_eq!(
                error
                    .downcast_ref::<crate::ApprovalGroupFailure>()
                    .unwrap()
                    .pair_index,
                Some(expected_pair)
            );
            let failure = error
                .downcast_ref::<DirectoryIdentityInspectionFailure>()
                .unwrap();
            assert_eq!(failure.side, expected_side);
            assert_eq!(
                failure.stage,
                DirectoryIdentityInspectionStage::VerifyDirectories
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn batch_context_retains_native_cause_and_original_protected_index() {
        let error = PairSide {
            pair_index: 7,
            side: DirectoryIdentityInspectionSide::Protected,
        }
        .context::<()>(
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
            DirectoryIdentityInspectionStage::RecordDirectories,
        )
        .map_err(batch_failure)
        .unwrap_err()
        .context("caller label");
        assert_eq!(
            error
                .downcast_ref::<crate::ApprovalBatchFailure>()
                .unwrap()
                .protected_index,
            Some(7)
        );
        assert_eq!(
            error
                .downcast_ref::<DirectoryIdentityInspectionFailure>()
                .unwrap()
                .side,
            DirectoryIdentityInspectionSide::Protected
        );
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(windows)]
    #[test]
    fn batch_shared_inventory_limits_fail_before_allocation() -> Result<()> {
        let mut budget = BatchBudget {
            directories: MAX_DIRECTORIES - 1,
            path_bytes: MAX_DIRECTORY_PATH_BYTES - 1,
        };
        budget.reserve(1)?;
        assert!(budget.reserve(0).is_err());
        assert_eq!(budget.directories, MAX_DIRECTORIES);
        let mut budget = BatchBudget {
            directories: 0,
            path_bytes: MAX_DIRECTORY_PATH_BYTES,
        };
        assert!(budget.reserve(1).is_err());
        assert_eq!(budget.directories, 0);
        let mut budget = BatchBudget {
            directories: 0,
            path_bytes: usize::MAX,
        };
        assert!(budget.reserve(1).is_err());
        Ok(())
    }

    #[test]
    fn typed_inspection_context_survives_caller_context_and_preserves_native_cause() {
        use DirectoryIdentityInspectionSide::{Protected, Selected};
        use DirectoryIdentityInspectionStage::*;
        for side in [Selected, Protected] {
            for stage in [
                ValidatePinnedRoot,
                RecordDirectories,
                VerifyDirectories,
                RevalidateRootIdentity,
                RevalidatePinnedRoot,
                UnsupportedPlatform,
            ] {
                let original: Result<()> =
                    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
                let error = DirectoryIdentityInspectionFailure::attach(original, side, stage)
                    .unwrap_err()
                    .context("caller-owned approval label");
                let failure = error
                    .downcast_ref::<DirectoryIdentityInspectionFailure>()
                    .expect("typed context must survive caller context");
                assert_eq!(failure.side, side);
                assert_eq!(failure.stage, stage);
                assert_eq!(failure.relative_path, None);
                assert_eq!(
                    error.downcast_ref::<std::io::Error>().unwrap().kind(),
                    std::io::ErrorKind::PermissionDenied
                );
            }
        }
    }

    #[test]
    fn census_location_is_typed_and_keeps_native_relative_path_encoding() {
        let mut relative = b"native/".to_vec();
        #[cfg(unix)]
        relative.push(0xff);
        #[cfg(windows)]
        relative.extend_from_slice("directory".as_bytes());
        let original: Result<()> = Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        let error = DirectoryIdentityInspectionFailure::attach(
            with_census_location(original, &relative),
            DirectoryIdentityInspectionSide::Protected,
            DirectoryIdentityInspectionStage::RecordDirectories,
        )
        .unwrap_err()
        .context("caller-owned approval label");
        let failure = error
            .downcast_ref::<DirectoryIdentityInspectionFailure>()
            .unwrap();
        assert_eq!(failure.side, DirectoryIdentityInspectionSide::Protected);
        assert_eq!(
            failure.stage,
            DirectoryIdentityInspectionStage::RecordDirectories
        );
        let path = failure.relative_path.as_ref().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(path.as_os_str().as_bytes(), relative);
        }
        #[cfg(windows)]
        assert_eq!(path, &PathBuf::from("native/directory"));
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn directory_inventory_limits_fail_before_an_unbounded_allocation() {
        let mut count = CensusBudget {
            entries: MAX_TREE_ENTRIES,
            ..CensusBudget::default()
        };
        assert!(count.entry(0, 1).is_err());
        let mut names = CensusBudget {
            name_bytes: MAX_TREE_PATH_BYTES,
            ..CensusBudget::default()
        };
        assert!(names.entry(0, 1).is_err());
        let mut directories = CensusBudget {
            directories: MAX_DIRECTORIES - 1,
            ..CensusBudget::default()
        };
        assert!(directories.directory(1).is_err());
        let mut paths = CensusBudget {
            directory_path_bytes: MAX_DIRECTORY_PATH_BYTES,
            ..CensusBudget::default()
        };
        assert!(paths.directory(1).is_err());
        assert!(CensusBudget::default()
            .directory(MAX_PATH_BYTES + 1)
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn directory_replacement_and_addition_fail_but_file_churn_does_not() -> Result<()> {
        use std::{fs, os::unix::fs::symlink};
        let base = fs::canonicalize(std::env::temp_dir())?;
        let preferred = base.join("opencode");
        let base = if preferred.is_dir() {
            fs::canonicalize(preferred)?
        } else {
            base
        };
        let temp = tempfile::Builder::new()
            .prefix("quicksave-directory-census-")
            .tempdir_in(base)?;
        let selected = temp.path().join("selected");
        fs::create_dir_all(selected.join("child"))?;
        fs::write(selected.join("payload"), b"before")?;
        let root = NativeRoot::open(&selected)?;
        let before = Inventory::record(&root)?;
        fs::rename(selected.join("payload"), selected.join("old-file"))?;
        fs::write(selected.join("payload"), b"new and longer")?;
        symlink("../../outside", selected.join("escaping-link"))?;
        before.verify(&root)?;
        fs::create_dir(selected.join("added"))?;
        assert!(before.verify(&root).is_err());
        fs::remove_dir(selected.join("added"))?;
        before.verify(&root)?;
        // Preserve the old inode outside the selected root. Paths/counts inside
        // the root stay identical, so only native identity detects replacement.
        fs::rename(selected.join("child"), temp.path().join("detached"))?;
        fs::create_dir(selected.join("child"))?;
        let replacement = DirectoryIdentityInspectionFailure::attach(
            before.verify(&root),
            DirectoryIdentityInspectionSide::Protected,
            DirectoryIdentityInspectionStage::VerifyDirectories,
        )
        .unwrap_err();
        let failure = replacement
            .downcast_ref::<DirectoryIdentityInspectionFailure>()
            .unwrap();
        assert_eq!(failure.side, DirectoryIdentityInspectionSide::Protected);
        assert_eq!(
            failure.stage,
            DirectoryIdentityInspectionStage::VerifyDirectories
        );
        assert_eq!(
            failure.relative_path.as_deref(),
            Some(std::path::Path::new("child"))
        );
        fs::remove_dir(selected.join("child"))?;
        let missing = DirectoryIdentityInspectionFailure::attach(
            before.verify(&root),
            DirectoryIdentityInspectionSide::Selected,
            DirectoryIdentityInspectionStage::VerifyDirectories,
        )
        .unwrap_err();
        let failure = missing
            .downcast_ref::<DirectoryIdentityInspectionFailure>()
            .unwrap();
        assert_eq!(failure.side, DirectoryIdentityInspectionSide::Selected);
        assert_eq!(
            failure.stage,
            DirectoryIdentityInspectionStage::VerifyDirectories
        );
        assert_eq!(
            failure.relative_path.as_deref(),
            Some(std::path::Path::new("child"))
        );
        Ok(())
    }
}
