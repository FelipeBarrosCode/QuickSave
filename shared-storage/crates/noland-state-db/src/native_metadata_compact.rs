// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

/// Incrementally validate and pack one app/instance/revision's metadata. This
/// does not touch the database and does not grant filesystem or commit authority.
#[derive(Debug)]
pub struct NativeMetadataStageBuilder {
    stage: NativeMetadataStage,
    root_indices: HashMap<String, usize>,
    hashes: RandomState,
    paths: UniqueRows,
    keys: UniqueRows,
}

/// Validated metadata with shared scope strings and a contiguous UTF-8 path
/// arena. Only the builder can add rows; sealing drops its validation indexes.
#[derive(Debug)]
pub struct NativeMetadataStage {
    pub(super) app: AppIdentity,
    pub(super) instance_id: String,
    pub(super) revision: String,
    pub(super) roots: Vec<StageRoot>,
    pub(super) rows: Vec<StageRow>,
    text: String,
    pub(super) charged_bytes: usize,
}

#[derive(Debug)]
pub(super) struct StageRoot {
    pub logical: String,
    pub state: String,
}

#[derive(Debug)]
pub(super) struct StageRow {
    start: u32,
    relative: u32,
    end: u32,
    pub root: u32,
    pub kind: FileType,
    pub stamp: NativeWindowsStamp,
    pub mtime_ns: i64,
}

// Most buckets contain one row. Always compare the original bytes, including
// on hash collisions; a hash alone is never a duplicate or path key.
#[derive(Debug, Default)]
struct UniqueRows {
    first: HashMap<u64, u32>,
    collisions: HashMap<u64, Vec<u32>>,
}

impl UniqueRows {
    fn contains(&self, hash: u64, equal: impl Fn(u32) -> bool) -> bool {
        self.first.get(&hash).copied().is_some_and(&equal)
            || self
                .collisions
                .get(&hash)
                .is_some_and(|rows| rows.iter().copied().any(equal))
    }

    fn insert(&mut self, hash: u64, row: u32) {
        use std::collections::hash_map::Entry;
        match self.first.entry(hash) {
            Entry::Vacant(slot) => {
                slot.insert(row);
            }
            Entry::Occupied(_) => self.collisions.entry(hash).or_default().push(row),
        }
    }
}

impl NativeMetadataStageBuilder {
    pub fn new(app: AppIdentity, instance_id: &str, revision: &str) -> Result<Self> {
        let charged_bytes = validate_app(&app)?;
        for scope in [instance_id, revision] {
            validate_import_string(scope)?;
            if scope.is_empty() {
                return Err(invalid("empty native metadata scope/path"));
            }
        }
        Ok(Self {
            stage: NativeMetadataStage {
                app,
                instance_id: instance_id.into(),
                revision: revision.into(),
                roots: Vec::new(),
                rows: Vec::new(),
                text: String::new(),
                charged_bytes,
            },
            root_indices: HashMap::new(),
            hashes: RandomState::new(),
            paths: UniqueRows::default(),
            keys: UniqueRows::default(),
        })
    }

    /// Copy only actual/relative path bytes into the arena. A rejected push
    /// leaves the accepted prefix unchanged; callers must propagate failures.
    pub fn push(
        &mut self,
        path: &str,
        logical_root: &str,
        relative: &str,
        kind: FileType,
        stamp: NativeWindowsStamp,
    ) -> Result<()> {
        let stage = &mut self.stage;
        if stage.rows.len() >= MAX_NATIVE_METADATA_ENTRIES {
            return Err(invalid("native metadata entry limit exceeded"));
        }
        for value in [path, logical_root, relative] {
            validate_import_string(value)?;
        }
        validate_import_paths(path, logical_root, relative)?;
        let mtime_ns = stamp.validate()?;
        let root = self
            .root_indices
            .get(logical_root)
            .copied()
            .unwrap_or(stage.roots.len());
        let new_state_root = (root == stage.roots.len()).then(|| {
            native_metadata_logical_root(&stage.instance_id, &stage.revision, logical_root)
        });
        let state_root = new_state_root
            .as_deref()
            .unwrap_or_else(|| stage.roots[root].state.as_str());
        // Charge the same expanded representation as the owned API, even
        // though those strings and derived projections are not copied per row.
        let charge = stage.app.app_id.as_str().len()
            + stage.instance_id.len()
            + stage.revision.len()
            + path.len()
            + logical_root.len()
            + relative.len()
            + state_root.len()
            + std::mem::size_of::<ValidatedEntry>();
        let charged_bytes = checked_retained_bytes(stage.charged_bytes, charge)?;
        let path_hash = self.hashes.hash_one(path);
        let key_hash = self.hashes.hash_one((root, relative));
        if self.paths.contains(path_hash, |row| {
            stage.path(&stage.rows[row as usize]) == path
        }) || self.keys.contains(key_hash, |row| {
            let row = &stage.rows[row as usize];
            row.root as usize == root && stage.relative(row) == relative
        }) {
            return Err(invalid("duplicate native metadata key/path"));
        }
        if let Some(state) = new_state_root {
            stage.roots.push(StageRoot {
                logical: logical_root.into(),
                state,
            });
            self.root_indices.insert(logical_root.into(), root);
        }
        // All offsets fit u32 by the byte/node ceilings checked above.
        let ordinal = stage.rows.len() as u32;
        let start = stage.text.len() as u32;
        stage.text.push_str(path);
        let relative_offset = stage.text.len() as u32;
        stage.text.push_str(relative);
        stage.rows.push(StageRow {
            start,
            relative: relative_offset,
            end: stage.text.len() as u32,
            root: root as u32,
            kind,
            stamp,
            mtime_ns,
        });
        stage.charged_bytes = charged_bytes;
        self.paths.insert(path_hash, ordinal);
        self.keys.insert(key_hash, ordinal);
        Ok(())
    }

    pub fn seal(self) -> NativeMetadataStage {
        self.stage
    }
}

#[cfg(test)]
mod tests {
    use super::UniqueRows;

    #[test]
    fn native_metadata_duplicate_lookup_checks_colliding_rows_exactly() {
        let mut index = UniqueRows::default();
        let strings = ["first", "second", "third"];
        for (ordinal, value) in strings.iter().enumerate() {
            assert!(!index.contains(42, |row| strings[row as usize] == *value));
            index.insert(42, ordinal as u32);
        }
        for value in strings {
            assert!(index.contains(42, |row| strings[row as usize] == value));
        }
        assert!(!index.contains(42, |row| strings[row as usize] == "other"));
    }
}

impl NativeMetadataStage {
    /// Logical payload size of the path arena (excludes spare capacity).
    pub fn path_text_bytes(&self) -> usize {
        self.text.len()
    }

    pub(super) fn path(&self, row: &StageRow) -> &str {
        &self.text[row.start as usize..row.relative as usize]
    }

    pub(super) fn relative(&self, row: &StageRow) -> &str {
        &self.text[row.relative as usize..row.end as usize]
    }
}
