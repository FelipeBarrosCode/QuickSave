// SPDX-License-Identifier: GPL-3.0-only
//! Frozen metadata is an observation only: never a content-reuse or saved receipt.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use noland_state_core::{AppId, AppIdentity, FileType, Result, StateError};
use rusqlite::{params, types::ValueRef, OptionalExtension};

use crate::StateDb;

#[path = "native_metadata_compact.rs"]
mod compact;
pub use compact::{NativeMetadataStage, NativeMetadataStageBuilder};

pub const MAX_NATIVE_METADATA_ENTRIES: usize = 250_000;
/// Sum of retained UTF-8 metadata and validated import projections.
pub const MAX_NATIVE_METADATA_PATH_BYTES: usize = 64 * 1024 * 1024;
const MAX_NATIVE_METADATA_APPS: usize = 4096;

pub(super) struct NativeImportTimings {
    pub compact_entries_staged: usize,
    pub compact_cross_checked_entries: usize,
    pub batch_validation: Duration,
    pub writer_acquire: Duration,
    pub stage: Duration,
    pub invalidation: Duration,
    pub upsert: Duration,
    pub authority: Duration,
    pub commit: Duration,
    pub transaction_hold: Duration,
}

/// Full Windows identity and timestamps; no Unix inode/device conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeWindowsStamp {
    pub volume: u64,
    pub file_id: [u64; 2],
    pub size: u64,
    pub modified_seconds: i64,
    pub modified_nanoseconds: u32,
    pub changed_seconds: i64,
    pub changed_nanoseconds: u32,
}

impl NativeWindowsStamp {
    fn validate(&self) -> Result<i64> {
        if self.modified_nanoseconds >= 1_000_000_000 || self.changed_nanoseconds >= 1_000_000_000 {
            return Err(invalid("timestamp nanoseconds out of range"));
        }
        i64::try_from(self.size).map_err(|_| invalid("size exceeds legacy index range"))?;
        let ns = i128::from(self.modified_seconds) * 1_000_000_000
            + i128::from(self.modified_nanoseconds);
        i64::try_from(ns).map_err(|_| invalid("mtime exceeds legacy index range"))
    }

    fn encode(self) -> [u8; 56] {
        let mut bytes = [0u8; 56];
        bytes[0..8].copy_from_slice(&self.volume.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.file_id[0].to_le_bytes());
        bytes[16..24].copy_from_slice(&self.file_id[1].to_le_bytes());
        bytes[24..32].copy_from_slice(&self.size.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.modified_seconds.to_le_bytes());
        bytes[40..44].copy_from_slice(&self.modified_nanoseconds.to_le_bytes());
        bytes[44..52].copy_from_slice(&self.changed_seconds.to_le_bytes());
        bytes[52..56].copy_from_slice(&self.changed_nanoseconds.to_le_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 56 {
            return Err(invalid("invalid native stamp width"));
        }
        let stamp = Self {
            volume: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            file_id: [
                u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
                u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            ],
            size: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
            modified_seconds: i64::from_le_bytes(bytes[32..40].try_into().unwrap()),
            modified_nanoseconds: u32::from_le_bytes(bytes[40..44].try_into().unwrap()),
            changed_seconds: i64::from_le_bytes(bytes[44..52].try_into().unwrap()),
            changed_nanoseconds: u32::from_le_bytes(bytes[52..56].try_into().unwrap()),
        };
        stamp.validate()?;
        Ok(stamp)
    }
}

#[derive(Debug, Clone)]
pub struct NativeMetadataEntry {
    pub app_id: String,
    /// Stable installation identity, not just the application identifier.
    pub instance_id: String,
    pub revision: String,
    /// Actual canonical Windows path supplied by the admitted scanner.
    pub path: String,
    pub logical_root: String,
    pub relative_path: String,
    pub file_type: FileType,
    pub stamp: NativeWindowsStamp,
}

/// One independently authenticated application inside a single checked import.
#[derive(Debug, Clone)]
pub struct NativeMetadataBatch {
    pub app: AppIdentity,
    pub entries: Vec<NativeMetadataEntry>,
}

/// Owned compatibility rows and sealed compact rows can share one transaction.
#[derive(Debug)]
pub enum NativeMetadataImportBatch {
    Owned(NativeMetadataBatch),
    Compact(NativeMetadataStage),
}

impl NativeMetadataImportBatch {
    fn app(&self) -> &AppIdentity {
        match self {
            Self::Owned(batch) => &batch.app,
            Self::Compact(stage) => &stage.app,
        }
    }

    pub fn entry_count(&self) -> usize {
        match self {
            Self::Owned(batch) => batch.entries.len(),
            Self::Compact(stage) => stage.rows.len(),
        }
    }

    /// Exact path/type/stamp observations for checking overlaps with rows the
    /// caller already committed and is therefore not sending to the writer.
    pub fn observations(&self) -> impl Iterator<Item = (&str, &'static str, NativeWindowsStamp)> {
        let (owned, compact) = match self {
            Self::Owned(batch) => (Some(batch), None),
            Self::Compact(stage) => (None, Some(stage)),
        };
        owned
            .into_iter()
            .flat_map(|batch| {
                batch
                    .entries
                    .iter()
                    .map(|entry| (entry.path.as_str(), entry.file_type.as_str(), entry.stamp))
            })
            .chain(compact.into_iter().flat_map(|stage| {
                stage
                    .rows
                    .iter()
                    .map(|row| (stage.path(row), row.kind.as_str(), row.stamp))
            }))
    }
}

struct ValidatedEntry {
    state_root: Arc<str>,
    stamp: [u8; 56],
    size: i64,
    mtime_ns: i64,
}

/// Use this key with existing `get_file_state`/`list_file_states` queries.
/// Length framing prevents delimiter collisions between installations and roots.
pub fn native_metadata_logical_root(
    instance_id: &str,
    revision: &str,
    logical_root: &str,
) -> String {
    format!(
        "native-windows-v1:{}:{}{}:{}{}:{}",
        instance_id.len(),
        instance_id,
        revision.len(),
        revision,
        logical_root.len(),
        logical_root
    )
}

fn invalid(message: &str) -> StateError {
    StateError::Invalid(message.into())
}
fn db_err(error: rusqlite::Error) -> StateError {
    StateError::Database(error.to_string())
}

// Validate borrowed strings before JSON serialization or lossy path conversion.
fn validate_app(app: &AppIdentity) -> Result<usize> {
    if app.aliases.len() > 1024
        || !app.identity_confidence.is_finite()
        || !(0.0..=1.0).contains(&app.identity_confidence)
    {
        return Err(invalid("invalid native app aliases/confidence"));
    }
    let mut total = 0usize;
    let mut add = |s: &str| -> Result<()> {
        if s.len() > 32_768 || s.contains('\0') {
            return Err(invalid("invalid native app string"));
        }
        total = total
            .checked_add(s.len())
            .ok_or_else(|| invalid("app byte overflow"))?;
        if total > 1024 * 1024 {
            return Err(invalid("native app byte limit exceeded"));
        }
        Ok(())
    };
    add(app.app_id.as_str())?;
    add(&app.display_name)?;
    if let Some(s) = &app.desktop_entry_id {
        add(s)?;
    }
    for s in &app.aliases {
        add(s)?;
    }
    for path in [&app.canonical_executable, &app.icon_path]
        .into_iter()
        .flatten()
    {
        add(path
            .to_str()
            .ok_or_else(|| invalid("native app path is not Unicode"))?)?;
    }
    Ok(total)
}

fn validate_import_string(value: &str) -> Result<()> {
    if value.len() > 32_768 || value.contains('\0') {
        return Err(invalid("invalid native metadata string"));
    }
    Ok(())
}

fn validate_import_paths(path: &str, logical_root: &str, relative: &str) -> Result<()> {
    if path.is_empty() || logical_root.is_empty() {
        return Err(invalid("empty native metadata scope/path"));
    }
    if relative.starts_with(['/', '\\'])
        || relative.contains(':')
        || relative.split(['/', '\\']).any(|p| p == ".." || p == ".")
    {
        return Err(invalid("invalid native relative path"));
    }
    Ok(())
}

fn checked_retained_bytes(current: usize, additional: usize) -> Result<usize> {
    let total = current
        .checked_add(additional)
        .ok_or_else(|| invalid("native metadata retained byte overflow"))?;
    if total > MAX_NATIVE_METADATA_PATH_BYTES {
        return Err(invalid("native metadata retained byte limit exceeded"));
    }
    Ok(total)
}

type PhysicalObservations<'a> = HashMap<&'a str, (&'static str, NativeWindowsStamp)>;

fn check_physical<'a>(
    physical: &mut PhysicalObservations<'a>,
    path: &'a str,
    kind: &'static str,
    stamp: NativeWindowsStamp,
) -> Result<()> {
    if physical
        .insert(path, (kind, stamp))
        .is_some_and(|prior| prior != (kind, stamp))
    {
        return Err(invalid("conflicting native observations for physical path"));
    }
    Ok(())
}

fn validate_entries_inner<'a>(
    app: &AppIdentity,
    entries: &'a [NativeMetadataEntry],
    total_entries: &mut usize,
    retained_bytes: &mut usize,
    physical: Option<&mut PhysicalObservations<'a>>,
) -> Result<Vec<ValidatedEntry>> {
    *retained_bytes = checked_retained_bytes(*retained_bytes, validate_app(app)?)?;
    let mut physical = physical;
    *total_entries = total_entries
        .checked_add(entries.len())
        .ok_or_else(|| invalid("native metadata entry count overflow"))?;
    if *total_entries > MAX_NATIVE_METADATA_ENTRIES {
        return Err(invalid("native metadata entry limit exceeded"));
    }
    let mut keys = HashSet::with_capacity(entries.len());
    let mut paths = HashSet::with_capacity(entries.len());
    let mut roots: HashMap<(&str, &str, &str), Arc<str>> = HashMap::new();
    let mut validated = Vec::with_capacity(entries.len());
    for e in entries {
        if e.app_id != app.app_id.as_str() {
            return Err(invalid("native metadata app mismatch"));
        }
        for s in [
            &e.app_id,
            &e.instance_id,
            &e.revision,
            &e.path,
            &e.logical_root,
            &e.relative_path,
        ] {
            validate_import_string(s)?;
            *retained_bytes = retained_bytes
                .checked_add(s.len())
                .ok_or_else(|| invalid("path byte overflow"))?;
        }
        if e.instance_id.is_empty() || e.revision.is_empty() {
            return Err(invalid("empty native metadata scope/path"));
        }
        validate_import_paths(&e.path, &e.logical_root, &e.relative_path)?;
        if !keys.insert((
            &e.instance_id,
            &e.revision,
            &e.logical_root,
            &e.relative_path,
        )) || !paths.insert(&e.path)
        {
            return Err(invalid("duplicate native metadata key/path"));
        }
        let mtime_ns = e.stamp.validate()?;
        let stamp = e.stamp.encode();
        if let Some(physical) = physical.as_deref_mut() {
            check_physical(physical, &e.path, e.file_type.as_str(), e.stamp)?;
        }
        let key = (
            e.instance_id.as_str(),
            e.revision.as_str(),
            e.logical_root.as_str(),
        );
        let state_root = roots
            .entry(key)
            .or_insert_with(|| Arc::<str>::from(native_metadata_logical_root(key.0, key.1, key.2)));
        *retained_bytes = checked_retained_bytes(
            *retained_bytes,
            state_root.len() + std::mem::size_of::<ValidatedEntry>(),
        )?;
        validated.push(ValidatedEntry {
            state_root: state_root.clone(),
            stamp,
            size: i64::try_from(e.stamp.size).map_err(|_| invalid("file size overflow"))?,
            mtime_ns,
        });
    }
    Ok(validated)
}

enum StagedBatch<'a> {
    Owned(&'a NativeMetadataBatch, Vec<ValidatedEntry>),
    Compact(&'a NativeMetadataStage),
}

impl StagedBatch<'_> {
    fn app(&self) -> &AppIdentity {
        match self {
            Self::Owned(batch, _) => &batch.app,
            Self::Compact(stage) => &stage.app,
        }
    }
}

fn validate_batches(
    batches: &[NativeMetadataImportBatch],
) -> Result<(Vec<StagedBatch<'_>>, usize)> {
    if batches.len() > MAX_NATIVE_METADATA_APPS {
        return Err(invalid("native metadata app batch limit exceeded"));
    }
    let mut apps = HashSet::with_capacity(batches.len());
    let mut total_entries = 0usize;
    let mut retained_bytes = 0usize;
    let mut physical = (batches
        .iter()
        .filter(|batch| batch.entry_count() != 0)
        .take(2)
        .count()
        > 1)
    .then(HashMap::new);
    let mut validated = Vec::with_capacity(batches.len());
    for batch in batches {
        if !apps.insert(batch.app().app_id.as_str()) {
            return Err(invalid("duplicate native metadata app batch"));
        }
        validated.push(match batch {
            NativeMetadataImportBatch::Owned(batch) => StagedBatch::Owned(
                batch,
                validate_entries_inner(
                    &batch.app,
                    &batch.entries,
                    &mut total_entries,
                    &mut retained_bytes,
                    physical.as_mut(),
                )?,
            ),
            NativeMetadataImportBatch::Compact(stage) => {
                total_entries += stage.rows.len();
                if total_entries > MAX_NATIVE_METADATA_ENTRIES {
                    return Err(invalid("native metadata entry limit exceeded"));
                }
                retained_bytes = checked_retained_bytes(retained_bytes, stage.charged_bytes)?;
                if let Some(physical) = &mut physical {
                    for (path, kind, stamp) in batch.observations() {
                        check_physical(physical, path, kind, stamp)?;
                    }
                }
                StagedBatch::Compact(stage)
            }
        });
    }
    Ok((
        validated,
        if physical.is_some() {
            validated_compact_count(batches)
        } else {
            0
        },
    ))
}

fn validated_compact_count(batches: &[NativeMetadataImportBatch]) -> usize {
    batches
        .iter()
        .map(|batch| match batch {
            NativeMetadataImportBatch::Owned(_) => 0,
            NativeMetadataImportBatch::Compact(stage) => stage.rows.len(),
        })
        .sum()
}

#[cfg(test)]
fn validate_entries(app: &AppIdentity, entries: &[NativeMetadataEntry]) -> Result<()> {
    let mut total_entries = 0;
    let mut retained_bytes = 0;
    validate_entries_inner(app, entries, &mut total_entries, &mut retained_bytes, None)?;
    Ok(())
}

fn matches_committed_revision(
    tx: &rusqlite::Transaction<'_>,
    batch: &StagedBatch<'_>,
) -> Result<bool> {
    let StagedBatch::Owned(batch, derived) = batch else {
        return Ok(false);
    };
    let Some(first) = batch.entries.first() else {
        return Ok(false);
    };
    if batch
        .entries
        .iter()
        .any(|entry| entry.instance_id != first.instance_id || entry.revision != first.revision)
    {
        return Ok(false);
    }

    let app = &batch.app;
    let aliases = serde_json::to_string(&app.aliases)?;
    let empty_root = native_metadata_logical_root(&first.instance_id, &first.revision, "");
    let prefix = empty_root.strip_suffix("0:").expect("empty root framing");
    // Match the fields an app upsert would set, without overwriting enriched
    // optional catalog fields or lowering existing identity confidence.
    // Preserve rows with broken links in the result so they cannot hide extras.
    let mut stmt = tx.prepare_cached(r#"
        SELECT n.logical_root,n.relative_path,n.stamp,p.canonical_path,p.file_type,p.size,p.mtime_ns,
               CASE WHEN pa.path_id IS NOT NULL THEN f.logical_root END
        FROM native_metadata_v1 n
        JOIN apps a ON a.app_id=n.app_id
        LEFT JOIN paths p ON p.path_id=n.path_id AND p.content_hash IS NULL
             AND p.inode IS NULL AND p.mount_id IS NULL
             AND p.mode IS NULL AND p.uid IS NULL AND p.gid IS NULL
        LEFT JOIN path_associations pa ON pa.path_id=p.path_id AND pa.app_id=n.app_id
        LEFT JOIN file_state_index f ON f.app_id=n.app_id AND f.relative_path=n.relative_path
             AND f.logical_root=?4 || length(CAST(n.logical_root AS BLOB)) || ':' || n.logical_root
             AND f.canonical_path=p.canonical_path AND f.file_type=p.file_type
             AND f.size=p.size AND f.mtime_ns=p.mtime_ns
             AND typeof(f.size)='integer' AND typeof(f.mtime_ns)='integer'
             AND f.trust_state='VERIFY_REQUIRED' AND f.content_hash IS NULL
             AND f.last_hashed_at_ms IS NULL AND f.inode IS NULL AND f.mount_id IS NULL
             AND f.mode IS NULL
        WHERE n.app_id=?1 AND n.instance_id=?2 AND n.revision=?3
          AND a.display_name=?5 AND a.aliases_json=?6
          AND a.identity_confidence BETWEEN ?7 AND 1.0
          AND (?8 IS NULL OR a.canonical_executable=?8)
          AND (?9 IS NULL OR a.desktop_entry_id=?9)
          AND (?10 IS NULL OR a.steam_app_id=?10)
          AND (?11 IS NULL OR a.launcher_kind=?11)
          AND (?12 IS NULL OR a.icon_path=?12)
        ORDER BY n.logical_root,n.relative_path
        "#).map_err(db_err)?;
    let mut rows = stmt
        .query(params![
            app.app_id.as_str(),
            first.instance_id,
            first.revision,
            prefix,
            app.display_name,
            aliases,
            app.identity_confidence,
            app.canonical_executable.as_deref().and_then(|p| p.to_str()),
            app.desktop_entry_id,
            app.steam_app_id.map(i64::from),
            app.launcher.map(|kind| kind.as_str()),
            app.icon_path.as_deref().and_then(|p| p.to_str()),
        ])
        .map_err(db_err)?;
    let mut expected: Vec<_> = batch.entries.iter().zip(derived).collect();
    expected.sort_unstable_by_key(|(entry, _)| (&entry.logical_root, &entry.relative_path));
    for (entry, derived) in expected {
        let Some(row) = rows.next().map_err(db_err)? else {
            return Ok(false);
        };
        if row.get_ref(0).map_err(db_err)? != ValueRef::Text(entry.logical_root.as_bytes())
            || row.get_ref(1).map_err(db_err)? != ValueRef::Text(entry.relative_path.as_bytes())
            || row.get_ref(2).map_err(db_err)? != ValueRef::Blob(&derived.stamp)
            || row.get_ref(3).map_err(db_err)? != ValueRef::Text(entry.path.as_bytes())
            || row.get_ref(4).map_err(db_err)?
                != ValueRef::Text(entry.file_type.as_str().as_bytes())
            || row.get_ref(5).map_err(db_err)? != ValueRef::Integer(derived.size)
            || row.get_ref(6).map_err(db_err)? != ValueRef::Integer(derived.mtime_ns)
            || row.get_ref(7).map_err(db_err)? != ValueRef::Text(derived.state_root.as_bytes())
        {
            return Ok(false);
        }
    }
    Ok(rows.next().map_err(db_err)?.is_none())
}

fn create_staging(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        r#"
        CREATE TEMP TABLE native_import_stage (
            app_id TEXT NOT NULL,
            instance_id TEXT NOT NULL,
            revision TEXT NOT NULL,
            logical_root TEXT NOT NULL,
            state_root TEXT NOT NULL,
            relative_path TEXT NOT NULL,
            canonical_path TEXT NOT NULL,
            file_type TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL,
            stamp BLOB NOT NULL CHECK(typeof(stamp)='blob' AND length(stamp)=56),
            PRIMARY KEY(app_id,instance_id,revision,logical_root,relative_path),
            UNIQUE(app_id,canonical_path)
        ) WITHOUT ROWID;
        CREATE TEMP TABLE native_import_identities(
            identity BLOB PRIMARY KEY CHECK(typeof(identity)='blob' AND length(identity)=24)
        ) WITHOUT ROWID;
        CREATE TEMP TABLE native_import_paths(
            path TEXT PRIMARY KEY
        ) WITHOUT ROWID;
        CREATE TEMP TABLE native_import_affected_apps(
            app_id TEXT PRIMARY KEY
        ) WITHOUT ROWID;
        "#,
    )
    .map_err(db_err)
}

fn stage_batches(tx: &rusqlite::Transaction<'_>, batches: &[StagedBatch<'_>]) -> Result<usize> {
    let mut stage = tx
        .prepare_cached(
            "INSERT INTO native_import_stage VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        )
        .map_err(db_err)?;
    let mut affected = tx
        .prepare_cached("INSERT OR IGNORE INTO native_import_affected_apps VALUES (?1)")
        .map_err(db_err)?;
    let mut count = 0usize;
    for batch in batches {
        match batch {
            StagedBatch::Owned(batch, derived) => {
                affected
                    .execute([batch.app.app_id.as_str()])
                    .map_err(db_err)?;
                for (entry, derived) in batch.entries.iter().zip(derived) {
                    stage
                        .execute(params![
                            entry.app_id,
                            entry.instance_id,
                            entry.revision,
                            entry.logical_root,
                            derived.state_root.as_ref(),
                            entry.relative_path,
                            entry.path,
                            entry.file_type.as_str(),
                            derived.size,
                            derived.mtime_ns,
                            &derived.stamp[..],
                        ])
                        .map_err(db_err)?;
                }
                count += derived.len();
            }
            StagedBatch::Compact(batch) => {
                let app = batch.app.app_id.as_str();
                affected.execute([app]).map_err(db_err)?;
                for row in &batch.rows {
                    let root = &batch.roots[row.root as usize];
                    let stamp = row.stamp.encode();
                    stage
                        .execute(params![
                            app,
                            batch.instance_id,
                            batch.revision,
                            root.logical,
                            root.state,
                            batch.relative(row),
                            batch.path(row),
                            row.kind.as_str(),
                            row.stamp.size as i64,
                            row.mtime_ns,
                            &stamp[..],
                        ])
                        .map_err(db_err)?;
                }
                count += batch.rows.len();
            }
        }
    }
    Ok(count)
}

/// Resolve all full-identity aliases before native history links can be replaced.
/// Current trust remains globally conservative, but already-invalid rows are not
/// rewritten. Every represented/imported app is bumped exactly once.
fn invalidate_native_aliases(tx: &rusqlite::Transaction<'_>, has_entries: bool) -> Result<()> {
    if has_entries {
        tx.execute_batch(
            r#"
            INSERT OR IGNORE INTO native_import_identities
                SELECT DISTINCT substr(stamp,1,24) FROM native_import_stage;
            INSERT OR IGNORE INTO native_import_paths
                SELECT canonical_path FROM native_import_stage;
            INSERT OR IGNORE INTO native_import_paths
                SELECT p.canonical_path FROM native_metadata_v1 n
                JOIN paths p ON p.path_id=n.path_id
                WHERE substr(n.stamp,1,24) IN (SELECT identity FROM native_import_identities)
                  AND typeof(n.stamp)='blob' AND length(n.stamp)=56;

            INSERT OR IGNORE INTO native_import_affected_apps
                SELECT DISTINCT app_id FROM path_associations;
            INSERT OR IGNORE INTO native_import_affected_apps
                SELECT DISTINCT app_id FROM file_state_index;

            UPDATE file_state_index
            SET trust_state='VERIFY_REQUIRED',content_hash=NULL,last_hashed_at_ms=NULL
            WHERE trust_state<>'VERIFY_REQUIRED' OR content_hash IS NOT NULL
               OR last_hashed_at_ms IS NOT NULL;
            UPDATE paths SET content_hash=NULL WHERE content_hash IS NOT NULL;

            -- Only positively identified Windows paths lose legacy Unix columns.
            UPDATE file_state_index SET inode=NULL,mount_id=NULL
            WHERE canonical_path IN (SELECT path FROM native_import_paths)
              AND (inode IS NOT NULL OR mount_id IS NOT NULL);
            UPDATE paths SET inode=NULL,mount_id=NULL
            WHERE canonical_path IN (SELECT path FROM native_import_paths)
              AND (inode IS NOT NULL OR mount_id IS NOT NULL);
            "#,
        )
        .map_err(db_err)?;
    }
    tx.execute_batch(
        r#"
        INSERT INTO capture_generations(app_id,generation)
            SELECT app_id,1 FROM native_import_affected_apps WHERE 1
            ON CONFLICT(app_id) DO UPDATE SET generation=generation+1;
        "#,
    )
    .map_err(db_err)?;
    Ok(())
}

fn upsert_staged(tx: &rusqlite::Transaction<'_>, now: chrono::DateTime<chrono::Utc>) -> Result<()> {
    tx.execute(
        r#"
        INSERT INTO paths(canonical_path,file_type,size,mtime_ns,last_scanned_at)
        SELECT DISTINCT canonical_path,file_type,size,mtime_ns,?1 FROM native_import_stage WHERE 1
        ON CONFLICT(canonical_path) DO UPDATE SET
            file_type=excluded.file_type,size=excluded.size,mtime_ns=excluded.mtime_ns,
            last_scanned_at=excluded.last_scanned_at,inode=NULL,mount_id=NULL,
            mode=NULL,uid=NULL,gid=NULL,content_hash=NULL
        "#,
        [now.timestamp()],
    )
    .map_err(db_err)?;
    tx.execute(
        r#"
        INSERT INTO path_associations(path_id,app_id,confidence,persistence_class,semantic_role,
                                      evidence_json,first_seen_at,last_seen_at)
        SELECT DISTINCT p.path_id,s.app_id,0.0,'UNKNOWN','UNKNOWN','[]',?1,?1
        FROM native_import_stage s JOIN paths p ON p.canonical_path=s.canonical_path WHERE 1
        ON CONFLICT(path_id,app_id) DO UPDATE SET last_seen_at=excluded.last_seen_at
        "#,
        [now.timestamp()],
    )
    .map_err(db_err)?;
    tx.execute(
        r#"
        INSERT INTO file_state_index(app_id,logical_root,relative_path,canonical_path,file_type,
                                     size,mtime_ns,trust_state,last_seen_at_ms)
        SELECT app_id,state_root,relative_path,canonical_path,file_type,size,mtime_ns,
               'VERIFY_REQUIRED',?1 FROM native_import_stage WHERE 1
        ON CONFLICT(app_id,logical_root,relative_path) DO UPDATE SET
            canonical_path=excluded.canonical_path,file_type=excluded.file_type,
            size=excluded.size,mtime_ns=excluded.mtime_ns,trust_state='VERIFY_REQUIRED',
            last_seen_at_ms=excluded.last_seen_at_ms,inode=NULL,mount_id=NULL,mode=NULL,
            content_hash=NULL,last_hashed_at_ms=NULL
        "#,
        [now.timestamp_millis()],
    )
    .map_err(db_err)?;
    tx.execute_batch(
        r#"
        INSERT INTO native_metadata_v1(app_id,instance_id,revision,logical_root,relative_path,path_id,stamp)
        SELECT s.app_id,s.instance_id,s.revision,s.logical_root,s.relative_path,p.path_id,s.stamp
        FROM native_import_stage s JOIN paths p ON p.canonical_path=s.canonical_path WHERE 1
        ON CONFLICT(app_id,instance_id,revision,logical_root,relative_path) DO UPDATE SET
            path_id=excluded.path_id,stamp=excluded.stamp;
        "#,
    )
    .map_err(db_err)?;
    Ok(())
}

fn drop_staging(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "DROP TABLE native_import_affected_apps;
         DROP TABLE native_import_paths;
         DROP TABLE native_import_identities;
         DROP TABLE native_import_stage;",
    )
    .map_err(db_err)
}

impl StateDb {
    /// One bounded transaction, including app upsert. No filesystem access or elevation.
    pub fn import_native_metadata(
        &self,
        app: &AppIdentity,
        entries: Vec<NativeMetadataEntry>,
    ) -> Result<()> {
        self.import_native_metadata_checked(app, entries, || Ok(()))
    }

    /// Compatibility wrapper over the checked multi-app transaction.
    pub fn import_native_metadata_checked<F>(
        &self,
        app: &AppIdentity,
        entries: Vec<NativeMetadataEntry>,
        validate_before_commit: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
    {
        self.import_native_metadata_batches_checked(
            vec![NativeMetadataBatch {
                app: app.clone(),
                entries,
            }],
            validate_before_commit,
        )
    }

    /// Import multiple independently scoped applications with one conservative
    /// global invalidation and one final authority callback. Validation finishes
    /// before the writer lock. Failure rolls back apps, staging, current trust,
    /// generations, paths, associations, states and native history atomically.
    pub fn import_native_metadata_batches_checked<F>(
        &self,
        batches: Vec<NativeMetadataBatch>,
        validate_before_commit: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
    {
        self.import_native_metadata_staged_checked(
            batches
                .into_iter()
                .map(NativeMetadataImportBatch::Owned)
                .collect(),
            validate_before_commit,
        )
    }

    /// Like `import_native_metadata_batches_checked`, but accepts prevalidated
    /// compact stages alongside owned batches. Compact stages require only
    /// aggregate bounds and (for multiple nonempty apps) cross-app path checks
    /// before acquiring the writer. The final callback is still mandatory.
    pub fn import_native_metadata_staged_checked<F>(
        &self,
        batches: Vec<NativeMetadataImportBatch>,
        validate_before_commit: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Result<()>,
    {
        self.write_native_metadata_staged_checked(batches, false, validate_before_commit)
            .map(|_| ())
    }

    /// Reuse exact committed source-index metadata for eligible owned batches;
    /// import the rest atomically. Each result is `true` if that input was not
    /// staged because its revision and links matched. This never validates file
    /// content. Any actual import still applies the usual invalidation, and the
    /// final authority callback is required even when every input matches.
    pub fn reconcile_native_metadata_staged_checked<F>(
        &self,
        batches: Vec<NativeMetadataImportBatch>,
        validate_before_commit: F,
    ) -> Result<Vec<bool>>
    where
        F: FnOnce() -> Result<()>,
    {
        self.write_native_metadata_staged_checked(batches, true, validate_before_commit)
    }

    fn write_native_metadata_staged_checked<F>(
        &self,
        batches: Vec<NativeMetadataImportBatch>,
        reconcile: bool,
        validate_before_commit: F,
    ) -> Result<Vec<bool>>
    where
        F: FnOnce() -> Result<()>,
    {
        let validation_started = Instant::now();
        let (mut validated, compact_cross_checked_entries) = validate_batches(&batches)?;
        let compact_entries_staged = validated_compact_count(&batches);
        let mut entry_count: usize = batches
            .iter()
            .map(NativeMetadataImportBatch::entry_count)
            .sum();
        let batch_validation = validation_started.elapsed();
        let writer_started = Instant::now();
        let mut conn = self.lock()?;
        let writer_acquire = writer_started.elapsed();
        let transaction_started = Instant::now();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let mut reused = Vec::new();
        if reconcile {
            reused.reserve_exact(validated.len());
            for (source, batch) in batches.iter().zip(&validated) {
                let matched = matches_committed_revision(&tx, batch)?;
                if matched {
                    entry_count -= source.entry_count();
                }
                reused.push(matched);
            }
            if reused.iter().all(|matched| *matched) {
                validate_before_commit()?;
                tx.commit().map_err(db_err)?;
                return Ok(reused);
            }
            let mut outcomes = reused.iter();
            validated.retain(|_| !outcomes.next().expect("one outcome per validated batch"));
        }
        create_staging(&tx)?;
        for batch in &validated {
            Self::upsert_app_on(&tx, batch.app())?;
        }
        let stage_started = Instant::now();
        let staged = stage_batches(&tx, &validated)?;
        let stage_elapsed = stage_started.elapsed();
        debug_assert_eq!(staged, entry_count);

        let invalidation_started = Instant::now();
        invalidate_native_aliases(&tx, entry_count != 0)?;
        let invalidation_elapsed = invalidation_started.elapsed();

        let upsert_started = Instant::now();
        upsert_staged(&tx, chrono::Utc::now())?;
        drop_staging(&tx)?;
        let upsert_elapsed = upsert_started.elapsed();

        let authority_started = Instant::now();
        validate_before_commit()?;
        let authority = authority_started.elapsed();
        let commit_started = Instant::now();
        tx.commit().map_err(db_err)?;
        self.record_native_import_metrics(
            entry_count,
            NativeImportTimings {
                compact_entries_staged,
                compact_cross_checked_entries,
                batch_validation,
                writer_acquire,
                stage: stage_elapsed,
                invalidation: invalidation_elapsed,
                upsert: upsert_elapsed,
                authority,
                commit: commit_started.elapsed(),
                transaction_hold: transaction_started.elapsed(),
            },
        );
        Ok(reused)
    }

    /// Return one linked native metadata node count per `(app, instance, revision)`
    /// scope, in input order and from one committed snapshot. Historical counts
    /// do not verify content, confer authority, or determine source-index reuse.
    pub fn native_metadata_history_counts(
        &self,
        scopes: &[(AppId, String, String)],
    ) -> Result<Vec<usize>> {
        if scopes.len() > MAX_NATIVE_METADATA_APPS {
            return Err(invalid("native metadata history scope limit exceeded"));
        }
        for (app_id, instance_id, revision) in scopes {
            for value in [app_id.as_str(), instance_id.as_str(), revision.as_str()] {
                validate_import_string(value)?;
            }
            if instance_id.is_empty() || revision.is_empty() {
                return Err(invalid("empty native metadata scope/path"));
            }
        }
        if scopes.is_empty() {
            return Ok(Vec::new());
        }

        let mut reader = self.browse_lock()?;
        let tx = reader
            .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
            .map_err(db_err)?;
        let mut counts = Vec::with_capacity(scopes.len());
        {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT COUNT(*) FROM native_metadata_v1 n
                     JOIN paths p ON p.path_id = n.path_id
                     JOIN path_associations pa ON pa.path_id = p.path_id AND pa.app_id = n.app_id
                     JOIN apps a ON a.app_id = n.app_id
                     WHERE n.app_id = ?1 AND n.instance_id = ?2 AND n.revision = ?3",
                )
                .map_err(db_err)?;
            for (app_id, instance_id, revision) in scopes {
                let count: i64 = stmt
                    .query_row(params![app_id.as_str(), instance_id, revision], |row| {
                        row.get(0)
                    })
                    .map_err(db_err)?;
                counts.push(
                    usize::try_from(count)
                        .map_err(|_| invalid("native metadata history count overflow"))?,
                );
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(counts)
    }

    /// Historical observation only. Full stamp equality alone never permits
    /// source-index reuse, and never validates file content.
    pub fn get_native_metadata_stamp(
        &self,
        app_id: &AppId,
        instance_id: &str,
        revision: &str,
        logical_root: &str,
        relative_path: &str,
    ) -> Result<Option<NativeWindowsStamp>> {
        let bytes: Option<Vec<u8>> = self.lock()?.query_row("SELECT CASE WHEN typeof(stamp)='blob' AND length(stamp)=56 THEN stamp ELSE NULL END FROM native_metadata_v1 WHERE app_id=?1 AND instance_id=?2 AND revision=?3 AND logical_root=?4 AND relative_path=?5", params![app_id.as_str(),instance_id,revision,logical_root,relative_path], |r| r.get(0)).optional().map_err(db_err)?;
        bytes.map(|b| NativeWindowsStamp::decode(&b)).transpose()
    }
}

#[cfg(test)]
#[path = "native_metadata_tests.rs"]
mod tests;
