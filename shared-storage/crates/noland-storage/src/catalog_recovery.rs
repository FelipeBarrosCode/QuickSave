// SPDX-License-Identifier: GPL-3.0-only
//! Read-only catalog projection when no authenticated catalog revision survives.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, Write};

use chrono::DateTime;
use noland_crypto::{derive_keys, MasterKey, NONCE_LEN};
use noland_pack::PackIndexEntry;
use noland_state_core::{
    bundle_dir, constants, pack_key, AppId, BundleManifest, CatalogApp, CatalogBundle,
    CatalogDocument, ManifestApp, Result, StateError, COMMITTED_MARKER,
};
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::commit::download_metadata;
use crate::deletion::{read_deletion, BundleDeletion};
use crate::{open_metadata_with_limit, RemoteEntry, RemoteKey, SharedStorageProvider};

const MAX_CANDIDATES: usize = 4_096;
const MAX_OBJECTS: usize = 100_000;
const MAX_PACK_OBJECTS: usize = 200_000;
const MAX_INVENTORY_KEY_BYTES: usize = 32 * 1024 * 1024;
const MAX_DOCUMENT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DOCUMENT_WIRE_BYTES: u64 = MAX_DOCUMENT_BYTES + 1024 * 1024;
const MAX_TOTAL_WIRE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_METADATA_ITEMS: usize = 4_000_000;
const MAX_RETAINED_APP_BYTES: usize = 16 * 1024 * 1024;

struct Budget {
    wire: u64,
    items: usize,
    app_metadata: AppMetadataBudget,
}

// Count the retained app metadata without making a second serialized copy.
struct AppMetadataBudget(usize);

impl Write for AppMetadataBudget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.checked_sub(bytes.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "catalog recovery app metadata budget exceeded",
            )
        })?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Budget {
    async fn read(
        &mut self,
        provider: &dyn SharedStorageProvider,
        key: &RemoteKey,
        limit: u64,
    ) -> Result<Vec<u8>> {
        let bytes = match download_metadata(provider, key, limit.min(self.wire)).await {
            Err(StateError::NotFound(_)) => return Err(StateError::IncompleteCommit),
            result => result?,
        };
        self.wire = self
            .wire
            .checked_sub(bytes.len() as u64)
            .ok_or_else(limit_error)?;
        Ok(bytes)
    }

    async fn document<T: DeserializeOwned>(
        &mut self,
        provider: &dyn SharedStorageProvider,
        key: &RemoteKey,
        manifest_key: &[u8; 32],
        aad: &[u8],
    ) -> Result<T> {
        let bytes = self.read(provider, key, MAX_DOCUMENT_WIRE_BYTES).await?;
        open_metadata_with_limit(manifest_key, aad, bytes, MAX_DOCUMENT_BYTES)
    }

    fn items(&mut self, count: usize) -> Result<()> {
        self.items = self.items.checked_sub(count).ok_or_else(limit_error)?;
        Ok(())
    }
}

fn limit_error() -> StateError {
    StateError::Integrity("catalog recovery evidence exceeds its inventory bounds".into())
}

fn integrity(message: &str) -> StateError {
    StateError::Integrity(message.into())
}

fn canonical_uuid(text: &str) -> Option<Uuid> {
    Uuid::parse_str(text)
        .ok()
        .filter(|id| id.to_string() == text)
}

// The provider returns a complete recursive inventory. Its own transport limits
// apply before this call returns; these tighter ceilings bound recovery work.
async fn inventory(
    provider: &dyn SharedStorageProvider,
    namespace: &str,
    max_objects: usize,
) -> Result<Vec<RemoteEntry>> {
    let entries = provider.list_prefix(&RemoteKey::new(namespace)).await?;
    if entries.len() > max_objects {
        return Err(limit_error());
    }
    let prefix = format!("{namespace}/");
    let mut remaining = MAX_INVENTORY_KEY_BYTES;
    let mut keys = HashSet::with_capacity(entries.len());
    for entry in &entries {
        let key = entry.key.as_str();
        remaining = remaining.checked_sub(key.len()).ok_or_else(limit_error)?;
        if !key.starts_with(&prefix)
            || key.split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || part.contains(['\\', '\0', '\n', '\r'])
            })
            || !keys.insert(key)
        {
            return Err(integrity("ambiguous catalog recovery inventory"));
        }
    }
    Ok(entries)
}

struct Candidate<'a> {
    dir: &'a str,
    bundle_id: Uuid,
    marker: &'a RemoteKey,
}

fn candidates(objects: &[RemoteEntry]) -> Result<Vec<Candidate<'_>>> {
    let mut candidates = Vec::new();
    for object in objects.iter().filter(|object| !object.is_prefix) {
        let Some((dir, COMMITTED_MARKER)) = object.key.as_str().rsplit_once('/') else {
            continue;
        };
        let mut parts = dir.split('/');
        let (Some("bundles"), Some(app), Some(id), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(integrity("noncanonical committed bundle path"));
        };
        let bundle_id =
            canonical_uuid(id).ok_or_else(|| integrity("noncanonical committed bundle ID"))?;
        if !app
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(integrity("noncanonical committed bundle app directory"));
        }
        if candidates.len() == MAX_CANDIDATES {
            return Err(limit_error());
        }
        candidates.push(Candidate {
            dir,
            bundle_id,
            marker: &object.key,
        });
    }
    candidates.sort_unstable_by_key(|entry| entry.dir);
    Ok(candidates)
}

async fn reject_non_bundle_history(provider: &dyn SharedStorageProvider) -> Result<()> {
    // Empty scaffold directories are normal; standalone objects, including
    // partial checkpoint/seal publications, cannot be projected as bundle history.
    for namespace in ["checkpoints", "instances"] {
        if inventory(provider, namespace, MAX_OBJECTS)
            .await?
            .iter()
            .any(|entry| !entry.is_prefix)
        {
            return Err(StateError::Invalid(
                "catalog recovery cannot reconstruct checkpoint or instance/seal history".into(),
            ));
        }
    }
    Ok(())
}

struct RecoveredBundle {
    app: ManifestApp,
    bundle: CatalogBundle,
}

type RequiredChunks = BTreeMap<String, u32>;

fn project_manifest(
    manifest: BundleManifest,
    budget: &mut Budget,
) -> Result<(RecoveredBundle, RequiredChunks)> {
    if manifest.schema_version != constants::MANIFEST_SCHEMA_VERSION
        || manifest.hash.algorithm != constants::HASH_ALGORITHM
        || manifest.learned_state_ref.is_some()
        || !(manifest.base.is_null()
            || manifest
                .base
                .as_object()
                .is_some_and(|base| base.is_empty()))
    {
        return Err(StateError::Invalid(
            "unsupported committed bundle scope for catalog recovery".into(),
        ));
    }
    budget.items(manifest.files.len())?;
    budget.items(manifest.app.aliases.len())?;
    serde_json::to_writer(&mut budget.app_metadata, &manifest.app)?;
    let mut chunks = BTreeMap::new();
    let mut logical_size = 0u64;
    for file in manifest.files {
        logical_size = logical_size
            .checked_add(file.size)
            .ok_or_else(|| integrity("committed bundle logical size overflow"))?;
        match file.file_type.as_str() {
            "directory" if file.size == 0 && file.chunks.is_empty() => continue,
            "symlink" if file.chunks.is_empty() && file.symlink_target.is_some() => continue,
            "file" => {}
            _ => {
                return Err(integrity(
                    "unsupported or incomplete committed file metadata",
                ))
            }
        }
        budget.items(file.chunks.len())?;
        let mut file_size = 0u64;
        for chunk in file.chunks {
            if chunk.size == 0
                || chunk.size > constants::FASTCDC_MAX
                || !canonical_hash(&chunk.hash)
            {
                return Err(integrity("invalid committed chunk reference"));
            }
            file_size = file_size
                .checked_add(chunk.size)
                .ok_or_else(|| integrity("committed file chunk size overflow"))?;
            let size = u32::try_from(chunk.size).map_err(|_| integrity("invalid chunk size"))?;
            if chunks
                .insert(chunk.hash, size)
                .is_some_and(|old| old != size)
            {
                return Err(integrity("inconsistent committed chunk lengths"));
            }
        }
        if file_size != file.size {
            return Err(integrity("committed file is missing chunk data"));
        }
    }
    let bundle = CatalogBundle {
        bundle_id: manifest.bundle_id,
        commit_id: manifest.commit_id,
        parent_bundle_id: manifest.parent_bundle_id,
        captured_at: manifest.source.captured_at,
        source_instance_id: manifest.source.instance_id,
        mode: manifest.mode,
        logical_size,
        // Manifest/index metadata cannot distinguish new transfer from reused data.
        // The legacy numeric catalog field has no unknown variant.
        stored_incremental_size: 0,
    };
    Ok((
        RecoveredBundle {
            app: manifest.app,
            bundle,
        },
        chunks,
    ))
}

fn canonical_hash(text: &str) -> bool {
    text.strip_prefix("blake3:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

async fn pack_inventory(provider: &dyn SharedStorageProvider) -> Result<BTreeMap<Uuid, u64>> {
    let mut packs = BTreeMap::new();
    for object in inventory(provider, "packs", MAX_PACK_OBJECTS).await? {
        if object.is_prefix {
            continue;
        }
        let key = object.key.as_str();
        let Some((id, text)) = key
            .rsplit('/')
            .next()
            .and_then(|leaf| leaf.strip_suffix(".pack"))
            .and_then(|text| canonical_uuid(text).map(|id| (id, text)))
        else {
            continue;
        };
        if key == pack_key(text) {
            packs.insert(id, object.size);
        }
    }
    Ok(packs)
}

fn verify_pack_index(
    mut index: Vec<PackIndexEntry>,
    mut required: RequiredChunks,
    packs: Option<&BTreeMap<Uuid, u64>>,
) -> Result<()> {
    // NLPK v1/v2 have a 24-byte pack header, three u32 record fields plus
    // the nonce, and a ciphertext length inclusive of the 16-byte AEAD tag.
    const PACK_HEADER_BYTES: u64 = 24;
    const RECORD_HEADER_BYTES: u64 = 12 + NONCE_LEN as u64;
    const AEAD_TAG_BYTES: u64 = 16;
    index.sort_unstable_by(|a, b| (&a.pack_id, a.offset).cmp(&(&b.pack_id, b.offset)));
    let mut seen = HashSet::with_capacity(index.len());
    let mut previous = None;
    for entry in &index {
        let id =
            canonical_uuid(&entry.pack_id).ok_or_else(|| integrity("invalid pack index ID"))?;
        let min_offset = previous
            .filter(|(pack, _)| *pack == id)
            .map_or(PACK_HEADER_BYTES, |(_, end)| end);
        let ciphertext_len = u64::from(entry.ciphertext_len);
        let end = entry
            .offset
            .checked_add(RECORD_HEADER_BYTES)
            .and_then(|offset| offset.checked_add(ciphertext_len))
            .ok_or_else(|| integrity("pack record range overflow"))?;
        if !canonical_hash(&entry.chunk_hash)
            || !seen.insert(entry.chunk_hash.as_str())
            || entry.plaintext_len == 0
            || u64::from(entry.plaintext_len) > constants::FASTCDC_MAX
            || !(AEAD_TAG_BYTES..=constants::FASTCDC_MAX + 1024).contains(&ciphertext_len)
            || entry.nonce.len() != NONCE_LEN
            || entry.offset < min_offset
            || end > constants::PACK_MAX
        {
            return Err(integrity("invalid authenticated pack index record"));
        }
        previous = Some((id, end));
        if let Some(size) = required.remove(&entry.chunk_hash) {
            if size != entry.plaintext_len {
                return Err(integrity(
                    "manifest chunk differs from authenticated pack index",
                ));
            }
            let remote_size = packs
                .and_then(|sizes| sizes.get(&id))
                .ok_or_else(|| integrity("required committed bundle pack is missing"))?;
            if !(end..=constants::PACK_MAX).contains(remote_size) {
                return Err(integrity(
                    "required pack record is outside its remote bounds",
                ));
            }
        }
    }
    if !required.is_empty() {
        return Err(integrity(
            "manifest chunk is missing from authenticated pack index",
        ));
    }
    Ok(())
}

async fn deletion_inventory(provider: &dyn SharedStorageProvider) -> Result<BTreeSet<Uuid>> {
    inventory(provider, "deletions/bundles", MAX_OBJECTS)
        .await?
        .iter()
        .filter(|entry| !entry.is_prefix)
        .map(|entry| {
            entry
                .key
                .as_str()
                .strip_prefix("deletions/bundles/")
                .and_then(|name| name.strip_suffix(".enc"))
                .and_then(canonical_uuid)
                .ok_or_else(|| integrity("noncanonical bundle deletion receipt path"))
        })
        .collect()
}

async fn listed_deletion(
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    id: Uuid,
) -> Result<BundleDeletion> {
    read_deletion(provider, master, id)
        .await?
        .ok_or_else(|| integrity("bundle deletion receipt disappeared during recovery"))
}

fn verify_deletion(deletion: &BundleDeletion, dir: &str, commit: Uuid) -> Result<()> {
    if bundle_dir(&deletion.app_id, deletion.bundle_id) != dir || deletion.commit_id != commit {
        return Err(integrity(
            "deletion receipt differs from committed bundle identity",
        ));
    }
    Ok(())
}

/// Builds a projection from explicit remote publication evidence, not local
/// tracking. `None` is absence of usable bundle markers, not proof of an empty
/// repository. The caller controls when catalog-history fallback is permitted.
pub(crate) async fn recover_from_committed_bundles(
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    published_bundle: Option<&BundleManifest>,
) -> Result<Option<CatalogDocument>> {
    let objects = inventory(provider, "bundles", MAX_OBJECTS).await?;
    let candidates = candidates(&objects)?;
    if candidates.is_empty() {
        return if published_bundle.is_some() {
            Err(StateError::IncompleteCommit)
        } else {
            Ok(None)
        };
    }
    reject_non_bundle_history(provider).await?;
    // A single inventory avoids an exact absence probe per bundle. A second
    // inventory below accounts for deletions published during verification.
    let initial_deletions = deletion_inventory(provider).await?;
    let exclude = published_bundle.map(|m| (&m.app.app_id, m.bundle_id, m.commit_id));
    let object_keys: HashSet<_> = objects
        .iter()
        .filter(|entry| !entry.is_prefix)
        .map(|entry| entry.key.as_str())
        .collect();
    let keys = derive_keys(master);
    let mut budget = Budget {
        wire: MAX_TOTAL_WIRE_BYTES,
        items: MAX_METADATA_ITEMS,
        app_metadata: AppMetadataBudget(MAX_RETAINED_APP_BYTES),
    };
    let mut packs = None;
    let mut recovered = BTreeMap::new();
    let mut deleted = BTreeMap::new();
    let mut excluded = None;
    let mut bundle_ids = HashSet::new();
    let mut commit_ids = HashSet::new();
    // Retain only projected records and one manifest or index at a time.
    for candidate in candidates {
        let Candidate {
            dir,
            bundle_id,
            marker,
        } = candidate;
        let marker = budget.read(provider, marker, 36).await?;
        let commit = std::str::from_utf8(&marker)
            .ok()
            .and_then(canonical_uuid)
            .ok_or_else(|| integrity("invalid exact bundle COMMITTED marker"))?;
        if !bundle_ids.insert(bundle_id) || !commit_ids.insert(commit) {
            return Err(integrity("duplicate committed bundle or publication ID"));
        }
        // A receipt precedes physical removal, so a deleted bundle may have
        // a marker but no remaining manifest/index/packs.
        if initial_deletions.contains(&bundle_id) {
            let receipt = listed_deletion(provider, master, bundle_id).await?;
            verify_deletion(&receipt, dir, commit)?;
            if exclude.is_some_and(|(app, id, _)| app == &receipt.app_id && id == bundle_id) {
                return Err(StateError::Conflict(
                    "bundle being registered was explicitly deleted".into(),
                ));
            }
            deleted.insert(bundle_id, receipt);
            continue;
        }
        let manifest: BundleManifest = budget
            .document(
                provider,
                &RemoteKey::new(format!("{dir}/manifest.enc")),
                &keys.manifest,
                b"manifest",
            )
            .await?;
        if manifest.bundle_id != bundle_id
            || manifest.commit_id != commit
            || bundle_dir(&manifest.app.app_id, manifest.bundle_id) != dir
        {
            return Err(integrity("committed bundle manifest identity mismatch"));
        }
        // storage_safe() is not reversible; exclude only the exact authenticated publication.
        if let Some((app, id, expected_commit)) = exclude {
            if id == bundle_id && app == &manifest.app.app_id {
                if expected_commit != commit {
                    return Err(integrity("bundle registration commit ID mismatch"));
                }
                excluded = Some((app, id, commit));
                continue;
            }
        }
        let (item, required) = project_manifest(manifest, &mut budget)?;
        let index_key = RemoteKey::new(format!("{dir}/index.enc"));
        if object_keys.contains(index_key.as_str()) || !required.is_empty() {
            let index: Vec<PackIndexEntry> = budget
                .document(provider, &index_key, &keys.manifest, b"pack-index")
                .await?;
            budget.items(index.len())?;
            if !required.is_empty() && packs.is_none() {
                packs = Some(pack_inventory(provider).await?);
            }
            verify_pack_index(index, required, packs.as_ref())?;
        }
        recovered.insert(bundle_id, item);
    }
    if published_bundle.is_some() && excluded.is_none() {
        return Err(StateError::IncompleteCommit);
    }
    // Take a fresh deletion inventory after manifest/index/pack reads; an
    // earlier absence (including an exact lookup) cannot mask a new receipt.
    let parents: BTreeSet<_> = recovered
        .values()
        .filter_map(|item| item.bundle.parent_bundle_id)
        .collect();
    for id in deletion_inventory(provider).await? {
        let excluded = excluded.filter(|(_, bundle, _)| *bundle == id);
        let item = recovered.get(&id);
        if item.is_none()
            && excluded.is_none()
            && (!parents.contains(&id) || deleted.contains_key(&id))
        {
            continue;
        }
        let receipt = listed_deletion(provider, master, id).await?;
        if let Some((app, _, commit)) = excluded {
            if &receipt.app_id == app && receipt.commit_id == commit {
                return Err(StateError::Conflict(
                    "bundle being registered was explicitly deleted".into(),
                ));
            }
            return Err(integrity(
                "deletion receipt differs from excluded bundle identity",
            ));
        }
        if let Some(item) = item {
            if receipt.app_id != item.app.app_id || receipt.commit_id != item.bundle.commit_id {
                return Err(integrity(
                    "deletion receipt differs from committed manifest identity",
                ));
            }
            recovered.remove(&id);
        }
        deleted.insert(id, receipt);
    }
    if recovered.is_empty() && deleted.is_empty() {
        return Ok(None);
    }
    build_catalog(recovered, &deleted).map(Some)
}

fn build_catalog(
    recovered: BTreeMap<Uuid, RecoveredBundle>,
    deleted: &BTreeMap<Uuid, BundleDeletion>,
) -> Result<CatalogDocument> {
    let mut by_app: BTreeMap<AppId, BTreeMap<Uuid, RecoveredBundle>> = BTreeMap::new();
    for (id, item) in &recovered {
        if let Some(parent) = item.bundle.parent_bundle_id {
            let parent_app = recovered
                .get(&parent)
                .map(|item| &item.app.app_id)
                .or_else(|| deleted.get(&parent).map(|receipt| &receipt.app_id));
            if parent_app != Some(&item.app.app_id) || *id == parent {
                return Err(integrity("unresolved committed bundle parent"));
            }
        }
    }
    for (id, item) in recovered {
        by_app
            .entry(item.app.app_id.clone())
            .or_default()
            .insert(id, item);
    }
    let mut catalog = CatalogDocument {
        schema_version: 1,
        catalog_commit_id: Uuid::nil(),
        created_at: DateTime::UNIX_EPOCH,
        heads: by_app.keys().cloned().collect(),
        apps: Vec::with_capacity(by_app.len()),
        // Normal bundle registration carries per-bundle source IDs, not sealed
        // instance records. Those cannot be synthesized from manifests.
        instances: Vec::new(),
    };
    for (app, history) in by_app {
        catalog.apps.push(project_app(app, history)?);
    }
    if let Some(latest) = catalog
        .apps
        .iter()
        .flat_map(|app| &app.bundles)
        .map(|bundle| bundle.captured_at)
        .max()
    {
        catalog.created_at = latest;
    }
    // Hash the deterministic projection with a fixed nil revision, then use a
    // separate namespace from randomly minted catalog publication IDs.
    let digest = crate::compact_json_hash(&catalog)?;
    let revision = blake3::derive_key(
        "QuickSave committed bundle catalog projection v1",
        digest.as_bytes(),
    );
    let mut uuid = [0; 16];
    uuid.copy_from_slice(&revision[..16]);
    catalog.catalog_commit_id = uuid::Builder::from_custom_bytes(uuid).into_uuid();
    Ok(catalog)
}

fn project_app(app_id: AppId, mut history: BTreeMap<Uuid, RecoveredBundle>) -> Result<CatalogApp> {
    let parents: BTreeSet<_> = history
        .values()
        .filter_map(|item| item.bundle.parent_bundle_id)
        .collect();
    let mut heads = history.keys().copied().filter(|id| !parents.contains(id));
    let head = heads
        .next()
        .ok_or_else(|| integrity("committed bundle history has no resolvable head"))?;
    if heads.next().is_some() {
        return Err(StateError::Conflict(
            "divergent committed bundle heads cannot be recovered".into(),
        ));
    }
    let mut ordered = Vec::with_capacity(history.len());
    let mut current = Some(head);
    while let Some(item) = current.and_then(|id| history.remove(&id)) {
        current = item.bundle.parent_bundle_id;
        ordered.push(item);
    }
    if !history.is_empty() {
        return Err(integrity(
            "committed bundle history is disconnected or cyclic",
        ));
    }
    let mut app = CatalogApp {
        app_id,
        display_name: String::new(),
        aliases: Vec::new(),
        desktop_entry_id: None,
        steam_app_id: None,
        launcher: None,
        canonical_executable: None,
        icon_path: None,
        latest_bundle_id: head,
        latest_complete_bundle_id: None,
        latest_personal_state_bundle_id: None,
        latest_complete_captured_at: None,
        latest_personal_state_captured_at: None,
        bundles: Vec::with_capacity(ordered.len()),
    };
    let mut aliases = BTreeSet::new();
    for item in ordered.into_iter().rev() {
        let data = item.app;
        app.display_name = data.display_name;
        aliases.extend(data.aliases);
        app.desktop_entry_id = data.desktop_entry_id.or(app.desktop_entry_id);
        app.steam_app_id = data.steam_app_id.or(app.steam_app_id);
        app.launcher = data.launcher.or(app.launcher);
        app.canonical_executable = data.canonical_executable.or(app.canonical_executable);
        app.icon_path = data.icon_path.or(app.icon_path);
        app.bundles.push(item.bundle);
    }
    app.aliases = aliases.into_iter().collect();
    app.refresh_bundle_heads();
    Ok(app)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Mutex;

    use async_trait::async_trait;
    use bytes::Bytes;
    use noland_state_core::{
        AppIdentity, BackupMode, ChunkRef, ManifestFile, ManifestSource, PersistenceClass,
        SemanticRole,
    };

    use super::*;
    use crate::{seal_metadata, Health, RemoteMeta};

    #[derive(Default)]
    struct Fixture {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        lookups: Mutex<Vec<String>>,
        during_read: Mutex<Option<(String, String, Vec<u8>)>>,
        reverse: bool,
    }

    impl Fixture {
        fn put(&self, key: impl Into<String>, bytes: impl Into<Vec<u8>>) {
            self.objects
                .lock()
                .unwrap()
                .insert(key.into(), bytes.into());
        }

        fn publish(&self, master: &MasterKey, manifest: &BundleManifest) -> String {
            let dir = bundle_dir(&manifest.app.app_id, manifest.bundle_id);
            self.put(
                format!("{dir}/manifest.enc"),
                seal_metadata(&derive_keys(master).manifest, b"manifest", manifest)
                    .unwrap()
                    .envelope,
            );
            self.put(format!("{dir}/COMMITTED"), manifest.commit_id.to_string());
            dir
        }

        fn put_index(&self, master: &MasterKey, dir: &str, entry: &PackIndexEntry) {
            self.put(
                format!("{dir}/index.enc"),
                seal_metadata(&derive_keys(master).manifest, b"pack-index", &[entry])
                    .unwrap()
                    .envelope,
            );
        }
    }

    #[async_trait]
    impl SharedStorageProvider for Fixture {
        async fn health_check(&self) -> Result<Health> {
            panic!("unexpected health check")
        }

        async fn ensure_root(&self) -> Result<()> {
            panic!("recovery cannot create objects")
        }

        async fn stat(&self, _: &RemoteKey) -> Result<Option<RemoteMeta>> {
            panic!("recovery cannot probe individual payloads")
        }

        async fn upload_immutable(&self, _: &Path, _: &RemoteKey) -> Result<RemoteMeta> {
            panic!("recovery cannot upload")
        }

        async fn put_small_versioned(&self, _: Bytes, _: &RemoteKey) -> Result<RemoteMeta> {
            panic!("recovery cannot publish")
        }

        async fn download(&self, _: &RemoteKey, _: &Path) -> Result<()> {
            panic!("recovery cannot download payloads")
        }

        async fn read_small(&self, key: &RemoteKey, limit: u64) -> Result<Vec<u8>> {
            let key = key.as_str();
            assert!(!key.starts_with("packs/"));
            self.lookups.lock().unwrap().push(format!("read:{key}"));
            let mut during = self.during_read.lock().unwrap();
            if during.as_ref().is_some_and(|(read, _, _)| read == key) {
                let (_, insert, bytes) = during.take().unwrap();
                self.put(insert, bytes);
            }
            let objects = self.objects.lock().unwrap();
            let bytes = objects.get(key).ok_or_else(crate::fetch::absent)?;
            if bytes.len() as u64 > limit {
                return Err(crate::fetch::limit_exceeded());
            }
            Ok(bytes.clone())
        }

        async fn list_prefix(&self, prefix: &RemoteKey) -> Result<Vec<RemoteEntry>> {
            self.lookups
                .lock()
                .unwrap()
                .push(format!("list:{}", prefix.as_str()));
            let prefix = format!("{}/", prefix.as_str());
            let mut entries: Vec<_> = self
                .objects
                .lock()
                .unwrap()
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
                .map(|(key, bytes)| RemoteEntry {
                    key: RemoteKey::new(key.clone()),
                    size: bytes.len() as u64,
                    is_prefix: false,
                })
                .collect();
            if self.reverse {
                entries.reverse();
            }
            Ok(entries)
        }
    }

    fn manifest(app: AppId, mode: BackupMode, seconds: i64) -> BundleManifest {
        BundleManifest::new(
            ManifestApp::from(&AppIdentity::new(app, "Fixture")),
            ManifestSource {
                instance_id: Uuid::new_v4(),
                image_id: "isolated fixture".into(),
                captured_at: DateTime::from_timestamp(seconds, 0).unwrap(),
            },
            mode,
        )
    }

    fn add_data(manifest: &mut BundleManifest) -> PackIndexEntry {
        let hash = format!("blake3:{}", blake3::hash(b"hello").to_hex());
        manifest.files.push(ManifestFile {
            logical_root: "home".into(),
            relative_path: "save".into(),
            source_path_hint: None,
            file_type: "file".into(),
            size: 5,
            file_hash: hash.clone(),
            chunks: vec![ChunkRef {
                hash: hash.clone(),
                size: 5,
            }],
            mode: None,
            mtime_ns: None,
            uid: None,
            gid: None,
            symlink_target: None,
            persistence_class: PersistenceClass::Unknown,
            semantic_role: SemanticRole::Unknown,
            association_confidence: 1.0,
            shared_app_ids: Vec::new(),
        });
        PackIndexEntry {
            chunk_hash: hash,
            pack_id: Uuid::new_v4().to_string(),
            offset: 24,
            ciphertext_len: 21,
            plaintext_len: 5,
            compression: noland_pack::PackCompression::None,
            nonce: vec![1; NONCE_LEN],
        }
    }

    fn deletion(master: &MasterKey, manifest: &BundleManifest) -> (String, Vec<u8>) {
        let bytes = seal_metadata(
            &derive_keys(master).catalog,
            b"bundle-deletion-v1",
            &BundleDeletion {
                app_id: manifest.app.app_id.clone(),
                bundle_id: manifest.bundle_id,
                commit_id: manifest.commit_id,
            },
        )
        .unwrap()
        .envelope;
        (
            format!("deletions/bundles/{}.enc", manifest.bundle_id),
            bytes,
        )
    }

    #[tokio::test]
    async fn deterministic_projection_preserves_lineage_and_uses_one_pack_inventory() {
        let mut fixture = Fixture::default();
        let key = MasterKey::generate();
        let app = AppId::desktop("game");
        let mut first = manifest(app.clone(), BackupMode::CompleteApplication, 2);
        let index = add_data(&mut first);
        let first_dir = fixture.publish(&key, &first);
        fixture.put_index(&key, &first_dir, &index);
        // The fallback consumes the listed size, not the contents of this object.
        fixture.put(pack_key(&index.pack_id), vec![0; 81]);
        let mut child = first.clone();
        child.bundle_id = Uuid::new_v4();
        child.commit_id = Uuid::new_v4();
        child.parent_bundle_id = Some(first.bundle_id);
        child.source.captured_at = DateTime::from_timestamp(1, 0).unwrap();
        child.mode = BackupMode::PersonalState;
        let child_dir = fixture.publish(&key, &child);
        fixture.put_index(&key, &child_dir, &index);
        let recovered = recover_from_committed_bundles(&fixture, &key, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.heads, [app]);
        let recovered_app = &recovered.apps[0];
        assert_eq!(recovered_app.latest_bundle_id, child.bundle_id);
        assert_eq!(
            recovered_app.latest_complete_bundle_id,
            Some(first.bundle_id)
        );
        assert_eq!(
            recovered_app.latest_personal_state_bundle_id,
            Some(child.bundle_id)
        );
        assert_eq!(
            recovered_app.bundles[1].parent_bundle_id,
            Some(first.bundle_id)
        );
        assert_eq!(
            recovered_app.bundles[1].source_instance_id,
            child.source.instance_id
        );
        assert_eq!(recovered_app.bundles[1].logical_size, 5);
        assert_eq!(recovered_app.bundles[1].stored_incremental_size, 0);
        assert_eq!(
            fixture
                .lookups
                .lock()
                .unwrap()
                .iter()
                .filter(|key| *key == "list:packs")
                .count(),
            1
        );
        fixture.reverse = true;
        let repeat = recover_from_committed_bundles(&fixture, &key, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&recovered).unwrap(),
            serde_json::to_vec(&repeat).unwrap()
        );
    }

    #[tokio::test]
    async fn metadata_without_marker_and_pack_only_objects_do_not_publish_history() {
        let fixture = Fixture::default();
        let key = MasterKey::generate();
        let item = manifest(AppId::desktop("game"), BackupMode::PersonalState, 0);
        let dir = fixture.publish(&key, &item);
        fixture
            .objects
            .lock()
            .unwrap()
            .remove(&format!("{dir}/COMMITTED"));
        fixture.put(
            pack_key(&Uuid::new_v4().to_string()),
            b"foreign pack".to_vec(),
        );
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .unwrap()
            .is_none());
        assert_eq!(*fixture.lookups.lock().unwrap(), ["list:bundles"]);
        fixture.put(format!("{dir}/COMMITTED"), format!("{}\n", item.commit_id));
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        fixture.put(format!("{dir}/COMMITTED"), Uuid::new_v4().to_string());
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        fixture.put(format!("{dir}/COMMITTED"), item.commit_id.to_string());
        fixture.put(format!("{dir}/manifest.enc"), b"tampered".to_vec());
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        fixture
            .objects
            .lock()
            .unwrap()
            .remove(&format!("{dir}/manifest.enc"));
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn rejects_missing_or_invalid_required_index_and_pack_objects() {
        let fixture = Fixture::default();
        let key = MasterKey::generate();
        let mut item = manifest(AppId::desktop("game"), BackupMode::CompleteApplication, 0);
        let mut index = add_data(&mut item);
        let dir = fixture.publish(&key, &item);
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        fixture.put(format!("{dir}/index.enc"), b"tampered".to_vec());
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        fixture.put_index(&key, &dir, &index);
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        fixture.put(pack_key(&index.pack_id), vec![0; 80]);
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        index.offset = u64::MAX;
        fixture.put_index(&key, &dir, &index);
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn excludes_only_the_exact_authenticated_publication() {
        let fixture = Fixture::default();
        let key = MasterKey::generate();
        let current = manifest(AppId::desktop("current"), BackupMode::PersonalState, 3);
        let existing = manifest(current.app.app_id.clone(), BackupMode::PersonalState, 1);
        let mut other_app = manifest(AppId::desktop("other"), BackupMode::PersonalState, 2);
        fixture.publish(&key, &current);
        fixture.publish(&key, &existing);
        fixture.publish(&key, &other_app);
        let recovered = recover_from_committed_bundles(&fixture, &key, Some(&current))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.apps.len(), 2);
        assert_eq!(recovered.apps[0].latest_bundle_id, existing.bundle_id);
        assert_eq!(recovered.apps[1].latest_bundle_id, other_app.bundle_id);

        let mut alias = current.clone();
        alias.app.app_id = AppId(current.app.app_id.storage_safe());
        assert!(recover_from_committed_bundles(&fixture, &key, Some(&alias))
            .await
            .is_err());
        let mut wrong_commit = current.clone();
        wrong_commit.commit_id = Uuid::new_v4();
        assert!(
            recover_from_committed_bundles(&fixture, &key, Some(&wrong_commit))
                .await
                .is_err()
        );
        other_app.bundle_id = current.bundle_id;
        fixture.publish(&key, &other_app);
        assert!(
            recover_from_committed_bundles(&fixture, &key, Some(&current))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn fresh_receipt_prevents_resurrection_and_preserves_a_deleted_parent_id() {
        let fixture = Fixture::default();
        let key = MasterKey::generate();
        let app = AppId::desktop("game");
        let root = manifest(app.clone(), BackupMode::PersonalState, 1);
        let mut child = manifest(app, BackupMode::PersonalState, 2);
        child.parent_bundle_id = Some(root.bundle_id);
        let dir = fixture.publish(&key, &root);
        fixture.publish(&key, &child);
        let (receipt, bytes) = deletion(&key, &root);
        *fixture.during_read.lock().unwrap() =
            Some((format!("{dir}/manifest.enc"), receipt.clone(), bytes));
        let catalog = recover_from_committed_bundles(&fixture, &key, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(catalog.apps[0].bundles.len(), 1);
        assert_eq!(
            catalog.apps[0].bundles[0].parent_bundle_id,
            Some(root.bundle_id)
        );
        // A durable receipt can outlive every object of the deleted bundle.
        fixture
            .objects
            .lock()
            .unwrap()
            .retain(|key, _| !key.starts_with(&dir));
        let repeat = recover_from_committed_bundles(&fixture, &key, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(catalog.catalog_commit_id, repeat.catalog_commit_id);
        fixture.put(receipt, b"forged receipt".to_vec());
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn refuses_unresolved_divergent_and_unsupported_history() {
        let fixture = Fixture::default();
        let key = MasterKey::generate();
        let app = AppId::desktop("game");
        let root = manifest(app.clone(), BackupMode::PersonalState, 1);
        let mut child = manifest(app, BackupMode::PersonalState, 2);
        child.parent_bundle_id = Some(root.bundle_id);
        fixture.publish(&key, &child);
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_err());
        fixture.publish(&key, &root);
        assert!(recover_from_committed_bundles(&fixture, &key, None)
            .await
            .is_ok());
        child.parent_bundle_id = None;
        fixture.publish(&key, &child);
        assert!(matches!(
            recover_from_committed_bundles(&fixture, &key, None).await,
            Err(StateError::Conflict(_))
        ));

        for key_name in [
            "checkpoints/instance/checkpoint/COMMITTED",
            "instances/instance/seals/seal/seal.enc",
        ] {
            let fixture = Fixture::default();
            fixture.publish(&key, &root);
            fixture.put(key_name, vec![0]);
            assert!(recover_from_committed_bundles(&fixture, &key, None)
                .await
                .is_err());
        }
    }
}
