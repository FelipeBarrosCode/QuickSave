// SPDX-License-Identifier: GPL-3.0-only
//! Unix v4 production adapter. Retention oracle: No Land
//! 6054cdf4d6223488f19a9a07ad10557b0b102b9f docker_upload/filesystem.rs
//! capture_files and docker_upload.rs verify_reused_packs. No upstream edits.
use super::*;
use noland_storage::retry_storage as rs;
use std::io::Write;
use std::sync::Mutex;
mod bridge;
mod codec;
mod diagnostics;
mod files;
mod pipeline;
mod reconcile_remote;
mod recovery;
mod upload;
use files::{Held, SharedOwner};
use pipeline::consume;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(super) fn fixture_authority(
    path: &Path,
    operation: Uuid,
) -> Arc<dyn crate::native_retry::NativeRetryAuthority> {
    tests::TestAuthority::new(path, operation)
}

fn bad(message: &str) -> StateError {
    StateError::Integrity(format!("Unix retry storage: {message}"))
}
fn digest(bytes: &[u8]) -> rs::Digest {
    *blake3::hash(bytes).as_bytes()
}
// Same compact JSON bytes as the durable v4 receipts. Stream large entry
// arrays instead of allocating a second serialized index under the owner lock.
fn json_digest(value: &impl serde::Serialize) -> Result<rs::Digest> {
    let mut hash = blake3::Hasher::new();
    let mut writer = std::io::BufWriter::new(&mut hash);
    serde_json::to_writer(&mut writer, value)?;
    writer.flush()?;
    drop(writer);
    Ok(*hash.finalize().as_bytes())
}
fn file_id(operation: Uuid, index: usize) -> Uuid {
    let mut h = blake3::Hasher::new();
    h.update(b"QuickSave Unix retry file v4\0");
    h.update(operation.as_bytes());
    h.update(&(index as u64).to_le_bytes());
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&h.finalize().as_bytes()[..16]);
    Uuid::from_bytes(bytes)
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Uploaded {
    plan: Uuid,
    pack: BuiltPack,
    receipt: rs::Digest,
}
#[path = "retry/capture_work.rs"]
mod capture_work;
#[path = "retry/completed_encoding.rs"]
mod completed_encoding;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    #[serde(default)]
    restart_only: bool,
    header: rs::Header,
    root: files::ObjectId,
    journal: Uuid,
    metadata: Uuid,
    tip: Option<rs::JournalTip>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    journal_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_frame: Option<files::FrameIntent>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    releases: BTreeMap<Uuid, files::ReleaseIntent>,
    inventory: BTreeMap<Uuid, files::Artifact>,
    tails: BTreeMap<usize, (u64, u64)>,
    #[serde(with = "completed_encoding")]
    completed: BTreeMap<usize, Vec<u8>>,
    uploads: Vec<Uploaded>,
    sealed: BTreeMap<Uuid, BuiltPack>,
    /// Conservative pre-transfer reservation, persisted before network I/O.
    remote_reserved: u64,
}
struct Authority {
    owner: SharedOwner,
    parent: BTreeMap<String, rs::PackReference>,
}
impl rs::BackingAuthority for Authority {
    fn verify(&self, header: &rs::Header, reference: &rs::ChunkReference) -> Result<()> {
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        o.check_progress()?;
        if &o.checkpoint.header != header {
            return Err(bad("authority/header mismatch"));
        }
        match &reference.backing {
            rs::Backing::ParentPack { parent, pack } => {
                files::remote_allocation(&header.limits, pack.ciphertext.bytes)?;
                if header.parent.as_ref() != Some(parent)
                    || self.parent.get(&reference.chunk_hash) != Some(pack)
                {
                    return Err(bad("parent entry is not in the frozen authenticated index"));
                }
            }
            rs::Backing::LocalSlice { local } => {
                let artifact = o
                    .checkpoint
                    .inventory
                    .get(&local.artifact)
                    .ok_or_else(|| bad("unowned local slice"))?;
                if artifact.kind != 1 {
                    return Err(bad("local artifact kind mismatch"));
                }
                let mut held = Held::open(o.root.clone(), artifact)?;
                if held.proof()? != local.native_proof || held.len()? != local.object_bytes {
                    return Err(bad("local seal mismatch"));
                }
                let cached = o.checkpoint.restart_only
                    && o.verified_local.get(&local.artifact)
                        == Some(&(local.native_proof, local.seal));
                if !cached && held.hash()? != local.seal {
                    return Err(bad("local seal mismatch"));
                }
                if o.checkpoint.restart_only {
                    // Cache only an actual readback under an unchanged native
                    // identity/ctime/mtime/length proof. Mutation fails above.
                    o.verified_local
                        .insert(local.artifact, (local.native_proof, local.seal));
                } else {
                    held.sync()?;
                }
            }
            rs::Backing::UploadedPack {
                operation,
                pack_plan,
                upload_receipt,
                pack,
            } => {
                files::remote_allocation(&header.limits, pack.ciphertext.bytes)?;
                if *operation != header.operation
                    || !o.checkpoint.uploads.iter().any(|u| {
                        u.plan == *pack_plan
                            && u.receipt == *upload_receipt
                            && u.pack.pack_id == pack.entry.pack_id
                            && u.pack.bytes == pack.ciphertext.bytes
                            && checksum(&u.pack.checksum).ok() == pack.ciphertext.blake3
                            && u.pack
                                .entries
                                .iter()
                                .any(|e| rs::ExactEntry::from(e.clone()) == pack.entry)
                    })
                {
                    return Err(bad("upload lacks exact durable native receipt"));
                }
            }
        }
        Ok(())
    }
}
fn checksum(text: &str) -> Result<rs::Digest> {
    let bytes = hex::decode(
        text.strip_prefix("blake3:")
            .ok_or_else(|| bad("invalid ciphertext checksum"))?,
    )
    .map_err(|_| bad("invalid checksum encoding"))?;
    bytes.try_into().map_err(|_| bad("invalid checksum size"))
}

async fn parent_references(
    agent: &StateAgent,
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    prepared: &PreparedBackup,
    operation: Uuid,
    repository: rs::Digest,
    max_entries: u64,
) -> Result<(
    Option<rs::ParentBinding>,
    BTreeMap<String, rs::PackReference>,
)> {
    let Some(bundle) = prepared.manifest.parent_bundle_id else {
        return Ok((None, BTreeMap::new()));
    };
    let (manifest, mut index, _) = read_restore_metadata(
        agent,
        provider,
        master,
        &prepared.manifest.app.app_id,
        bundle,
        operation,
    )
    .await?;
    if index.len() as u64 > max_entries {
        return Err(bad(
            "authenticated parent index exceeds frozen memory admission",
        ));
    }
    index.sort_by(|a, b| a.chunk_hash.cmp(&b.chunk_hash));
    let parent = rs::ParentBinding {
        bundle,
        commit: manifest.commit_id,
        manifest_digest: json_digest(&manifest)?,
        index_digest: json_digest(&index)?,
    };
    let mut lengths = BTreeMap::new();
    let mut entries = BTreeMap::new();
    for entry in index {
        if !lengths.contains_key(&entry.pack_id) {
            let key = noland_storage::RemoteKey::new(pack_key(&entry.pack_id));
            let meta = provider
                .stat(&key)
                .await?
                .ok_or_else(|| bad("parent pack missing"))?;
            if meta.key != key || meta.size > constants::PACK_MAX {
                return Err(bad("parent pack extent invalid"));
            }
            lengths.insert(entry.pack_id.clone(), meta.size);
        }
        let bytes = lengths[&entry.pack_id];
        if entry.record_end()? > bytes {
            return Err(bad("parent pack truncated"));
        }
        let hash = entry.chunk_hash.clone();
        let pack = rs::PackReference {
            repository,
            entry: entry.into(),
            ciphertext: rs::CiphertextIdentity {
                bytes,
                blake3: None,
            },
        };
        if entries.insert(hash, pack).is_some() {
            return Err(bad("duplicate parent index entry"));
        }
    }
    Ok((Some(parent), entries))
}

// Coordinates only: retain no replay pins between transactions. Rebuild
// alongside authenticated tail validation and retire with the local payload.
type LocalAliases = BTreeMap<Uuid, Vec<(Uuid, u64)>>;

struct Runtime {
    owner: SharedOwner,
    journal: Arc<Mutex<rs::Journal>>,
    io: Arc<Mutex<files::JournalFile>>,
    authority: Arc<Authority>,
    budget: rs::DiskBudget,
    leases: BTreeMap<Uuid, rs::DiskLease>,
    local_by_hash: BTreeMap<String, rs::LocalSlice>,
    aliases: LocalAliases,
    // Derived accelerator only. The append-only authenticated upload records
    // remain authoritative; rebuild this index from them on every reopen.
    uploaded_by_hash: HashMap<String, (usize, usize)>,
    live_verified_packs: BTreeSet<String>,
    pending_bytes: u64,
    small_pending_bytes: u64,
    small_pending: HashSet<String>,
    planned: HashSet<String>,
    sealed_bytes: u64,
    peak_uploads: usize,
    chunks_during_upload: u64,
    pack_target_admitted: u64,
    live: Arc<diagnostics::Live>,
    #[cfg(test)]
    codec_hook: Option<codec::Hook>,
    _lock: noland_cas::native::StoreLock,
}
impl Runtime {
    fn open(
        authority: Arc<dyn crate::native_retry::NativeRetryAuthority>,
        header: rs::Header,
        parent: BTreeMap<String, rs::PackReference>,
    ) -> Result<Self> {
        authority.authorize(&header)?;
        let root = authority.directory()?;
        let lock = root.lock(true)?;
        let bytes = authority.load()?;
        if bytes
            .as_ref()
            .is_some_and(|b| b.len() as u64 > files::CHECKPOINT_MAX)
        {
            return Err(bad("checkpoint exceeds bound"));
        }
        let previous = bytes.as_ref().map(|b| digest(b));
        let fresh = bytes.is_none();
        if !fresh && authority.restart_only() {
            return Err(bad(
                "fresh-start capture cannot resume; approve a new upload",
            ));
        }
        let checkpoint: Checkpoint = match bytes {
            Some(bytes) => serde_json::from_slice(&bytes)?,
            None => Checkpoint {
                restart_only: authority.restart_only(),
                header: header.clone(),
                root: root.native_identity().into(),
                journal: Uuid::new_v4(),
                metadata: Uuid::new_v4(),
                tip: None,
                journal_bytes: None,
                pending_frame: None,
                releases: BTreeMap::new(),
                inventory: BTreeMap::new(),
                tails: BTreeMap::new(),
                completed: BTreeMap::new(),
                uploads: Vec::new(),
                sealed: BTreeMap::new(),
                remote_reserved: 0,
            },
        };
        if !fresh && checkpoint.restart_only {
            return Err(bad(
                "fresh-start capture cannot resume; approve a new upload",
            ));
        }
        if checkpoint.header != header || checkpoint.root != root.native_identity().into() {
            return Err(bad("frozen native operation changed"));
        }
        if checkpoint.inventory.len() > header.limits.max_artifacts as usize
            || checkpoint.completed.len() > 250000
        {
            return Err(bad("native inventory exceeds frozen limits"));
        }
        let budget = rs::DiskBudget::new(
            header.operation,
            header.limits.disk_bytes,
            header.limits.max_artifacts,
        )?;
        // The full CAS reservation (including staging) covers the bounded
        // encrypted redo field as part of the existing checkpoint size cap.
        let metadata = budget.reserve(
            checkpoint.metadata,
            rs::DiskKind::Journal,
            authority
                .checkpoint_allocation_bound(files::CHECKPOINT_MAX)?
                .checked_add(files::allocation(
                    u64::from(header.limits.max_artifacts) * 256,
                )?)
                .ok_or_else(|| bad("metadata allocation overflow"))?,
        )?;
        let owner = Arc::new(Mutex::new(files::Owner {
            authority: authority.clone(),
            root: root.clone(),
            checkpoint,
            previous,
            metadata,
            poisoned: false,
            transfer_headroom: 0,
            checkpoint_saves: 0,
            checkpoint_deferred: 0,
            checkpoint_size_walks: 0,
            progress_bound: 0,
            verified_local: HashMap::new(),
            checkpoint_serialized_bytes: 0,
            checkpoint_serialize_us: 0,
            checkpoint_store_us: 0,
            payload_pool: Vec::new(),
            #[cfg(test)]
            fault: None,
        }));
        let backing = Authority {
            owner: owner.clone(),
            parent,
        };
        let recovery::Opened {
            journal,
            io,
            leases,
            local_by_hash,
            aliases,
        } = recovery::open(&owner, &backing, &budget, header, fresh)?;
        let mut planned = HashSet::new();
        let mut sealed_bytes = 0u64;
        {
            let o = owner.lock().map_err(|_| bad("owner lock"))?;
            for pack in o.checkpoint.sealed.values() {
                sealed_bytes = sealed_bytes
                    .checked_add(pack.bytes)
                    .ok_or_else(|| bad("sealed inventory overflow"))?;
                planned.extend(pack.entries.iter().map(|entry| entry.chunk_hash.clone()));
            }
        }
        let pending_bytes = local_by_hash
            .iter()
            .filter(|(hash, _)| !planned.contains(*hash))
            .map(|(_, local)| local.object_bytes)
            .sum();
        let mut uploaded_by_hash = HashMap::new();
        {
            let o = owner.lock().map_err(|_| bad("owner lock"))?;
            for (upload_index, upload) in o.checkpoint.uploads.iter().enumerate() {
                for (entry_index, entry) in upload.pack.entries.iter().enumerate() {
                    uploaded_by_hash
                        .entry(entry.chunk_hash.clone())
                        .or_insert((upload_index, entry_index));
                }
            }
        }
        Ok(Self {
            owner: owner.clone(),
            journal: Arc::new(Mutex::new(journal)),
            io: Arc::new(Mutex::new(io)),
            authority: Arc::new(backing),
            budget,
            leases,
            local_by_hash,
            aliases,
            uploaded_by_hash,
            live_verified_packs: BTreeSet::new(),
            pending_bytes,
            small_pending_bytes: 0,
            small_pending: HashSet::new(),
            planned,
            sealed_bytes,
            peak_uploads: 0,
            chunks_during_upload: 0,
            pack_target_admitted: 0,
            live: Arc::new(diagnostics::Live::default()),
            #[cfg(test)]
            codec_hook: None,
            _lock: lock,
        })
    }
    fn release_stale_cache(&mut self) -> Result<()> {
        let artifacts = {
            let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            o.checkpoint
                .inventory
                .iter()
                .filter(|(_, a)| a.kind == 3 && !a.retired)
                .map(|(&id, a)| (id, a.clone()))
                .collect::<Vec<_>>()
        };
        for (id, artifact) in artifacts {
            let root = self
                .owner
                .lock()
                .map_err(|_| bad("owner lock"))?
                .root
                .clone();
            let mut held = Held::open(root, &artifact)?;
            let owner = self.owner.clone();
            self.leases
                .get_mut(&id)
                .ok_or_else(|| bad("missing recovered cache charge"))?
                .release_owned(None, || {
                    files::release_owned(&owner, id, &mut held, files::ReleaseReason::Cache)
                })?;
            self.leases.remove(&id);
        }
        Ok(())
    }
    fn validate_file(&self, index: usize, file: &ManifestFile) -> Result<()> {
        let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        let (count, bytes) = o.checkpoint.tails.get(&index).copied().unwrap_or_default();
        if count != file.chunks.len() as u64 || bytes != file.size {
            return Err(bad("completed file differs from journal tail"));
        }
        let journal = self.journal.lock().map_err(|_| bad("journal lock"))?;
        for (ordinal, chunk) in file.chunks.iter().enumerate() {
            let token = journal.replay_ref(
                file_id(o.checkpoint.header.operation, index),
                ordinal as u64,
            )?;
            if token.reference().chunk_hash != chunk.hash
                || u64::from(token.reference().plaintext_len) != chunk.size
            {
                return Err(bad("completed file chunk sequence mismatch"));
            }
        }
        Ok(())
    }
    #[cfg(test)]
    fn capture(
        &mut self,
        index: usize,
        ordinal: u64,
        chunk: ChunkRef,
        payload: &[u8],
    ) -> Result<()> {
        self.capture_in_lane(index, ordinal, chunk, payload, false)
    }
    #[cfg(test)]
    fn capture_in_lane(
        &mut self,
        index: usize,
        ordinal: u64,
        chunk: ChunkRef,
        payload: &[u8],
        small_save: bool,
    ) -> Result<()> {
        if let Some(work) =
            self.prepare_capture(index, ordinal, chunk.clone(), payload.to_vec(), small_save)?
        {
            let captured = work.run()?;
            self.accept_capture(chunk.hash, small_save, captured);
        }
        Ok(())
    }
    fn prepare_capture(
        &self,
        index: usize,
        ordinal: u64,
        chunk: ChunkRef,
        payload: Vec<u8>,
        small_save: bool,
    ) -> Result<Option<capture_work::Work>> {
        let operation = self
            .owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .checkpoint
            .header
            .operation;
        let offset = self
            .owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .checkpoint
            .tails
            .get(&index)
            .copied()
            .unwrap_or_default();
        if ordinal < offset.0 {
            let journal = self.journal.lock().map_err(|_| bad("journal lock"))?;
            let old = journal.replay_ref(file_id(operation, index), ordinal)?;
            if old.reference().chunk_hash != chunk.hash
                || u64::from(old.reference().plaintext_len) != chunk.size
            {
                return Err(bad("replayed FastCDC boundary changed"));
            }
            return Ok(None);
        }
        let backing = if let Some(pack) = self.authority.parent.get(&chunk.hash) {
            if u64::from(pack.entry.plaintext_len) != chunk.size {
                return Err(bad("parent chunk length mismatch"));
            }
            let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            files::remote_allocation(&o.checkpoint.header.limits, pack.ciphertext.bytes)?;
            Some(rs::Backing::ParentPack {
                parent: o
                    .checkpoint
                    .header
                    .parent
                    .clone()
                    .ok_or_else(|| bad("missing parent binding"))?,
                pack: pack.clone(),
            })
        } else if let Some(backing) = self.uploaded(&chunk.hash)? {
            Some(backing)
        } else if let Some(local) = self.local_by_hash.get(&chunk.hash) {
            if local.object_bytes != chunk.size {
                return Err(bad("shared chunk length mismatch"));
            }
            Some(rs::Backing::LocalSlice {
                local: local.clone(),
            })
        } else {
            if !self.capture_fits_in_lane(&chunk, small_save)? {
                return Err(bad("payload/seal would consume protected replay headroom"));
            }
            None
        };
        let batch_headroom = if backing.is_none() {
            self.capture_spare(&chunk, small_save)?
        } else {
            0
        };
        Ok(Some(capture_work::Work {
            owner: self.owner.clone(),
            journal: self.journal.clone(),
            io: self.io.clone(),
            authority: self.authority.clone(),
            budget: self.budget.clone(),
            operation,
            index,
            ordinal,
            offset,
            chunk,
            payload,
            backing,
            batch_headroom,
        }))
    }
    fn accept_capture(&mut self, hash: String, small_save: bool, captured: capture_work::Captured) {
        if let Some((artifact, file, ordinal)) = captured.alias {
            self.aliases
                .entry(artifact)
                .or_default()
                .push((file, ordinal));
        }
        if let Some((local, lease)) = captured.local {
            self.leases.insert(local.artifact, lease);
            self.pending_bytes += local.object_bytes;
            if small_save {
                self.small_pending_bytes += local.object_bytes;
                self.small_pending.insert(hash.clone());
            }
            self.local_by_hash.insert(hash, local);
        }
    }
    fn uploaded(&self, hash: &str) -> Result<Option<rs::Backing>> {
        let Some(&(upload_index, entry_index)) = self.uploaded_by_hash.get(hash) else {
            return Ok(None);
        };
        let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        let upload = o
            .checkpoint
            .uploads
            .get(upload_index)
            .ok_or_else(|| bad("upload index outside authenticated receipts"))?;
        let entry = upload
            .pack
            .entries
            .get(entry_index)
            .filter(|entry| entry.chunk_hash == hash)
            .ok_or_else(|| bad("upload index differs from authenticated receipt"))?;
        files::remote_allocation(&o.checkpoint.header.limits, upload.pack.bytes)?;
        Ok(Some(rs::Backing::UploadedPack {
            operation: o.checkpoint.header.operation,
            pack_plan: upload.plan,
            upload_receipt: upload.receipt,
            pack: rs::PackReference {
                repository: o.checkpoint.header.repository,
                entry: entry.clone().into(),
                ciphertext: rs::CiphertextIdentity {
                    bytes: upload.pack.bytes,
                    blake3: Some(checksum(&upload.pack.checksum)?),
                },
            },
        }))
    }
    fn local_tokens(&self) -> Result<Vec<rs::ReplayRef>> {
        let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        let journal = self.journal.lock().map_err(|_| bad("journal lock"))?;
        let mut tokens = Vec::new();
        for (&index, &(count, _)) in &o.checkpoint.tails {
            for ordinal in 0..count {
                let token =
                    journal.replay_ref(file_id(o.checkpoint.header.operation, index), ordinal)?;
                if token.reference().backing.local().is_some() {
                    tokens.push(token);
                }
            }
        }
        Ok(tokens)
    }

    fn needs_payload(&self, chunk: &ChunkRef) -> Result<bool> {
        Ok(!self.authority.parent.contains_key(&chunk.hash)
            && !self.local_by_hash.contains_key(&chunk.hash)
            && self.uploaded(&chunk.hash)?.is_none())
    }

    fn pending_pack_bytes(&self) -> u64 {
        self.pending_bytes
            + self.local_by_hash.len().saturating_sub(self.planned.len()) as u64
                * CHUNK_RECORD_BYTES
            + PACK_HEADER_BYTES
    }

    fn builder_bytes(&self, small_save: bool) -> u64 {
        let small_records =
            self.small_pending_bytes + self.small_pending.len() as u64 * CHUNK_RECORD_BYTES;
        if small_save {
            PACK_HEADER_BYTES + small_records
        } else {
            self.pending_pack_bytes() - small_records
        }
    }

    #[cfg(test)]
    fn capture_fits_with_seal(&self, chunk: &ChunkRef) -> Result<bool> {
        self.capture_fits_in_lane(chunk, false)
    }
    fn capture_fits_in_lane(&self, chunk: &ChunkRef, small_save: bool) -> Result<bool> {
        if !self.needs_payload(chunk)? {
            return Ok(true);
        }
        let (needed, available) = self.capture_space(chunk, small_save)?;
        Ok(needed <= available)
    }
    fn capture_spare(&self, chunk: &ChunkRef, small_save: bool) -> Result<u64> {
        let (needed, available) = self.capture_space(chunk, small_save)?;
        Ok(available.saturating_sub(needed))
    }
    fn capture_space(&self, chunk: &ChunkRef, small_save: bool) -> Result<(u64, u64)> {
        let future_pack = self
            .builder_bytes(small_save)
            .checked_add(chunk.size)
            .and_then(|n| n.checked_add(CHUNK_RECORD_BYTES))
            .ok_or_else(|| bad("pack admission overflow"))?;
        let other = self.builder_bytes(!small_save);
        let other = if other == PACK_HEADER_BYTES {
            0
        } else {
            files::allocation(other)?
        };
        let needed = files::allocation(chunk.size)?
            .checked_add(files::allocation(future_pack)?)
            .and_then(|n| n.checked_add(other))
            .ok_or_else(|| bad("pack admission overflow"))?;
        // Journal growth is separately checked by JournalFile before resizing
        // its core lease. Leave one maximum frame of slack for this capture.
        let needed = needed
            .checked_add(files::journal_allocation(rs::MAX_FRAME_BYTES as u64)?)
            .ok_or_else(|| bad("capture/journal admission overflow"))?;
        let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        Ok((
            needed,
            o.work_available()?.saturating_add(o.payload_credit()),
        ))
    }
    fn transition_and_release(&mut self, completed_plan: Option<Uuid>) -> Result<()> {
        let mut eligible = BTreeSet::new();
        let tokens = if let Some(plan) = completed_plan {
            let owner = self.owner.lock().map_err(|_| bad("owner lock"))?;
            let upload = owner
                .checkpoint
                .uploads
                .last()
                .filter(|u| u.plan == plan)
                .ok_or_else(|| bad("missing just-confirmed upload"))?;
            let journal = self.journal.lock().map_err(|_| bad("journal lock"))?;
            let mut tokens = Vec::new();
            for entry in &upload.pack.entries {
                let Some(local) = self.local_by_hash.get(&entry.chunk_hash) else {
                    continue;
                };
                for &(file, ordinal) in self
                    .aliases
                    .get(&local.artifact)
                    .ok_or_else(|| bad("missing live aliases"))?
                {
                    let token = journal.replay_ref(file, ordinal)?;
                    if token.reference().chunk_hash != entry.chunk_hash
                        || token.reference().backing.local() != Some(local)
                    {
                        return Err(bad("retry alias differs from authenticated journal"));
                    }
                    tokens.push(token);
                }
            }
            tokens
        } else {
            self.local_tokens()?
        };
        for token in tokens {
            if let Some(uploaded @ rs::Backing::UploadedPack { pack_plan, .. }) =
                self.uploaded(&token.reference().chunk_hash)?
            {
                if completed_plan.is_some_and(|id| id != pack_plan) {
                    continue;
                }
                let local = token.reference().backing.local().unwrap();
                eligible.insert(local.artifact);
                let r = token.reference();
                let mut io = self.io.lock().map_err(|_| bad("journal I/O lock"))?;
                io.stage(files::FrameMutation::Transition {
                    file: r.file,
                    ordinal: r.ordinal,
                })?;
                self.journal
                    .lock()
                    .map_err(|_| bad("journal lock"))?
                    .transition_uploaded(&token, uploaded, self.authority.as_ref(), &mut *io)?;
            }
        }
        if completed_plan.is_none() {
            // On reopen only, finish interrupted retirements from already
            // durable transitions. No readers or codecs have been started yet.
            let still_local = self
                .local_tokens()?
                .iter()
                .filter_map(|t| t.reference().backing.local().map(|l| l.artifact))
                .collect::<BTreeSet<_>>();
            let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            eligible.extend(o.checkpoint.inventory.iter().filter_map(|(&id, a)| {
                (a.kind == 1 && a.identity.is_some() && !a.retired && !still_local.contains(&id))
                    .then_some(id)
            }));
        }
        // Live completions only release their own inputs, after the codec's
        // pins and this transition's tokens are gone. Other pins fail closed.
        if self
            .owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .checkpoint
            .restart_only
        {
            if eligible.is_empty() {
                if completed_plan.is_some() {
                    self.owner
                        .lock()
                        .map_err(|_| bad("owner lock"))?
                        .persist()?;
                }
                return Ok(());
            }
            let mut eligible = eligible.into_iter().peekable();
            while eligible.peek().is_some() {
                let mut releases = Vec::with_capacity(64);
                for id in eligible.by_ref().take(64) {
                    let permit = self
                        .journal
                        .lock()
                        .map_err(|_| bad("journal lock"))?
                        .release_permit(id)?;
                    let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
                    let mut held = Held::open(o.root.clone(), &o.checkpoint.inventory[&id])?;
                    o.insert_release(
                        id,
                        &mut held,
                        files::ReleaseReason::Payload(permit.local().clone()),
                    )?;
                    releases.push((id, permit, held));
                }
                // Restart-only transitions are process-local. Commit the upload
                // receipt and its deletion intents together, before any unlink.
                let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
                o.persist()?;
                if let Err(error) = o.inject(files::Fault::AfterReleaseIntent) {
                    o.poisoned = true;
                    return Err(error);
                }
                o.finish_release_batch(&mut releases)?;
                drop(o);
                // No charge is released until the entire quarantine transaction
                // has synced and every allocation-holding descriptor is closed.
                for (id, permit, held) in releases {
                    self.leases
                        .get_mut(&id)
                        .ok_or_else(|| bad("missing payload charge"))?
                        .release_owned(Some(&permit), || held.verify_released())?;
                    self.leases.remove(&id);
                    self.aliases.remove(&id);
                    let hash = format!("blake3:{}", hex::encode(permit.local().seal));
                    if let Some(local) = self.local_by_hash.remove(&hash) {
                        if !self.planned.remove(&hash) {
                            self.pending_bytes -= local.object_bytes;
                        }
                    }
                }
            }
            return Ok(());
        }
        for id in eligible {
            let permit = self
                .journal
                .lock()
                .map_err(|_| bad("journal lock"))?
                .release_permit(id)?;
            let (root, artifact) = {
                let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
                (o.root.clone(), o.checkpoint.inventory[&id].clone())
            };
            let mut held = Held::open(root, &artifact)?;
            let owner = self.owner.clone();
            self.leases
                .get_mut(&id)
                .ok_or_else(|| bad("missing payload charge"))?
                .release_owned(Some(&permit), || {
                    files::release_owned(
                        &owner,
                        id,
                        &mut held,
                        files::ReleaseReason::Payload(permit.local().clone()),
                    )
                })?;
            self.leases.remove(&id);
            self.aliases.remove(&id);
            let hash = format!("blake3:{}", hex::encode(permit.local().seal));
            if let Some(local) = self.local_by_hash.remove(&hash) {
                if !self.planned.remove(&hash) {
                    self.pending_bytes -= local.object_bytes;
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    async fn flush_pack(
        &mut self,
        provider: &dyn SharedStorageProvider,
        master: &MasterKey,
    ) -> Result<()> {
        pipeline::drain(self, provider, master, constants::PACK_TARGET, || false).await
    }

    #[cfg(test)]
    async fn seal_pack(&mut self, master: &MasterKey) -> Result<()> {
        if self.pending_bytes > 0 {
            let mut codecs = codec::Codecs::new(1);
            let plan = self.freeze_seal(self.pending_pack_bytes())?;
            self.update_diagnostics(|s| {
                s.waiting_on = Some("compression");
                s.resource_waiting = false;
            })?;
            codecs.submit(self, plan, master)?;
            self.accept_seal(codecs.next().await?)?;
        }
        Ok(())
    }

    fn recovery_pack_bytes(&self, max_bytes: u64, disk: u64) -> Result<Option<u64>> {
        let mut bytes = PACK_HEADER_BYTES;
        for (hash, local) in &self.local_by_hash {
            if self.planned.contains(hash) {
                continue;
            }
            let next = bytes + CHUNK_RECORD_BYTES + local.object_bytes;
            if next > max_bytes || files::allocation(next)? > disk {
                break;
            }
            bytes = next;
        }
        Ok((bytes != PACK_HEADER_BYTES).then_some(bytes))
    }

    fn freeze_seal(&mut self, bytes: u64) -> Result<codec::SealPlan> {
        self.freeze_builder(bytes, None)
    }
    fn freeze_builder(&mut self, bytes: u64, lane: Option<bool>) -> Result<codec::SealPlan> {
        if self.pending_bytes == 0
            || bytes > self.pending_pack_bytes()
            || bytes > constants::PACK_MAX
        {
            return Err(bad("invalid pending pack bound"));
        }
        self.owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .release_unused_payloads()?;
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        let mut inputs = Vec::new();
        let mut actual = PACK_HEADER_BYTES;
        let mut plain = 0u64;
        let journal = self.journal.lock().map_err(|_| bad("journal lock"))?;
        for (hash, expected) in &self.local_by_hash {
            if actual == bytes {
                break;
            }
            if self.planned.contains(hash)
                || lane.is_some_and(|small| self.small_pending.contains(hash) != small)
            {
                continue;
            }
            let &(file, ordinal) = self
                .aliases
                .get(&expected.artifact)
                .and_then(|a| a.first())
                .ok_or_else(|| bad("missing local pack input coordinate"))?;
            let token = journal.replay_ref(file, ordinal)?;
            let r = token.reference();
            let local = r
                .backing
                .local()
                .ok_or_else(|| bad("pack input no longer local"))?;
            // Raw v4 chunks are whole owned files, not framed CAS slices.
            if local.offset != 0
                || local.object_bytes != u64::from(r.plaintext_len)
                || r.chunk_hash != *hash
                || expected != local
            {
                return Err(bad("invalid frozen raw pack input"));
            }
            let artifact = o
                .checkpoint
                .inventory
                .get(&local.artifact)
                .filter(|a| a.kind == 1 && !a.retired)
                .ok_or_else(|| bad("missing frozen pack input"))?
                .clone();
            actual += local.object_bytes + CHUNK_RECORD_BYTES;
            plain += local.object_bytes;
            inputs.push((hash.clone(), (token, artifact)));
        }
        drop(journal);
        if inputs.is_empty() || actual != bytes {
            return Err(bad("frozen inputs differ from builder reservation"));
        }
        // The map already selected a single authenticated local payload per
        // hash. Keep file runs contiguous in the new ciphertext. A resumed
        // sealed pack never passes through this planner.
        inputs.sort_unstable_by_key(|(_, (pin, _))| {
            let record = pin.reference();
            (record.file, record.file_offset, record.ordinal)
        });
        let id = Uuid::new_v4();
        let allocation = files::allocation(bytes)?;
        o.admit_work(allocation)?;
        let lease = self
            .budget
            .reserve(id, rs::DiskKind::SealedPack, allocation)?;
        // Neither a codec nor a provider may make an effect before the shared
        // disk charge and native intent. Unresolved intents still fail closed.
        o.intent(id, format!("pending-pack-{id}"), 2, allocation)?;
        let root = o.root.clone();
        drop(o);
        self.leases.insert(id, lease);
        for (hash, (pin, _)) in &inputs {
            if self.small_pending.remove(hash) {
                self.small_pending_bytes -= u64::from(pin.reference().plaintext_len);
            }
            self.planned.insert(hash.clone());
        }
        self.pending_bytes -= plain;
        Ok(codec::SealPlan {
            id,
            root,
            bytes,
            allocation,
            inputs,
        })
    }

    fn accept_seal(&mut self, sealed: codec::Sealed) -> Result<()> {
        let codec::Sealed {
            plan,
            pack,
            artifact,
            mut unpublished,
        } = sealed;
        let held = Held::open(plan.root.clone(), &artifact)?;
        if held.len()? != pack.bytes {
            return Err(bad("sealed ciphertext size changed after codec"));
        }
        self.leases
            .get_mut(&plan.id)
            .ok_or_else(|| bad("missing codec disk charge"))?
            .reconcile(held.allocated()?)?;
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        o.check()?;
        files::remote_allocation(&o.checkpoint.header.limits, pack.bytes)?;
        let intent = o
            .checkpoint
            .inventory
            .get_mut(&plan.id)
            .ok_or_else(|| bad("missing seal intent"))?;
        if intent.kind != 2
            || intent.identity.is_some()
            || intent.retired
            || intent.bound != plan.allocation
            || intent.name != format!("pending-pack-{}", plan.id)
            || o.checkpoint.sealed.contains_key(&plan.id)
        {
            return Err(bad("sealed result differs from native intent"));
        }
        self.sealed_bytes = self
            .sealed_bytes
            .checked_add(pack.bytes)
            .ok_or_else(|| bad("sealed inventory overflow"))?;
        o.checkpoint.inventory.insert(plan.id, artifact);
        o.checkpoint.sealed.insert(plan.id, pack);
        unpublished.handoff();
        o.save()?;
        // This plan alone drops its pins after the sealed checkpoint is durable.
        Ok(())
    }
    fn accept_upload(&mut self, id: Uuid, receipt: rs::Digest) -> Result<()> {
        {
            let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            let expected = o
                .checkpoint
                .sealed
                .get(&id)
                .ok_or_else(|| bad("upload not in frozen sealed plans"))?;
            files::remote_allocation(&o.checkpoint.header.limits, expected.bytes)?;
            if json_digest(&(id, expected))? != receipt {
                return Err(bad("completed upload differs from frozen plan"));
            }
            let bytes = expected.bytes;
            self.sealed_bytes = self
                .sealed_bytes
                .checked_sub(bytes)
                .ok_or_else(|| bad("sealed inventory underflow"))?;
            let pack = o
                .checkpoint
                .sealed
                .remove(&id)
                .expect("checked under owner lock");
            o.checkpoint.uploads.push(Uploaded {
                plan: id,
                pack,
                receipt,
            });
            if o.checkpoint.restart_only {
                // The following retirement transaction persists this receipt
                // with all payload intents. No local bytes are removed first.
                o.save()?;
            } else {
                o.persist()?;
            }
            let upload_index = o.checkpoint.uploads.len() - 1;
            self.live_verified_packs
                .insert(o.checkpoint.uploads[upload_index].pack.pack_id.clone());
            for (entry_index, entry) in o.checkpoint.uploads[upload_index]
                .pack
                .entries
                .iter()
                .enumerate()
            {
                self.uploaded_by_hash
                    .entry(entry.chunk_hash.clone())
                    .or_insert((upload_index, entry_index));
            }
        }
        self.transition_and_release(Some(id))?;
        self.release_uploaded_ciphertext(Some(id))
    }
    fn release_uploaded_ciphertext(&mut self, completed_plan: Option<Uuid>) -> Result<()> {
        let ids = if let Some(id) = completed_plan {
            vec![id]
        } else {
            let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            o.checkpoint
                .uploads
                .iter()
                .map(|u| u.plan)
                .collect::<Vec<_>>()
        };
        for id in ids {
            let (root, artifact) = {
                let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
                (o.root.clone(), o.checkpoint.inventory[&id].clone())
            };
            if artifact.retired {
                continue;
            }
            // This pack's transitions have crossed the journal tip barrier
            // and its transfer has dropped its held handle.
            let mut held = Held::open(root, &artifact)?;
            let owner = self.owner.clone();
            self.leases
                .get_mut(&id)
                .ok_or_else(|| bad("missing ciphertext charge"))?
                .release_owned(None, || {
                    files::release_owned(&owner, id, &mut held, files::ReleaseReason::Pack)
                })?;
            self.leases.remove(&id);
        }
        Ok(())
    }
}

// One acknowledged payload per admitted reader. The native source workers never
// own a provider, vault, journal writer or unbounded decoded-prefix queue.
enum Message {
    Chunk {
        index: usize,
        ordinal: u64,
        chunk: ChunkRef,
        payload: Vec<u8>,
        reply: std::sync::mpsc::SyncSender<Result<()>>,
    },
    Complete {
        index: usize,
        result: HashResult,
        reply: std::sync::mpsc::SyncSender<Result<()>>,
    },
    Finished(Result<()>),
}
struct Producer {
    queue: Arc<WorkQueue<codec::Task>>,
    threads: Vec<std::thread::JoinHandle<()>>,
    sources: Option<noland_cas::held::HeldProducer<(std::fs::File, CaptureMetadata)>>,
    stop: Arc<AtomicBool>,
}
impl Drop for Producer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.queue.close();
        // Wake the shared held queue before joining readers waiting for opens.
        drop(self.sources.take());
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
struct Counted<'a> {
    file: &'a mut std::fs::File,
    counters: &'a Counters,
    stop: &'a AtomicBool,
}
impl Read for Counted<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.stop.load(Ordering::Acquire) {
            return Err(std::io::Error::other("capture cancelled"));
        }
        let n = self.file.read(out)?;
        self.counters
            .read_bytes
            .fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}
fn producer(
    state: Arc<State>,
    runtime: &Runtime,
    workers: Vec<rs::ReplayWorker>,
    counters: Arc<Counters>,
) -> Result<(Producer, tokio::sync::mpsc::Receiver<Message>)> {
    let readers = workers.len();
    if readers == 0 || readers > noland_cas::held::MAX_READERS {
        return Err(bad("invalid retry reader admission"));
    }
    let (sender, receiver) = tokio::sync::mpsc::channel(readers);
    let stop = Arc::new(AtomicBool::new(false));
    let (operation, tails, completed) = {
        let o = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
        (
            o.checkpoint.header.operation,
            o.checkpoint.tails.clone(),
            o.checkpoint
                .completed
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
        )
    };
    let source_state = state.clone();
    let source_counters = counters.clone();
    let source_stop = stop.clone();
    let admission = noland_cas::held::Admission::new(
        readers,
        noland_rclone_adapter::BACKUP_MEMORY_PER_WORKER,
        readers as u64 * preparation::MEMORY_PER_WORKER,
        noland_cas::held::DESCRIPTOR_LIMIT,
    )?;
    let sources = noland_cas::held::HeldProducer::start(admission, move |index| {
        if source_stop.load(Ordering::Acquire) {
            return Err(cancellation_error());
        }
        open_capture_source(&source_state, &source_counters, index)
    })?;
    let held = sources.queue();
    let codecs = runtime
        .live
        .schedule
        .lock()
        .map_err(|_| bad("diagnostic schedule lock"))?
        .codec_limit;
    let width = readers + codecs;
    let shared = WorkQueue::<codec::Task>::new(state.jobs.len(), readers, width);
    shared.share_writer(width);
    let mut pool = Producer {
        queue: shared.clone(),
        threads: Vec::new(),
        sources: Some(sources),
        stop: stop.clone(),
    };
    // Claim scheduling may reorder files, never original file indices or ordinals.
    let queue = Arc::new(CaptureQueue::new(
        state
            .jobs
            .iter()
            .map(|(_, identity)| std::iter::once(identity.size)),
        noland_cas::SMALL_FILE_THRESHOLD,
    ));
    let tails = Arc::new(tails);
    let completed = Arc::new(completed);
    runtime.update_diagnostics(|s| {
        s.reader_limit = readers;
        s.capture_queue_limit = readers;
    })?;
    // Start every lane before exposing a source claim, so partial spawn
    // failure cannot leave a thread blocked on an acknowledgement.
    for _ in 0..=width {
        let (queue, counters, stop) = (shared.clone(), counters.clone(), stop.clone());
        pool.threads.push(
            std::thread::Builder::new()
                .name("retry-shared".into())
                .stack_size(2 << 20)
                .spawn(move || {
                    queue.run(&counters.admission, &stop, |task| {
                        task();
                        true
                    })
                })?,
        );
    }
    runtime
        .live
        .pool
        .set(Arc::downgrade(&shared))
        .map_err(|_| bad("retry pool already registered"))?;
    let slots = Arc::new(Mutex::new(
        workers
            .into_iter()
            .map(|worker| (worker, ChunkFileReader::default()))
            .collect::<Vec<_>>(),
    ));
    let remaining = Arc::new(AtomicUsize::new(state.jobs.len()));
    let journal = runtime.journal.clone();
    let live = runtime.live.clone();
    if state.jobs.is_empty() {
        sender
            .try_send(Message::Finished(Ok(())))
            .map_err(|_| bad("retry EOF unavailable"))?;
    }
    shared.inventory(Arc::new(move |longest| {
        let _inventory = counters.admission.inventory();
        let index = queue.claim(longest).expect("frozen native file count");
        if completed.contains(&index) {
            if remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                let _ = sender.blocking_send(Message::Finished(Ok(())));
            }
            return None;
        }
        let (count, bytes) = tails.get(&index).copied().unwrap_or_default();
        let (state, counters, stopped, journal, sender, held, live, slots, remaining) = (
            state.clone(),
            counters.clone(),
            stop.clone(),
            journal.clone(),
            sender.clone(),
            held.clone(),
            live.clone(),
            slots.clone(),
            remaining.clone(),
        );
        Some(Box::new(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut permit = Some(counters.admission.enter());
                let (job, identity) = &state.jobs[index];
                if stopped.load(Ordering::Acquire) {
                    return Err(cancellation_error());
                }
                if bytes > identity.size {
                    return Err(bad("prefix exceeds frozen source"));
                }
                let _active = diagnostics::Active::new(&counters.active_readers);
                live.peak_readers.fetch_max(
                    counters.active_readers.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                let (mut replay, mut chunker) = slots
                    .lock()
                    .map_err(|_| bad("replay slots"))?
                    .pop()
                    .ok_or_else(|| bad("missing replay slot"))?;
                let (mut source, metadata) =
                    held.take(index, &|| stopped.load(Ordering::Acquire))?;
                source.seek(SeekFrom::Start(bytes))?;
                let id = file_id(operation, index);
                let prefix = replay.reader(
                    id,
                    count,
                    bytes,
                    (0..count).map(|ordinal| {
                        journal
                            .lock()
                            .map_err(|_| bad("journal lock"))?
                            .replay_ref(id, ordinal)
                    }),
                );
                let input = prefix.chain(Counted {
                    file: &mut source,
                    counters: &counters,
                    stop: &stopped,
                });
                let mut ordinal = 0u64;
                let mut captured = 0u64;
                let started = Instant::now();
                let summary = chunker.chunk_reader(
                    native_parity::frozen_input(input, identity.size)?,
                    |chunk, payload| {
                        captured = captured
                            .checked_add(chunk.size)
                            .ok_or_else(|| bad("capture length overflow"))?;
                        if captured > identity.size || stopped.load(Ordering::Acquire) {
                            return Err(cancellation_error());
                        }
                        let (reply, answer) = std::sync::mpsc::sync_channel(1);
                        sender
                            .blocking_send(Message::Chunk {
                                index,
                                ordinal,
                                chunk: chunk.clone(),
                                payload: if ordinal < count {
                                    Vec::new()
                                } else {
                                    payload.to_vec()
                                },
                                reply,
                            })
                            .map_err(|_| cancellation_error())?;
                        answer.recv().map_err(|_| cancellation_error())??;
                        permit = permit.take().map(|lane| lane.rebalance());
                        ordinal += 1;
                        Ok(())
                    },
                )?;
                if summary.size != identity.size
                    || ordinal < count
                    || !noland_snapshot::same_file_identity(&metadata, &capture_metadata(&source)?)
                    || !identity.matches_current(&Identity::read(job)?)
                {
                    return Err(StateError::Conflict(
                        "source changed during exact retry capture; new revision required".into(),
                    ));
                }
                let result = file_result(job.clone(), &metadata, summary, elapsed_ms(started));
                let (reply, answer) = std::sync::mpsc::sync_channel(1);
                sender
                    .blocking_send(Message::Complete {
                        index,
                        result,
                        reply,
                    })
                    .map_err(|_| cancellation_error())?;
                answer.recv().map_err(|_| cancellation_error())??;

                slots
                    .lock()
                    .map_err(|_| bad("replay slots"))?
                    .push((replay, chunker));
                Ok(())
            }))
            .unwrap_or_else(|_| Err(bad("retry source worker panicked")));
            if result.is_err() {
                held.cancel();
                let _ = sender.blocking_send(Message::Finished(result));
                stopped.store(true, Ordering::Release);
            } else if remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                let _ = sender.blocking_send(Message::Finished(Ok(())));
            }
        }))
    }));
    Ok((pool, receiver))
}

fn worker_admission(
    policy: &RetryPolicy,
    admitted: preparation::Budget,
    jobs: usize,
    codec_jobs: usize,
    available: Option<u64>,
) -> Result<(usize, usize)> {
    if admitted.hashing == 0 || admitted.packing == 0 {
        return Err(bad("retry capture memory admission unavailable"));
    }
    let available = available.ok_or_else(|| bad("aggregate memory admission unavailable"))?;
    let base = policy
        .limits
        .core_memory_bound()
        .and_then(|n| n.checked_add(4 * files::CHECKPOINT_MAX + bridge::MEMORY_BYTES + (2 << 20)))
        .and_then(|n| n.checked_add(capture_work::STACK_BYTES as u64))
        .and_then(|n| {
            policy
                .limits
                .max_references
                .checked_mul(640) // includes the derived uploaded-chunk lookup
                .and_then(|map| n.checked_add(map))
        })
        .and_then(|n| {
            (jobs as u64)
                .checked_mul(256)
                .and_then(|queues| n.checked_add(queues))
        })
        .ok_or_else(|| bad("memory bound overflow"))?;
    // The reader workspace/held queue, explicit source stack, and one extra
    // acknowledged payload copy per reader are separate from core decoder RAM.
    let per_reader = preparation::MEMORY_PER_WORKER + constants::FASTCDC_MAX + (2 << 20);
    let ceiling = admitted
        .hashing
        .min(policy.limits.workers as usize)
        .min(jobs.max(1));
    let remaining = available.checked_sub(base).unwrap_or_default();
    // Preserve the previous priority for frozen readers, leaving at least one
    // codec workspace. Admit additional codecs only from remaining memory.
    let readers = ceiling.min(
        usize::try_from(remaining.saturating_sub(codec::MEMORY_PER_CODEC) / per_reader)
            .unwrap_or(usize::MAX),
    );
    if readers == 0 {
        return Err(bad(
            "aggregate core/capture/codec/checkpoint memory admission unavailable",
        ));
    }
    let codecs = admitted.packing.min(codec_jobs.max(1)).min(
        usize::try_from((remaining - readers as u64 * per_reader) / codec::MEMORY_PER_CODEC)
            .unwrap_or(usize::MAX),
    );
    Ok((readers, codecs))
}

pub(super) async fn run_with_repository_claim(
    agent: &StateAgent,
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    operation: Uuid,
    prepared: &mut PreparedBackup,
    current: preparation::Budget,
    state: State,
    first_repository_claim: Option<&noland_storage::RemoteKey>,
) -> Result<()> {
    state.validate()?;
    let policy = state
        .retry_storage
        .as_ref()
        .ok_or_else(|| bad("missing frozen policy"))?;
    policy.validate()?;
    if !provider.supports_streaming_downloads() {
        return Err(bad(
            "frozen remote replay requires direct provider streaming",
        ));
    }
    // Current admission can shrink, never widen the frozen worker policy.
    let slots = upload_slots(&provider.transfer_tuning().normalized());
    let (readers, codecs) = worker_admission(
        policy,
        state.budget.admitted(current),
        state.jobs.len(),
        codec_job_bound(state.jobs.iter().map(|(_, identity)| identity.size), 0).min(slots * 2),
        noland_rclone_adapter::WorkerResources::detect().available_memory,
    )?;
    let authority = agent.native_retry_authority(operation)?;
    let repository = digest(
        repository_cache_binding(provider.storage_identity(), master)
            .ok_or_else(|| bad("repository identity missing"))?
            .as_bytes(),
    );
    let max_entries = policy.limits.max_references;
    let (parent, entries) = parent_references(
        agent,
        provider,
        master,
        prepared,
        operation,
        repository,
        max_entries,
    )
    .await?;
    let scope = digest(&serde_json::to_vec(&(
        &state.jobs,
        &state.ranges,
        &state.snapshot,
    ))?);
    let header = rs::Header {
        format: rs::FORMAT.into(),
        operation,
        revision: authority.revision(),
        scope_digest: scope,
        native_authority_digest: digest(&serde_json::to_vec(&(
            scope,
            prepared.manifest.bundle_id,
            &prepared.manifest.app,
            &prepared.manifest.environment,
        ))?),
        repository,
        provider_identity: rs::provider_binding(provider)?,
        key_binding: rs::replay_key_binding(master),
        parent,
        capture_policy_digest: digest(&serde_json::to_vec(&(
            constants::FASTCDC_MIN,
            constants::FASTCDC_AVG,
            constants::FASTCDC_MAX,
            "blake3",
            "NLPK-v2-zstd1",
            policy.pack_target,
            &policy.format,
        ))?),
        replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
        limits: policy.limits.clone(),
    };
    header.validate()?;
    if first_repository_claim.is_some() && (header.parent.is_some() || authority.load()?.is_none())
    {
        return Err(bad(
            "missing-catalog retry requires the original parentless checkpoint",
        ));
    }
    let mut runtime = Runtime::open(authority, header, entries)?;
    if let Some(claim) = first_repository_claim {
        reconcile_remote::reconcile_first_backup(&mut runtime, provider, claim, || {
            agent.operations.cancel_requested(operation)
        })
        .await?;
    }
    runtime.release_stale_cache()?;
    runtime.update_diagnostics(|_| {})?;
    let reporter = diagnostics::Reporter::new(&runtime, &state)?;
    reporter.emit(agent, operation)?;
    // Drain retained prefix inputs before starting replay readers. Upload release
    // can then never race a reader pin on an old local prefix.
    let drain_limit = if state.elastic && preparation::Budget::automatic_limits() {
        (readers + codecs).min(slots * 2)
    } else {
        codecs
    };
    runtime.update_diagnostics(|s| s.codec_limit = drain_limit)?;
    reporter
        .during(
            agent,
            operation,
            pipeline::drain(&mut runtime, provider, master, policy.pack_target, || {
                agent.operations.cancel_requested(operation)
            }),
        )
        .await?;
    runtime.update_diagnostics(|s| s.codec_limit = codecs)?;
    // Finished receipts are accepted under their original native owner; do not
    // reopen, restat or hash their sources on this path.
    {
        let completed = runtime
            .owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .checkpoint
            .completed
            .keys()
            .copied()
            .collect::<Vec<_>>();
        for index in completed {
            let bytes = runtime
                .owner
                .lock()
                .map_err(|_| bad("owner lock"))?
                .checkpoint
                .completed[&index]
                .clone();
            let (job, identity) = state
                .jobs
                .get(index)
                .ok_or_else(|| bad("completed index outside frozen scope"))?;
            let result: HashResult = serde_json::from_slice(&bytes)?;
            runtime.validate_file(index, &result.manifest_file)?;
            if result.manifest_file.size != identity.size
                || result.manifest_file.relative_path != job.logical.relative_path
                || result.manifest_file.logical_root != job.logical.logical_root.as_token()
            {
                return Err(bad("completed file scope mismatch"));
            }
            crate::native_capture::record_file(
                agent,
                operation,
                &result.manifest_file,
                identity.native_stamp.as_ref(),
                result.consistency == ConsistencyKind::Snapshot
                    && result.file_state.trust == FileStateTrust::Trusted,
            )?;
            apply_result(prepared, result);
        }
    }
    let counters = runtime.live.counters.clone();
    // Declaration order is intentional: cancellation drops cache/channels
    // before the producer join guard, including when the entire future is dropped.
    let mut producer_guard;
    let (cache, mut workers) = {
        let journal = runtime.journal.lock().map_err(|_| bad("journal lock"))?;
        rs::ReplayCache::new(&journal, master.clone())?
    };
    workers.truncate(readers);
    let state = Arc::new(state);
    let (worker, receiver) = producer(state.clone(), &runtime, workers, counters.clone())?;
    producer_guard = Some(worker);
    let (decoder, mut transfers) =
        bridge::Decoder::start(cache, &runtime, rs::provider_binding(provider)?)?;
    let result = {
        let service = transfers.serve(provider);
        tokio::pin!(service);
        let consume = consume(
            &mut runtime,
            receiver,
            provider,
            master,
            agent,
            operation,
            &state,
            prepared,
        );
        let consume = reporter.during(agent, operation, consume);
        tokio::pin!(consume);
        loop {
            tokio::select! {
                result = &mut consume => break result,
                result = &mut service => break result.and(Err(bad("replay service stopped"))),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if agent.operations.cancel_requested(operation) { break Err(cancellation_error()); }
                }
            }
        }
    };
    // Drop consumer/receiver and cancel replay BEFORE joining a worker that may
    // be blocked on either bounded bridge. No artifact release on cancellation.
    producer_guard
        .as_ref()
        .unwrap()
        .stop
        .store(true, Ordering::Release);
    let decoded = decoder.finish(result.is_ok());
    drop(producer_guard.take());
    result?;
    *runtime
        .live
        .replay
        .lock()
        .map_err(|_| bad("diagnostic replay lock"))? = decoded?;
    runtime.update_diagnostics(|s| {
        s.capture_complete = true;
        s.waiting_on = Some("publication_verification");
        s.resource_waiting = false;
        s.inflight_uploads = 0;
        s.active_upload_bytes = 0;
    })?;
    reporter.emit(agent, operation)?;
    // A fresh-start journal was buffered during capture. Seal its final bytes
    // once, before the final durable receipt/publication boundary.
    runtime
        .owner
        .lock()
        .map_err(|_| bad("owner lock"))?
        .release_unused_payloads()?;
    runtime
        .io
        .lock()
        .map_err(|_| bad("journal I/O lock"))?
        .held
        .sync()?;
    prepared
        .live_verified_packs
        .append(&mut runtime.live_verified_packs);
    {
        let mut o = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
        if o.checkpoint.completed.len() != state.jobs.len() {
            return Err(bad("missing complete file receipts"));
        }
        // Final capture and verified uploads must be durable before publication.
        o.persist()?;
        // All replay readers have joined. Durable receipts, not this runtime
        // accelerator, are the authority for publication and crash recovery.
        runtime.uploaded_by_hash = HashMap::new();
        for upload in &o.checkpoint.uploads {
            prepared.incremental += upload.pack.bytes;
            prepared
                .checksums
                .insert(upload.pack.pack_id.clone(), upload.pack.checksum.clone());
            prepared
                .pack_index
                .extend(upload.pack.entries.iter().cloned());
            prepared
                .new_pack_entries
                .extend(upload.pack.entries.iter().cloned());
        }
    }
    // Include complete parent entries selected by the actual captured manifest.
    for file in &prepared.manifest.files {
        for chunk in &file.chunks {
            if let Some(pack) = runtime.authority.parent.get(&chunk.hash) {
                prepared.pack_index.push((&pack.entry).into());
            }
        }
    }
    prepared.manifest.files.sort_by(|a, b| {
        (&a.logical_root, &a.relative_path).cmp(&(&b.logical_root, &b.relative_path))
    });
    prepared
        .pack_index
        .sort_by(|a, b| a.chunk_hash.cmp(&b.chunk_hash));
    prepared
        .pack_index
        .dedup_by(|a, b| a.chunk_hash == b.chunk_hash);
    let required = prepared
        .manifest
        .files
        .iter()
        .flat_map(|f| &f.chunks)
        .map(|c| (&c.hash, c.size))
        .collect::<BTreeMap<_, _>>();
    prepared
        .pack_index
        .retain(|e| required.contains_key(&e.chunk_hash));
    if prepared.pack_index.len() != required.len()
        || prepared
            .pack_index
            .iter()
            .any(|e| required.get(&e.chunk_hash) != Some(&u64::from(e.plaintext_len)))
    {
        return Err(bad("manifest has missing or mismatched chunk references"));
    }
    let (parent, _) = reporter
        .during(
            agent,
            operation,
            parent_references(
                agent,
                provider,
                master,
                prepared,
                operation,
                repository,
                max_entries,
            ),
        )
        .await?;
    if parent
        != runtime
            .journal
            .lock()
            .map_err(|_| bad("journal lock"))?
            .header()
            .parent
    {
        return Err(bad("parent changed before publication"));
    }
    reporter
        .during(
            agent,
            operation,
            native_parity::verify_reused_packs(provider, &prepared.pack_index, &[]),
        )
        .await?;
    crate::native_capture::validate_empty_complete(agent, operation, &prepared.manifest)?;
    let mode = restore_mode_for_backup(prepared.manifest.mode);
    noland_restore::embed_restore_plan(&mut prepared.manifest, mode);
    // Existing accept_prepared, current-head, publication guard, COMMITTED,
    // catalog and native completion checks remain in finish_prepared_backup.
    write_prepared_backup(agent, master, operation, prepared)?;
    crate::native_capture::seal_captured(agent, operation, master)?;
    runtime.update_diagnostics(|s| {
        s.waiting_on = Some("manifest_commit");
    })?;
    reporter.emit(agent, operation)
}
