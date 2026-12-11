// SPDX-License-Identifier: GPL-3.0-only
//! Production Windows V4/V5 capture: verified replay and bounded native pipeline overlap.
//! Retention oracle: No Land 6054cdf4d6223488f19a9a07ad10557b0b102b9f,
//! docker_upload/filesystem.rs::capture_files and docker_upload.rs::verify_reused_packs.
use super::*;
use noland_storage::retry_storage as rs;
use std::io::{Seek, SeekFrom};
#[path = "retry_bridge.rs"]
mod bridge;
#[path = "retry_native.rs"]
mod native;
#[path = "retry_pipeline.rs"]
mod overlap;
use native::{Inventory, Kind, NativeIo};
#[cfg(test)]
#[path = "retry_storage_tests.rs"]
mod tests;

const REFERENCE_LIMIT: u64 = 32768;
const MEMORY_LIMIT: u64 = 512 * 1024 * 1024;
const DISK_LIMIT: u64 = 4 * 1024 * 1024 * 1024;

fn digest<T: Serialize>(value: &T) -> Result<rs::Digest> {
    struct DigestWriter {
        hash: blake3::Hasher,
        bytes: usize,
    }
    impl Write for DigestWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.bytes = self
                .bytes
                .checked_add(bytes.len())
                .filter(|bytes| *bytes <= 32 * 1024 * 1024)
                .ok_or_else(|| {
                    std::io::Error::other("retry canonical document exceeds memory admission")
                })?;
            self.hash.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = DigestWriter {
        hash: blake3::Hasher::new(),
        bytes: 0,
    };
    serde_json::to_writer(&mut writer, value)?;
    Ok(*writer.hash.finalize().as_bytes())
}
fn stable_id(operation: Uuid, domain: &[u8]) -> Uuid {
    let mut hash = blake3::Hasher::new();
    hash.update(b"QuickSave Windows retry object v4\0");
    hash.update(operation.as_bytes());
    hash.update(domain);
    Uuid::from_bytes(hash.finalize().as_bytes()[..16].try_into().unwrap())
}
fn file_uuid(operation: Uuid, index: usize) -> Uuid {
    stable_id(operation, format!("file:{index}").as_bytes())
}
fn file_name(index: usize) -> String {
    format!("retry-file-{index:08x}.enc")
}
fn plan_name(id: Uuid) -> String {
    format!("retry-plan-{id}.enc")
}
fn upload_name(id: Uuid) -> String {
    format!("retry-upload-{id}.enc")
}
fn checksum(value: &str) -> Result<rs::Digest> {
    let value = value
        .strip_prefix("blake3:")
        .context("retry ciphertext hash lacks algorithm")?;
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "noncanonical retry ciphertext hash"
    );
    let mut out = [0; 32];
    for (i, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair)?, 16)?;
    }
    Ok(out)
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frozen {
    header: rs::Header,
    parent_entries: Vec<PackIndexEntry>,
    parent_sizes: BTreeMap<String, u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackPlan {
    operation: Uuid,
    id: Uuid,
    packs: Vec<BuiltPack>,
    identities: Vec<[u64; 3]>,
    references: Vec<(Uuid, u64)>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadReceipt {
    operation: Uuid,
    plan: PackPlan,
    plan_digest: rs::Digest,
}
struct UploadedAuthority {
    operation: Uuid,
    receipt_digest: rs::Digest,
    entries: BTreeMap<String, rs::PackReference>,
    packs: BTreeMap<String, u64>,
}
struct Authority {
    frozen: Frozen,
    parent: BTreeMap<String, rs::ExactEntry>,
    inventory: Arc<Mutex<Inventory>>,
    uploaded: Mutex<BTreeMap<Uuid, UploadedAuthority>>,
}
impl Authority {
    // Only call after native receipt authentication or durable publication.
    fn register_uploaded(&self, receipt: &UploadReceipt) -> Result<rs::Digest> {
        ensure!(
            receipt.operation == self.frozen.header.operation
                && receipt.plan.operation == receipt.operation
                && receipt.plan_digest == digest(&receipt.plan)?,
            "retry upload receipt binding changed"
        );
        let receipt_digest = digest(receipt)?;
        let mut entries = BTreeMap::new();
        let mut packs = BTreeMap::new();
        for built in &receipt.plan.packs {
            ensure!(
                packs.insert(built.pack_id.clone(), built.bytes).is_none(),
                "duplicate uploaded pack identity"
            );
            let ciphertext = rs::CiphertextIdentity {
                bytes: built.bytes,
                blake3: Some(checksum(&built.checksum)?),
            };
            for entry in &built.entries {
                ensure!(
                    entry.pack_id == built.pack_id,
                    "uploaded entry has foreign pack identity"
                );
                let reference = rs::PackReference {
                    repository: self.frozen.header.repository,
                    entry: entry.clone().into(),
                    ciphertext: ciphertext.clone(),
                };
                ensure!(
                    entries
                        .insert(entry.chunk_hash.clone(), reference)
                        .is_none(),
                    "ambiguous uploaded chunk authority"
                );
            }
        }
        let mut uploaded = self.uploaded.lock().map_err(poison)?;
        if let Some(existing) = uploaded.get(&receipt.plan.id) {
            ensure!(
                existing.receipt_digest == receipt_digest,
                "durable uploaded authority changed"
            );
        } else {
            uploaded.insert(
                receipt.plan.id,
                UploadedAuthority {
                    operation: receipt.operation,
                    receipt_digest,
                    entries,
                    packs,
                },
            );
        }
        Ok(receipt_digest)
    }
}
impl rs::BackingAuthority for Authority {
    fn verify(
        &self,
        header: &rs::Header,
        reference: &rs::ChunkReference,
    ) -> noland_state_core::Result<()> {
        (|| -> Result<()> {
            ensure!(
                header == &self.frozen.header,
                "retry authority header changed"
            );
            match &reference.backing {
                rs::Backing::LocalSlice { local } => {
                    let owner = self.inventory.lock().map_err(poison)?;
                    let (_file, _) = owner.verify_local(local)?;
                    ensure!(
                        local.seal == checksum(&reference.chunk_hash)?
                            && local.offset == 0
                            && local.object_bytes == u64::from(reference.plaintext_len),
                        "local retry reference seal mismatch"
                    );
                }
                rs::Backing::ParentPack { parent, pack } => {
                    ensure!(
                        Some(parent) == header.parent.as_ref()
                            && self.parent.get(&reference.chunk_hash) == Some(&pack.entry)
                            && self.frozen.parent_sizes.get(&pack.entry.pack_id)
                                == Some(&pack.ciphertext.bytes)
                            && pack.ciphertext.blake3.is_none(),
                        "retry parent differs from authenticated frozen full index"
                    );
                }
                rs::Backing::UploadedPack {
                    operation,
                    pack_plan,
                    upload_receipt,
                    pack,
                } => {
                    let uploaded = self.uploaded.lock().map_err(poison)?;
                    let receipt = uploaded
                        .get(pack_plan)
                        .context("retry upload lacks durable native receipt")?;
                    ensure!(
                        *operation == header.operation
                            && receipt.operation == *operation
                            && receipt.receipt_digest == *upload_receipt,
                        "retry upload receipt binding changed"
                    );
                    ensure!(
                        receipt.entries.get(&reference.chunk_hash) == Some(pack),
                        "retry upload does not contain the exact authenticated record"
                    );
                }
            }
            Ok(())
        })()
        .map_err(native_capture_error)
    }
}
// Persist conservative full-attempt reservations before provider restart. This
// survives process restart; core metrics additionally count actual callback bytes.
struct PersistentReplayProvider<'a> {
    provider: &'a dyn SharedStorageProvider,
    inventory: Arc<Mutex<Inventory>>,
    authority: Arc<Authority>,
    limit: u64,
}
struct MeteredReplay<'a> {
    inner: &'a dyn noland_storage::DownloadStreamConsumer,
    inventory: Arc<Mutex<Inventory>>,
    bytes: u64,
    limit: u64,
}
#[async_trait::async_trait]
impl noland_storage::DownloadStreamConsumer for MeteredReplay<'_> {
    async fn restart(&self) -> noland_state_core::Result<()> {
        // Every explicit restart is an additional conservative full attempt,
        // including an eager initial callback, matching the core meter.
        self.inventory
            .lock()
            .map_err(|_| StateError::Integrity("native retry inventory poisoned".into()))?
            .reserve_remote_attempt(self.bytes, self.limit)
            .map_err(native_capture_error)?;
        self.inner.restart().await
    }
    async fn write(&self, bytes: &[u8]) -> noland_state_core::Result<()> {
        self.inner.write(bytes).await
    }
    async fn finish(&self) -> noland_state_core::Result<()> {
        self.inner.finish().await
    }
}
impl PersistentReplayProvider<'_> {
    async fn stream(
        &self,
        key: &noland_storage::RemoteKey,
        consumer: &dyn noland_storage::DownloadStreamConsumer,
    ) -> noland_state_core::Result<()> {
        if !self.provider.supports_streaming_downloads() {
            return Err(StateError::Integrity(
                "retry requires direct provider streaming".into(),
            ));
        }
        let expected = (|| -> Result<u64> {
            let id = key
                .as_str()
                .rsplit('/')
                .next()
                .and_then(|name| name.strip_suffix(".pack"))
                .context("retry provider key is not a pack")?;
            ensure!(
                noland_storage::RemoteKey::new(noland_state_core::pack_key(id)) == *key,
                "retry provider key is not canonical"
            );
            if let Some(bytes) = self.authority.frozen.parent_sizes.get(id) {
                return Ok(*bytes);
            }
            self.authority
                .uploaded
                .lock()
                .map_err(poison)?
                .values()
                .find_map(|receipt| receipt.packs.get(id).copied())
                .context("retry provider key lacks authenticated ciphertext extent")
        })()
        .map_err(native_capture_error)?;
        let meta = self
            .provider
            .stat(key)
            .await?
            .ok_or_else(|| StateError::Integrity("retry pack missing".into()))?;
        if meta.key != *key
            || meta.size != expected
            || meta.size > noland_state_core::constants::PACK_MAX
        {
            return Err(StateError::Integrity(
                "retry remote object extent changed".into(),
            ));
        }
        self.inventory
            .lock()
            .map_err(|_| StateError::Integrity("native retry inventory poisoned".into()))?
            .reserve_remote_attempt(meta.size, self.limit)
            .map_err(native_capture_error)?;
        let metered = MeteredReplay {
            inner: consumer,
            inventory: Arc::clone(&self.inventory),
            bytes: meta.size,
            limit: self.limit,
        };
        self.provider
            .download_stream_observed(key, Path::new(""), &metered, None)
            .await
    }
}
struct Owner {
    journal: rs::Journal,
    io: NativeIo,
    known: BTreeMap<String, (Uuid, u64)>,
    local_refs: BTreeMap<String, BTreeSet<(Uuid, u64)>>,
}
impl Owner {
    fn new(journal: rs::Journal, io: NativeIo) -> Self {
        Self {
            journal,
            io,
            known: BTreeMap::new(),
            local_refs: BTreeMap::new(),
        }
    }
    fn remember(&mut self, reference: &rs::ChunkReference) {
        let coordinates = (reference.file, reference.ordinal);
        self.known.insert(reference.chunk_hash.clone(), coordinates);
        if reference.backing.local().is_some() {
            self.local_refs
                .entry(reference.chunk_hash.clone())
                .or_default()
                .insert(coordinates);
        }
    }
    fn index_files(&mut self, plan: &FrozenPlan) -> Result<()> {
        let Work::Upload { files, .. } = &plan.work else {
            bail!("retry plan kind changed")
        };
        for index in 0..files.len() {
            let file = file_uuid(plan.operation, index);
            let (count, _) = self.io.inventory.lock().map_err(poison)?.tail(file);
            for ordinal in 0..count {
                let token = self
                    .journal
                    .replay_ref(file, ordinal)
                    .map_err(source_error)?;
                self.remember(token.reference());
            }
        }
        Ok(())
    }
    fn capture(&mut self, reference: rs::ChunkReference, authority: &Authority) -> Result<()> {
        self.io.stage_capture_tail(&reference)?;
        let captured = self
            .journal
            .capture(reference.clone(), authority, &mut self.io);
        // Core validation can return before JournalIo consumes the staged tail.
        // Never let the next backing transition inherit a rejected capture's tail.
        self.io.clear_capture_tail();
        captured.map_err(source_error)?;
        self.remember(&reference);
        Ok(())
    }
}

// The header-only phase has no payload owner yet. Reserve its metadata envelope
// before creation; Inventory reconstructs that same operation's live charges at
// the handoff, before starting any producer/cache/pack allocation.
fn initial_document<T: Serialize>(
    directory: &ReceiptDirectory,
    master: &MasterKey,
    operation: Uuid,
    name: &str,
    document: &T,
    allowed: &[&str],
) -> Result<()> {
    digest(document)?;
    let entries = directory.entries()?;
    ensure!(
        entries
            .iter()
            .all(|entry| !entry.is_directory && allowed.contains(&entry.relative_path.as_str())),
        "unrecognized pre-header artifacts retained; refusing a new retry layout"
    );
    let budget = rs::DiskBudget::new(operation, DISK_LIMIT, frozen_limits().max_artifacts)
        .map_err(source_error)?;
    let mut charge = budget
        .reserve(
            stable_id(operation, b"journal"),
            rs::DiskKind::Journal,
            native::METADATA_RESERVATION,
        )
        .map_err(source_error)?;
    let mut allocated = 0u64;
    for entry in entries {
        allocated += native::allocation(&directory.read_file(&entry.relative_path)?.0)?.max(4096);
    }
    ensure!(
        allocated < native::METADATA_RESERVATION / 2,
        "initial retry metadata admission exhausted"
    );
    charge.reconcile(allocated).map_err(source_error)?;
    let result = write_document(directory, name, master, operation, document);
    if let Ok((file, _)) = directory.read_file(name) {
        charge
            .reconcile(allocated + native::allocation(&file)?.max(4096))
            .map_err(source_error)?;
    }
    result
}
pub(super) fn write_header(
    directory: &ReceiptDirectory,
    master: &MasterKey,
    header: &Header,
) -> Result<()> {
    ensure!(
        matches!(
            header.capture_layout,
            CaptureLayout::RetryStorageV4 | CaptureLayout::RetryStorageV5
        ),
        "new retry header layout mismatch"
    );
    initial_document(
        directory,
        master,
        header.operation,
        "header.enc",
        header,
        &[],
    )
}
fn policy_digest() -> Result<rs::Digest> {
    digest(&(
        "windows-retry-storage-v4",
        noland_state_core::StorageFormatConfig::default(),
        "fastcdc-v1/blake3/NLPK-v2/zstd-level-1/compression-hint-source-6054cdf4",
        "validated_stable_files_not_application_atomic",
        "volume_file_id_stamp",
        1u32,
    ))
}
fn frozen_limits() -> rs::Limits {
    rs::Limits {
        disk_bytes: DISK_LIMIT,
        memory_bytes: MEMORY_LIMIT,
        cache_bytes: 2 * (noland_state_core::constants::PACK_MAX + 128 * 1024),
        cache_packs: 2,
        workers: 1,
        queued_requests: 1,
        max_references: REFERENCE_LIMIT,
        max_artifacts: 8193,
        remote_bytes: 128 * 1024 * 1024 * 1024,
    }
}
fn layout_limits(layout: CaptureLayout) -> rs::Limits {
    let mut limits = frozen_limits();
    if matches!(layout, CaptureLayout::RetryStorageV5) {
        limits.disk_bytes = 8 * 1024 * 1024 * 1024;
        limits.memory_bytes = 768 * 1024 * 1024;
        limits.workers = 2;
        limits.queued_requests = 2;
    }
    limits
}
fn layout_policy(layout: CaptureLayout) -> Result<rs::Digest> {
    if matches!(layout, CaptureLayout::RetryStorageV5) {
        digest(&(
            "windows-retry-storage-v5-overlap",
            policy_digest()?,
            2u32,
            2u32,
            3u32,
        ))
    } else {
        policy_digest()
    }
}
async fn freeze(
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    plan: &FrozenPlan,
    directory: &ReceiptDirectory,
    old: &Header,
) -> Result<Frozen> {
    let Work::Upload {
        files, metadata, ..
    } = &plan.work
    else {
        bail!("retry capture kind mismatch")
    };
    ensure!(
        files.len().saturating_add(metadata.len()) <= REFERENCE_LIMIT as usize
            && old.inherited.len() <= REFERENCE_LIMIT as usize,
        "retry source/parent index exceeds frozen memory admission"
    );
    let scope = digest(plan)?;
    let provider_identity = rs::provider_binding(provider).map_err(source_error)?;
    let repository = digest(&(
        plan.provider.as_str(),
        plan.storage.as_str(),
        provider_identity,
    ))?;
    if let Some(frozen) =
        read_document::<Frozen>(directory, "retry-header.enc", master, plan.operation)?
    {
        ensure!(
            frozen.header.operation == plan.operation
                && frozen.header.scope_digest == scope
                && frozen.header.native_authority_digest == scope
                && frozen.header.repository == repository
                && frozen.header.provider_identity == provider_identity
                && frozen.header.key_binding == rs::replay_key_binding(master)
                && frozen.header.revision == 0
                && frozen.header.capture_policy_digest == layout_policy(old.capture_layout)?
                && frozen.header.limits == layout_limits(old.capture_layout)
                && frozen.header.replay_policy == rs::ReplayPolicy::VerifiedRemotePrefix
                && frozen.header.parent.as_ref().map(|p| p.bundle) == old.parent
                && digest(&frozen.parent_entries)? == digest(&old.inherited)?,
            "original retry policy/plan/repository changed"
        );
        frozen.header.validate().map_err(source_error)?;
        return Ok(frozen);
    }
    ensure!(
        provider.supports_streaming_downloads(),
        "retry storage requires authorized direct streaming downloads"
    );
    let Work::Upload { app, .. } = &plan.work else {
        bail!("retry capture kind mismatch")
    };
    let parent = match old.parent {
        Some(bundle) => {
            let manifest = read_committed_manifest(provider, master, app, bundle)
                .await
                .map_err(source_error)?;
            Some(rs::ParentBinding {
                bundle,
                commit: manifest.commit_id,
                manifest_digest: digest(&manifest)?,
                index_digest: digest(&old.inherited)?,
            })
        }
        None => None,
    };
    let mut parent_sizes = BTreeMap::new();
    for entry in &old.inherited {
        referenced_record_end(entry)?;
        if !parent_sizes.contains_key(&entry.pack_id) {
            let key = noland_storage::RemoteKey::new(noland_state_core::pack_key(&entry.pack_id));
            let meta = provider
                .stat(&key)
                .await
                .map_err(source_error)?
                .context("frozen parent pack missing")?;
            ensure!(
                meta.key == key && meta.size <= noland_state_core::constants::PACK_MAX,
                "frozen parent pack inventory mismatch"
            );
            parent_sizes.insert(entry.pack_id.clone(), meta.size);
        }
        ensure!(
            parent_sizes[&entry.pack_id] >= entry.record_end().map_err(source_error)?,
            "frozen parent pack truncated"
        );
    }
    let header = rs::Header {
        format: rs::FORMAT.into(),
        operation: plan.operation,
        revision: 0,
        scope_digest: scope,
        native_authority_digest: scope,
        repository,
        provider_identity,
        key_binding: rs::replay_key_binding(master),
        parent,
        capture_policy_digest: layout_policy(old.capture_layout)?,
        replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
        limits: layout_limits(old.capture_layout),
    };
    header.validate().map_err(source_error)?;
    let frozen = Frozen {
        header,
        parent_entries: old.inherited.clone(),
        parent_sizes,
    };
    initial_document(
        directory,
        master,
        plan.operation,
        "retry-header.enc",
        &frozen,
        &["header.enc"],
    )?;
    Ok(frozen)
}

pub(super) async fn publication_guard(
    provider: &dyn SharedStorageProvider,
    master: &MasterKey,
    plan: &FrozenPlan,
    directory: &Arc<ReceiptDirectory>,
    path: &Path,
    prepared: bool,
) -> Result<()> {
    let Some(header) = read_document::<Header>(directory, "header.enc", master, plan.operation)?
    else {
        ensure!(
            read_document::<Frozen>(directory, "retry-header.enc", master, plan.operation)?
                .is_none(),
            "retry publication lost the original layout header"
        );
        return Ok(());
    };
    if !matches!(
        header.capture_layout,
        CaptureLayout::RetryStorageV4 | CaptureLayout::RetryStorageV5
    ) {
        return Ok(());
    }
    let frozen: Frozen = read_document(directory, "retry-header.enc", master, plan.operation)?
        .context("retry publication lacks frozen authority")?;
    frozen.header.validate().map_err(source_error)?;
    ensure!(
        frozen.header.operation == plan.operation
            && frozen.header.scope_digest == digest(plan)?
            && frozen.header.repository
                == digest(&(
                    plan.provider.as_str(),
                    plan.storage.as_str(),
                    frozen.header.provider_identity
                ))?
            && frozen.header.native_authority_digest == frozen.header.scope_digest
            && frozen.header.capture_policy_digest == layout_policy(header.capture_layout)?
            && frozen.header.limits == layout_limits(header.capture_layout)
            && frozen.header.revision == 0
            && frozen.header.replay_policy == rs::ReplayPolicy::VerifiedRemotePrefix
            && frozen.header.parent.as_ref().map(|parent| parent.bundle) == header.parent
            && frozen.header.provider_identity
                == rs::provider_binding(provider).map_err(source_error)?
            && frozen.header.key_binding == rs::replay_key_binding(master),
        "retry publication authority changed"
    );
    let inventory = Inventory::open(Arc::clone(directory), path, master, &frozen.header)?;
    if prepared {
        inventory.require_settled_journal()?;
    }
    let Work::Upload {
        app,
        bundle,
        commit,
        ..
    } = &plan.work
    else {
        bail!("retry publication kind mismatch")
    };
    let catalog = load_catalog(provider, master).await.map_err(source_error)?;
    let selected = catalog
        .apps
        .iter()
        .find(|candidate| &candidate.app_id == app);
    let head = selected.map(|entry| entry.latest_bundle_id);
    // Idempotent completion after our own catalog publication is not a rebase.
    let own_committed = head == Some(*bundle)
        && selected.is_some_and(|entry| {
            entry
                .bundles
                .iter()
                .any(|b| b.bundle_id == *bundle && b.commit_id == *commit)
        });
    ensure!(
        own_committed || head == header.parent,
        "parent selection changed; freeze a new revision"
    );
    if let Some(parent) = &frozen.header.parent {
        ensure!(
            selected.is_some_and(|entry| entry.bundles.iter().any(|bundle| bundle.bundle_id
                == parent.bundle
                && bundle.commit_id == parent.commit)),
            "frozen parent commit differs from authenticated catalog lineage"
        );
        ensure!(
            !noland_storage::bundle_is_deleted(provider, master, parent.bundle)
                .await
                .map_err(source_error)?,
            "original retry parent was deleted"
        );
        let manifest = read_committed_manifest(provider, master, app, parent.bundle)
            .await
            .map_err(source_error)?;
        ensure!(
            manifest.commit_id == parent.commit && digest(&manifest)? == parent.manifest_digest,
            "original authenticated parent manifest changed"
        );
        let entries = if frozen.parent_entries.is_empty()
            && manifest.files.iter().all(|f| f.chunks.is_empty())
        {
            Vec::new()
        } else {
            noland_storage::read_pack_index(provider, master, app, parent.bundle)
                .await
                .map_err(source_error)?
        };
        ensure!(
            digest(&entries)? == parent.index_digest,
            "original authenticated parent index changed"
        );
    }
    Ok(())
}

pub(super) fn persist_prepared(
    directory: &Arc<ReceiptDirectory>,
    path: &Path,
    master: &MasterKey,
    plan: &FrozenPlan,
    prepared: &Prepared,
) -> Result<()> {
    let frozen: Frozen = read_document(directory, "retry-header.enc", master, plan.operation)?
        .context("retry preparation lost its frozen header")?;
    ensure!(
        frozen.header.scope_digest == digest(plan)?,
        "retry prepared plan changed"
    );
    let mut inventory = Inventory::open(Arc::clone(directory), path, master, &frozen.header)?;
    inventory.require_settled_journal()?;
    inventory.write_receipt("prepared.enc", prepared)
}

pub(super) async fn capture<T: SharedStorageProvider>(
    inner: &Arc<Inner>,
    job: &Job,
    provider: &CheckedProvider<T>,
    directory: &Arc<ReceiptDirectory>,
    path: &Path,
    header: &Header,
) -> Result<(Vec<ManifestFile>, BTreeMap<String, PackIndexEntry>, u64)> {
    let frozen = freeze(provider, &job.access.master, &job.plan, directory, header).await?;
    publication_guard(
        provider,
        &job.access.master,
        &job.plan,
        directory,
        path,
        false,
    )
    .await?;
    // Admit the core PLUS producer/chunker, pack codec, channel, provider and stacks.
    let memory = frozen
        .header
        .limits
        .core_memory_bound()
        .context("retry memory bound overflow")?
        .checked_add(overlap::host_memory(&frozen.header))
        .context("retry host memory bound overflow")?;
    ensure!(
        memory <= frozen.header.limits.memory_bytes
            && quicksave_platform::windows_available_memory_bytes()
                .is_some_and(|available| available >= memory),
        "insufficient aggregate memory for frozen Windows retry policy"
    );
    let inventory = Arc::new(Mutex::new(Inventory::open(
        Arc::clone(directory),
        path,
        &job.access.master,
        &frozen.header,
    )?));
    let mut secret = (directory.authority)(
        &[
            b"QuickSave Windows retry journal native key v4\0".as_slice(),
            job.plan.operation.as_bytes(),
        ]
        .concat(),
    )?;
    let mut io = NativeIo::new(Arc::clone(&inventory))?;
    let key = rs::JournalKey::from_native_secret(&secret);
    secret.fill(0);
    let journal = io.recover_or_create(frozen.header.clone(), key)?;
    let mut owned = Owner::new(journal, io);
    owned.index_files(&job.plan)?;
    let owner = Arc::new(Mutex::new(owned));
    inventory
        .lock()
        .map_err(poison)?
        .release_recovered_caches()?;
    let parent = frozen
        .parent_entries
        .iter()
        .map(|e| (e.chunk_hash.clone(), rs::ExactEntry::from(e.clone())))
        .collect::<BTreeMap<_, _>>();
    ensure!(
        parent.len() == frozen.parent_entries.len(),
        "ambiguous frozen retry parent index"
    );
    let authority = Arc::new(Authority {
        frozen,
        parent,
        inventory: Arc::clone(&inventory),
        uploaded: Mutex::new(BTreeMap::new()),
    });
    // Plain SQLite completion bits are scheduling hints, not authenticated backing
    // authority. Only our native receipt may skip an immutable upload on restart.
    let session = PackUploadSession::new(provider, None, None);

    let recovery_progress = || {
        if let Some(value) = progress_snapshot(
            header.capture_layout,
            &authority,
            rs::ReplayMetrics::default(),
        )? {
            record_progress_detail(&inner.db, job.plan.operation, "retry_storage", value)?;
        }
        Ok(())
    };
    recovery_progress()?;
    let plans = recovery_plans(&authority, &job.access.master, path)?;
    let mut packed_bytes = 0;
    let mut index = header
        .inherited
        .iter()
        .map(|entry| (entry.chunk_hash.clone(), entry.clone()))
        .collect::<BTreeMap<_, _>>();
    // Finish original immutable pack plans before any new capture allocation.
    overlap::drain_recovered(
        plans,
        &owner,
        &authority,
        path,
        provider,
        &session,
        &provider.check,
        &mut index,
        &mut packed_bytes,
        recovery_progress,
    )
    .await?;
    let stop = Arc::new(AtomicBool::new(false));
    let capacity = overlap::wave_slots(&authority.frozen.header);
    let (send, receive) = mpsc::channel(capacity);
    let capture_io = Arc::new(CaptureIo::default());
    let context = Arc::new(Producer {
        plan: Arc::clone(&job.plan),
        master: job.access.master.clone(),
        owner: Arc::clone(&owner),
        authority: Arc::clone(&authority),
        path: path.to_owned(),
        stop,
        check: Arc::clone(&provider.check),
        io: Arc::clone(&capture_io),
        send: send.downgrade(),
        gate: overlap::WaveGate::new(capacity),
    });
    let (files, _, metrics) = overlap::drive(
        context,
        send,
        receive,
        provider,
        &session,
        &mut index,
        &mut packed_bytes,
        |count, metrics| {
            record_progress_detail(
                &inner.db,
                job.plan.operation,
                "local_capture",
                capture_io.value(),
            )?;
            if let Some(mut value) = progress_snapshot(header.capture_layout, &authority, metrics)?
            {
                value["fresh_source_bytes"] = json!(capture_io.read_bytes.load(Ordering::Relaxed));
                record_progress_detail(&inner.db, job.plan.operation, "retry_storage", value)?;
            }
            inner.progress(
                job.plan.operation,
                "capturing_and_uploading",
                count as u64,
                None,
                "files",
            )
        },
    )
    .await?;
    record_progress_detail(
        &inner.db,
        job.plan.operation,
        "local_capture",
        capture_io.value(),
    )?;
    if let Some(mut value) = progress_snapshot(header.capture_layout, &authority, metrics)? {
        value["fresh_source_bytes"] = json!(capture_io.read_bytes.load(Ordering::Relaxed));
        record_progress_detail(&inner.db, job.plan.operation, "retry_storage", value)?;
    }
    let Work::Upload {
        files: expected, ..
    } = &job.plan.work
    else {
        unreachable!()
    };
    ensure!(
        files.len() == expected.len(),
        "retry producer did not complete every frozen file"
    );
    Ok((files, index, packed_bytes))
}
fn progress_snapshot(
    layout: CaptureLayout,
    authority: &Authority,
    metrics: rs::ReplayMetrics,
) -> Result<Option<Value>> {
    // Telemetry must not block provider polling behind a native durability barrier.
    let inventory = match authority.inventory.try_lock() {
        Ok(inventory) => inventory,
        Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
        Err(std::sync::TryLockError::Poisoned(error)) => return Err(poison(error)),
    };
    let usage = inventory.budget.usage();
    Ok(Some(json!({
        "format":layout, "replay_policy":"verified_remote_prefix",
        "limits":authority.frozen.header.limits,
        "replay_remote_bytes":metrics.replay_remote_bytes, "replay_local_bytes":metrics.replay_local_bytes,
        "cache_hits":metrics.cache_hits, "downloads":metrics.downloads,
        "disk_charged_bytes":usage.charged, "disk_peak_bytes":usage.peak,
        "disk_reserved_unwritten_bytes":usage.reserved_unwritten,
        "remote_reserved_bytes":inventory.remote_reserved(),
    })))
}
fn collect_index(
    plan: &PackPlan,
    index: &mut BTreeMap<String, PackIndexEntry>,
    bytes: &mut u64,
) -> Result<()> {
    for pack in &plan.packs {
        *bytes = bytes
            .checked_add(pack.bytes)
            .context("retry pack byte count overflow")?;
        for entry in &pack.entries {
            ensure!(
                index.len() < MAX_CHUNKS || index.contains_key(&entry.chunk_hash),
                "retry index bound exceeded"
            );
            index.insert(entry.chunk_hash.clone(), entry.clone());
        }
    }
    Ok(())
}
fn recovery_plans(authority: &Authority, master: &MasterKey, path: &Path) -> Result<Vec<PackPlan>> {
    let (directory, ids) = {
        let inventory = authority.inventory.lock().map_err(poison)?;
        (
            Arc::clone(&inventory.directory),
            inventory
                .objects()
                .filter_map(|(id, object)| {
                    (object.kind == Kind::Pack).then_some((
                        *id,
                        object.identity.is_some(),
                        object.released,
                    ))
                })
                .collect::<Vec<_>>(),
        )
    };
    let operation = authority.frozen.header.operation;
    let mut plans = Vec::new();
    for (id, sealed, released) in ids {
        let receipt =
            read_document::<UploadReceipt>(&directory, &upload_name(id), master, operation)?;
        let Some(plan) = read_document::<PackPlan>(&directory, &plan_name(id), master, operation)?
        else {
            ensure!(
                receipt.is_none(),
                "retry upload receipt lost its immutable plan"
            );
            // An interrupted, unclaimed pack reservation remains charged if present.
            continue;
        };
        ensure!(
            sealed && (!released || receipt.is_some()),
            "retry pack plan lost its native seal or durable release authority"
        );
        ensure!(
            plan.id == id,
            "recovered retry plan changed inventory owner"
        );
        validate_pack_plan(&plan, operation, path)?;
        if let Some(receipt) = receipt {
            ensure!(
                receipt.plan_digest == digest(&plan)?,
                "original durable upload plan changed"
            );
            authority.register_uploaded(&receipt)?;
        }
        plans.push(plan);
    }
    // Index ALL durable authorities before transitions: an alias may already
    // refer to another plan, regardless of native inventory UUID ordering.
    Ok(plans)
}
fn validate_pack_plan(plan: &PackPlan, operation: Uuid, path: &Path) -> Result<()> {
    ensure!(
        plan.operation == operation
            && plan.identities.len() == plan.packs.len()
            && !plan.id.is_nil()
            && !plan.packs.is_empty()
            && plan.packs.len() <= WAVE_PACK_SLOTS
            && plan.references.len() <= MAX_WAVE_CHUNKS,
        "native retry pack plan changed"
    );
    let mut bytes = 0u64;
    let mut ids = BTreeSet::new();
    for pack in &plan.packs {
        bytes = bytes
            .checked_add(pack.bytes)
            .context("retry pack plan byte count overflow")?;
        ensure!(
            bytes <= MAX_WAVE_PACK_BYTES
                && pack.bytes <= noland_state_core::constants::PACK_MAX
                && ids.insert(&pack.pack_id),
            "retry pack plan exceeds frozen wave admission"
        );
        ensure!(
            Uuid::parse_str(&pack.pack_id).is_ok_and(|id| id.to_string() == pack.pack_id)
                && pack.path
                    == path
                        .join(format!("retry-packs-{}", plan.id))
                        .join(format!("{}.pack", pack.pack_id)),
            "native retry pack plan contains a foreign artifact path"
        );
    }
    Ok(())
}
fn pin_recovered(
    plan: &PackPlan,
    authority: &Authority,
    path: &Path,
    check: &Check,
) -> Result<(noland_cas::native::PrivateRoot, Vec<File>)> {
    let (root, directory) = {
        let inventory = authority.inventory.lock().map_err(poison)?;
        (
            inventory.verify_pack_directory(plan.id)?,
            Arc::clone(&inventory.directory),
        )
    };
    let mut pins = Vec::new();
    for (pack, proof) in plan.packs.iter().zip(&plan.identities) {
        check()?;
        let name = pack
            .path
            .strip_prefix(path)?
            .to_str()
            .context("retry pack path encoding")?
            .replace('\\', "/");
        pins.push(native::pin_ciphertext(
            &directory,
            &name,
            *proof,
            pack,
            || check().map_err(source_error),
        )?);
    }
    root.check().map_err(source_error)?;
    Ok((root, pins))
}

fn complete_uploaded(
    plan: &PackPlan,
    pins: Vec<File>,
    owner: &Arc<Mutex<Owner>>,
    authority: &Authority,
    path: &Path,
) -> Result<()> {
    let receipt = UploadReceipt {
        operation: plan.operation,
        plan: plan.clone(),
        plan_digest: digest(plan)?,
    };
    authority
        .inventory
        .lock()
        .map_err(poison)?
        .write_receipt(&upload_name(plan.id), &receipt)?;
    let receipt_digest = authority.register_uploaded(&receipt)?;
    drop(pins);
    accept_uploaded(plan, receipt_digest, owner, authority, path)
}
fn accept_uploaded(
    plan: &PackPlan,
    receipt_digest: rs::Digest,
    owner: &Arc<Mutex<Owner>>,
    authority: &Authority,
    path: &Path,
) -> Result<()> {
    let operation = authority.frozen.header.operation;
    let entries = plan
        .packs
        .iter()
        .flat_map(|pack| {
            pack.entries
                .iter()
                .map(move |entry| (entry.chunk_hash.as_str(), (pack, entry)))
        })
        .collect::<BTreeMap<_, _>>();
    let mut owned = owner.lock().map_err(poison)?;

    // Capture and alias promotion share the journal-owner lock. A later wave
    // cannot resurrect a local object between lookup, transition and release.
    let mut references = plan.references.iter().copied().collect::<BTreeSet<_>>();
    for entry in plan.packs.iter().flat_map(|pack| &pack.entries) {
        if let Some(aliases) = owned.local_refs.get(&entry.chunk_hash) {
            references.extend(aliases);
        }
    }
    for (file, ordinal) in &references {
        let old = owned
            .journal
            .replay_ref(*file, *ordinal)
            .map_err(source_error)?;
        let reference = old.reference();
        let &(pack, entry) = entries
            .get(reference.chunk_hash.as_str())
            .context("native uploaded plan omitted original chunk")?;
        let backing = rs::Backing::UploadedPack {
            operation,
            pack_plan: plan.id,
            upload_receipt: receipt_digest,
            pack: rs::PackReference {
                repository: authority.frozen.header.repository,
                entry: entry.clone().into(),
                ciphertext: rs::CiphertextIdentity {
                    bytes: pack.bytes,
                    blake3: Some(checksum(&pack.checksum)?),
                },
            },
        };
        if reference.backing.local().is_some() {
            let Owner { journal, io, .. } = &mut *owned;
            journal
                .transition_uploaded(&old, backing, authority, io)
                .map_err(source_error)?;
        } else if reference.backing != backing {
            // A prior durable plan may already have promoted this shared chunk.
            // Keep that original backing; never rewrite a remote reference.
            rs::BackingAuthority::verify(authority, owned.journal.header(), reference)
                .map_err(source_error)?;
        }
        drop(old);
    }
    for entry in plan.packs.iter().flat_map(|pack| &pack.entries) {
        owned.local_refs.remove(&entry.chunk_hash);
    }
    drop(owned);
    release_retired_locals(owner, authority)?;
    authority
        .inventory
        .lock()
        .map_err(poison)?
        .release_pack(plan, path)?;
    Ok(())
}
fn release_retired_locals(owner: &Arc<Mutex<Owner>>, authority: &Authority) -> Result<()> {
    let mut owned = owner.lock().map_err(poison)?;
    // Include objects from transitions completed before a crash. Never release
    // an unrelated reservation or a local object still referenced by another file.
    let local_ids = authority
        .inventory
        .lock()
        .map_err(poison)?
        .objects()
        .filter_map(|(id, object)| (object.kind == Kind::Local && !object.released).then_some(*id))
        .collect::<Vec<_>>();
    for id in local_ids {
        if let Ok(permit) = owned.journal.release_permit(id) {
            authority
                .inventory
                .lock()
                .map_err(poison)?
                .release_local(&permit)?;
        }
    }
    Ok(())
}

enum RetryEvent {
    Wave(overlap::PendingWave),
    File(FileReceipt),
    Failure,
}
struct Producer {
    plan: Arc<FrozenPlan>,
    master: MasterKey,
    owner: Arc<Mutex<Owner>>,
    authority: Arc<Authority>,
    path: PathBuf,
    stop: Arc<AtomicBool>,
    check: Check,
    io: Arc<CaptureIo>,
    send: mpsc::WeakSender<RetryEvent>,
    gate: Arc<overlap::WaveGate>,
}
impl Producer {
    fn check(&self) -> Result<()> {
        ensure!(
            !self.stop.load(Ordering::Acquire),
            "native retry capture stopped"
        );
        (self.check)().map_err(source_error)
    }
    fn send_event(&self, event: RetryEvent) -> Result<()> {
        self.check()?;
        self.send
            .upgrade()
            .context("retry consumer stopped")?
            .blocking_send(event)
            .map_err(|_| anyhow::anyhow!("retry consumer stopped"))
    }
    fn open_work(
        &self,
        index: usize,
    ) -> Result<Option<(File, FileStamp, noland_snapshot::WindowsMetadata)>> {
        self.check()?;
        let Work::Upload { roots, files, .. } = &self.plan.work else {
            bail!("retry capture kind mismatch")
        };
        let directory = Arc::clone(&self.authority.inventory.lock().map_err(poison)?.directory);
        if read_document::<FileReceipt>(
            &directory,
            &file_name(index),
            &self.master,
            self.plan.operation,
        )?
        .is_some()
        {
            return Ok(None);
        }
        let expected = &files[index];
        let approved = roots
            .iter()
            .find(|root| root.logical == expected.root)
            .context("retry source root missing")?;
        let root = SafeRoot::open(&approved.path)?;
        ensure!(
            root.identity()? == approved.identity,
            "retry root identity changed"
        );
        let held = capture::read_source_payload(&root, &expected.relative)?;
        ensure!(
            held.1 == expected.stamp,
            "uncaptured native file changed; freeze a new revision"
        );
        Ok(Some(held))
    }
    fn run(
        self: &Arc<Self>,
        mut replay: rs::ReplayWorker,
        indices: impl Iterator<Item = usize>,
        sources: &dyn Fn(
            usize,
        )
            -> Result<Option<(File, FileStamp, noland_snapshot::WindowsMetadata)>>,
    ) -> Result<()> {
        let Work::Upload {
            roots,
            files,
            capture_scope,
            ..
        } = &self.plan.work
        else {
            bail!("retry capture kind mismatch")
        };
        let mut handles = BTreeMap::new();
        for root in roots {
            let handle = SafeRoot::open(&root.path)?;
            ensure!(
                handle.identity()? == root.identity,
                "retry root identity changed"
            );
            handles.insert(root.logical.clone(), handle);
        }
        let mut permit = Some(self.gate.acquire(&self.stop, &self.check)?);
        let mut pending = Vec::new();
        let mut pending_bytes = 0;
        let mut completed = Vec::new();
        let mut direct = noland_cas::direct::DirectReader::default();
        for index in indices {
            let expected = &files[index];
            self.check()?;
            let file_id = file_uuid(self.plan.operation, index);
            let directory = Arc::clone(&self.authority.inventory.lock().map_err(poison)?.directory);
            if let Some(receipt) = read_document::<FileReceipt>(
                &directory,
                &file_name(index),
                &self.master,
                self.plan.operation,
            )? {
                verify_file_receipt(&receipt, expected, index, &self.plan)?;

                self.flush(&mut pending, &mut permit)?;
                pending_bytes = 0;
                self.publish_completed(&mut completed)?;
                self.io
                    .completed_receipt_bytes
                    .fetch_add(receipt.file.size, Ordering::Relaxed);
                self.send_event(RetryEvent::File(receipt))?;
                continue;
            }
            let root = handles
                .get(&expected.root)
                .context("retry source root missing")?;
            let (mut source, stamp, native_before) =
                sources(index)?.context("retry held source missing")?;
            ensure!(
                stamp == expected.stamp,
                "uncaptured native file changed; freeze a new revision"
            );
            capture::verify_source_payload(
                root,
                &expected.relative,
                &source,
                &stamp,
                &native_before,
            )?;
            let (prefix_count, prefix_bytes) = self
                .authority
                .inventory
                .lock()
                .map_err(poison)?
                .tail(file_id);
            ensure!(
                prefix_bytes <= expected.size,
                "recorded prefix exceeds original frozen file"
            );
            source.seek(SeekFrom::Start(prefix_bytes))?;
            let tokens = (0..prefix_count).map(|ordinal| {
                self.owner
                    .lock()
                    .map_err(|_| StateError::Integrity("native retry owner poisoned".into()))?
                    .journal
                    .replay_ref(file_id, ordinal)
            });
            let prefix = replay.reader(file_id, prefix_count, prefix_bytes, tokens);
            // A frozen expected hash or a matching Windows stamp is not proof
            // that this live file is unchanged (including mapped writes). Reuse
            // only native same-operation receipts or exact freshly hashed chunks.
            let input = prefix.chain(CountedSource {
                source: &mut source,
                bytes: &self.io.read_bytes,
                check: self,
            });
            let mut ordinal = 0u64;
            let mut offset = 0u64;
            let result = direct
                .capture(
                    input,
                    expected.size,
                    REFERENCE_LIMIT as usize,
                    &AtomicU64::new(0),
                    |chunk, bytes| {
                        (|| -> Result<()> {
                            self.check()?;
                            let token = self.capture_chunk(
                                file_id,
                                ordinal,
                                offset,
                                prefix_count,
                                chunk,
                                bytes,
                            )?;
                            if token.reference().backing.local().is_some() {
                                pending.push(token);
                                pending_bytes += chunk.size;
                                if pending_bytes >= WAVE_BYTES || pending.len() == MAX_WAVE_CHUNKS {
                                    self.flush(&mut pending, &mut permit)?;
                                    self.publish_completed(&mut completed)?;
                                    pending_bytes = 0;
                                }
                            }
                            ordinal += 1;
                            offset += chunk.size;
                            Ok(())
                        })()
                        .map_err(native_capture_error)
                    },
                )
                .map_err(source_error)?;
            capture::verify_source_payload(
                root,
                &expected.relative,
                &source,
                &stamp,
                &native_before,
            )?;
            ensure!(
                result.size == expected.size
                    && (capture_scope.is_some() || result.file_hash == expected.hash),
                "retry captured content differs from original frozen file proof"
            );
            let approved = roots
                .iter()
                .find(|root| root.logical == expected.root)
                .context("retry root classification missing")?;
            let (persistence_class, semantic_role) = approved.role.classification();
            let file = ManifestFile {
                logical_root: expected.root.clone(),
                relative_path: expected.relative.clone(),
                source_path_hint: None,
                file_type: "file".into(),
                size: result.size,
                file_hash: result.file_hash,
                chunks: result.chunks,
                mode: None,
                mtime_ns: Some(mtime_ns_from_stamp(&stamp)?),
                uid: None,
                gid: None,
                symlink_target: None,
                persistence_class,
                semantic_role,
                association_confidence: 1.0,
                shared_app_ids: Vec::new(),
            };
            let receipt = FileReceipt {
                operation: self.plan.operation,
                index,
                stamp,
                file: file.clone(),
                waves: 0,
            };
            completed.push(receipt);
            if completed.len() == FILE_RECEIPT_BATCH || pending.is_empty() {
                self.flush(&mut pending, &mut permit)?;
                pending_bytes = 0;
                self.publish_completed(&mut completed)?;
            }
        }
        self.flush(&mut pending, &mut permit)?;
        self.publish_completed(&mut completed)
    }
    fn capture_chunk(
        &self,
        file: Uuid,
        ordinal: u64,
        offset: u64,
        prefix_count: u64,
        chunk: &noland_state_core::ChunkRef,
        bytes: &[u8],
    ) -> Result<rs::ReplayRef> {
        let mut owner = self.owner.lock().map_err(poison)?;
        if ordinal >= prefix_count {
            let backing = if let Some(entry) = self.authority.parent.get(&chunk.hash) {
                ensure!(
                    u64::from(entry.plaintext_len) == chunk.size,
                    "parent chunk length mismatch"
                );
                self.io
                    .inherited_chunk_bytes
                    .fetch_add(chunk.size, Ordering::Relaxed);
                rs::Backing::ParentPack {
                    parent: self
                        .authority
                        .frozen
                        .header
                        .parent
                        .clone()
                        .context("parent index lacks binding")?,
                    pack: rs::PackReference {
                        repository: self.authority.frozen.header.repository,
                        entry: entry.clone(),
                        ciphertext: rs::CiphertextIdentity {
                            bytes: self.authority.frozen.parent_sizes[&entry.pack_id],
                            blake3: None,
                        },
                    },
                }
            } else if let Some(&(prior, ordinal)) = owner.known.get(&chunk.hash) {
                let token = owner
                    .journal
                    .replay_ref(prior, ordinal)
                    .map_err(source_error)?;
                ensure!(
                    u64::from(token.reference().plaintext_len) == chunk.size,
                    "deduplicated retry length mismatch"
                );
                token.reference().backing.clone()
            } else {
                self.retain(bytes)?
            };
            owner.capture(
                rs::ChunkReference {
                    file,
                    ordinal,
                    file_offset: offset,
                    plaintext_len: u32::try_from(chunk.size)?,
                    chunk_hash: chunk.hash.clone(),
                    backing,
                },
                &self.authority,
            )?;
        }
        let token = owner
            .journal
            .replay_ref(file, ordinal)
            .map_err(source_error)?;
        ensure!(
            token.reference().chunk_hash == chunk.hash
                && u64::from(token.reference().plaintext_len) == chunk.size
                && token.reference().file_offset == offset,
            "original verified prefix chunk boundaries changed"
        );
        Ok(token)
    }
    fn completed_ready(&self, receipt: &FileReceipt) -> Result<bool> {
        let id = file_uuid(self.plan.operation, receipt.index);
        let owner = match self.owner.try_lock() {
            Ok(owner) => owner,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
            Err(std::sync::TryLockError::Poisoned(error)) => return Err(poison(error)),
        };
        let (count, bytes) = self.authority.inventory.lock().map_err(poison)?.tail(id);
        ensure!(
            count == receipt.file.chunks.len() as u64 && bytes == receipt.file.size,
            "completed native receipt differs from durable original chunk sequence"
        );
        let mut ready = true;
        for (ordinal, chunk) in receipt.file.chunks.iter().enumerate() {
            let token = owner
                .journal
                .replay_ref(id, ordinal as u64)
                .map_err(source_error)?;
            ensure!(
                token.reference().chunk_hash == chunk.hash
                    && u64::from(token.reference().plaintext_len) == chunk.size,
                "completed native receipt differs from its original chunks"
            );
            if token.reference().backing.local().is_some() {
                ready = false;
            } else {
                rs::BackingAuthority::verify(
                    &*self.authority,
                    owner.journal.header(),
                    token.reference(),
                )
                .map_err(source_error)?;
            }
        }
        Ok(ready)
    }
    fn publish_completed(&self, completed: &mut Vec<FileReceipt>) -> Result<()> {
        for receipt in completed.drain(..) {
            self.check()?;
            self.send_event(RetryEvent::File(receipt))?;
        }
        Ok(())
    }
    fn retain(&self, bytes: &[u8]) -> Result<rs::Backing> {
        let id = Uuid::new_v4();
        let name = format!("retry-local-{id}");
        let mut owner = self.authority.inventory.lock().map_err(poison)?;
        owner.reserve(
            id,
            Kind::Local,
            name.clone(),
            native::bound(bytes.len() as u64)?,
        )?;
        let directory = Arc::clone(&owner.directory);
        directory.write_new(&name, |file| {
            let written = file.write_all(bytes);
            let observed = native::allocation(file)?;
            let accounting = owner
                .leases
                .get_mut(&id)
                .context("missing local retry reservation")?
                .reconcile(observed)
                .map_err(source_error);
            written?;
            accounting
        })?;
        let (file, stamp) = owner.directory.read_file(&name)?;
        let proof = native::identity(&file)?;
        let local = rs::LocalSlice {
            artifact: id,
            offset: 0,
            object_bytes: bytes.len() as u64,
            seal: *blake3::hash(bytes).as_bytes(),
            native_proof: digest(&proof)?,
        };
        ensure!(
            stamp.size == local.object_bytes,
            "sealed native retry payload size changed"
        );
        owner.seal(id, proof, Some(local.clone()), native::allocation(&file)?)?;
        self.io
            .retained_bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        Ok(rs::Backing::LocalSlice { local })
    }
    fn flush(
        &self,
        pending: &mut Vec<rs::ReplayRef>,
        permit: &mut Option<overlap::WavePermit>,
    ) -> Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        self.send_event(RetryEvent::Wave(overlap::PendingWave {
            references: std::mem::take(pending),
            permit: permit.take().context("retry capture lost wave admission")?,
        }))?;
        // Never hold journal/inventory locks while waiting for upload backpressure.
        *permit = Some(self.gate.acquire(&self.stop, &self.check)?);
        Ok(())
    }
    fn prepare_wave(
        &self,
        wave: overlap::PendingWave,
        selected: BTreeSet<String>,
    ) -> Result<Option<overlap::ActivePlan>> {
        self.check()?;
        let overlap::PendingWave { references, permit } = wave;
        let references = references
            .into_iter()
            .filter(|token| selected.contains(&token.reference().chunk_hash))
            .collect::<Vec<_>>();
        if references.is_empty() {
            return Ok(None);
        }
        let id = Uuid::new_v4();
        let name = format!("retry-packs-{id}");
        let pack_path = self.path.join(&name);
        let mut sources = BTreeMap::new();
        {
            let mut inventory = self.authority.inventory.lock().map_err(poison)?;
            for token in &references {
                let reference = token.reference();
                let local = reference
                    .backing
                    .local()
                    .context("retry pending reference changed before pack")?;
                let (_file, _) = inventory.verify_local(local)?;
                sources.insert(
                    reference.chunk_hash.clone(),
                    ChunkSource::File(self.path.join(&inventory.object(local.artifact)?.name)),
                );
            }
            inventory.reserve(
                id,
                Kind::Pack,
                name.clone(),
                native::bound(MAX_WAVE_PACK_BYTES + WAVE_PACK_SLOTS as u64 * 65536)?,
            )?;
            inventory.create_pack_directory(id)?;
        }
        // Keep the exact no-delete native directory pinned through packing/seal.
        let pack_root = SafeRoot::open(&pack_path)?;
        let packed = noland_pack::pack_chunk_files(&pack_path, &self.master, sources, |_| false)
            .map_err(source_error);
        let observed = self
            .authority
            .inventory
            .lock()
            .map_err(poison)?
            .observe_pack(id);
        let packs = packed?;
        observed?;
        let mut identities = Vec::new();
        let mut allocated = 0;
        for pack in &packs {
            verify_pack(&self.path, pack, false)?;
            let (file, _) = pack_root.read_file(&format!("{}.pack", pack.pack_id))?;
            identities.push(native::identity(&file)?);
            allocated += native::allocation(&file)?;
        }
        let proof = pack_root.identity()?;
        let plan = PackPlan {
            operation: self.plan.operation,
            id,
            packs,
            identities,
            references: references
                .iter()
                .map(|token| {
                    let r = token.reference();
                    (r.file, r.ordinal)
                })
                .collect(),
        };
        {
            let mut inventory = self.authority.inventory.lock().map_err(poison)?;
            inventory.seal(
                id,
                [proof.device, proof.file_id[0], proof.file_id[1]],
                None,
                allocated,
            )?;
            inventory.write_receipt(&plan_name(id), &plan)?;
        }
        let directory = Arc::clone(&self.authority.inventory.lock().map_err(poison)?.directory);
        let mut pins = Vec::new();
        for (pack, proof) in plan.packs.iter().zip(&plan.identities) {
            let name = pack
                .path
                .strip_prefix(&self.path)?
                .to_str()
                .context("retry pack path encoding")?
                .replace('\\', "/");
            pins.push(native::pin_ciphertext(
                &directory,
                &name,
                *proof,
                pack,
                || self.check(),
            )?);
        }
        drop(references);
        self.check()?;
        let remaining = plan.packs.len();
        ensure!(remaining != 0, "nonempty retry wave produced no ciphertext");
        Ok(Some(overlap::ActivePlan {
            plan,
            pins,
            permit,
            remaining,
        }))
    }
}
struct CountedSource<'a> {
    source: &'a mut File,
    bytes: &'a AtomicU64,
    check: &'a Producer,
}
impl Read for CountedSource<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.check.check().map_err(std::io::Error::other)?;
        let count = self.source.read(bytes)?;
        self.bytes.fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }
}
fn verify_file_receipt(
    receipt: &FileReceipt,
    expected: &ExpectedFile,
    index: usize,
    plan: &FrozenPlan,
) -> Result<()> {
    ensure!(
        receipt.operation == plan.operation
            && receipt.index == index
            && receipt.stamp == expected.stamp
            && receipt.file.logical_root == expected.root
            && receipt.file.relative_path == expected.relative
            && receipt.file.size == expected.size
            && receipt.waves == 0
            && receipt.file.file_hash == canonical_hash(&receipt.file.file_hash)?
            && (matches!(
                &plan.work,
                Work::Upload {
                    capture_scope: Some(_),
                    ..
                }
            ) || receipt.file.file_hash == expected.hash),
        "retry completed receipt differs from original frozen source proof"
    );
    Ok(())
}
