// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use noland_cas::native::PrivateRoot;
use noland_snapshot::{native_metadata, NativeIdentity};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ObjectId {
    volume: u64,
    file_id: [u64; 2],
}
impl From<NativeIdentity> for ObjectId {
    fn from(id: NativeIdentity) -> Self {
        Self {
            volume: id.volume,
            file_id: id.file_id,
        }
    }
}
impl ObjectId {
    fn native(self) -> NativeIdentity {
        NativeIdentity {
            volume: self.volume,
            file_id: self.file_id,
        }
    }
}
pub(super) const CHECKPOINT_MAX: u64 = 16 << 20;
pub(super) const TRANSFER_COPY: u8 = 4;
// APFS may allocate extents beyond EOF during sequential writes. Reserve
// bounded slack before copying, separately from the exact ciphertext size.
#[cfg(target_os = "macos")]
const TRANSFER_COPY_SLACK: u64 = 1 << 20;
#[cfg(not(target_os = "macos"))]
const TRANSFER_COPY_SLACK: u64 = 0;
// Account for our ciphertext snapshot and a possible cross-volume backend copy.
pub(super) const TRANSFER_OVERHEAD: u64 = (256 << 10) + 2 * TRANSFER_COPY_SLACK;
pub(super) fn transfer_copy_allocation(bytes: u64) -> Result<u64> {
    allocation(bytes)?
        .checked_add(TRANSFER_COPY_SLACK)
        .ok_or_else(|| bad("transfer copy allocation overflow"))
}
pub(super) fn transfer_allocation(bytes: u64) -> Result<u64> {
    transfer_copy_allocation(bytes)?
        .checked_mul(2)
        .ok_or_else(|| bad("transfer allocation overflow"))
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn transfer_reserves_observed_macos_extent_slack_for_both_copies() {
    let bytes = 33_026_720;
    let allocated = 33_562_624;
    assert!(allocated > allocation(bytes).unwrap());
    assert!(allocated <= transfer_copy_allocation(bytes).unwrap());
    assert!(2 * allocated <= transfer_allocation(bytes).unwrap());
    assert!(transfer_allocation(u64::MAX).is_err());
}
pub(super) fn allocation(bytes: u64) -> Result<u64> {
    bytes
        .checked_add(65535)
        .and_then(|n| (n / 65536).checked_mul(65536))
        .and_then(|n| n.checked_add(65536))
        .ok_or_else(|| bad("allocation overflow"))
}

/// An append-only file can retain speculative extents beyond EOF on APFS.
/// Unlike a one-shot payload, its allocation can double at growth boundaries.
/// Admit growth headroom BEFORE append, within the existing operation budget.
pub(super) fn journal_allocation(bytes: u64) -> Result<u64> {
    let bound = allocation(bytes)?;
    #[cfg(target_os = "macos")]
    return bound
        .checked_add(bytes.max(1 << 20))
        .ok_or_else(|| bad("journal allocation overflow"));
    #[cfg(not(target_os = "macos"))]
    Ok(bound)
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn journal_reservation_covers_observed_apfs_growth_and_keeps_hard_budget() {
    let logical = 1_053_384;
    let observed = 2_101_248;
    assert!(observed > allocation(logical).unwrap());
    let bound = journal_allocation(logical).unwrap();
    let budget = rs::DiskBudget::new(Uuid::new_v4(), bound, 1).unwrap();
    let mut lease = budget
        .reserve(Uuid::new_v4(), rs::DiskKind::Journal, bound)
        .unwrap();
    lease.reconcile(observed).unwrap();
    assert!(lease.reconcile(bound + 1).is_err());
    assert!(journal_allocation(u64::MAX).is_err());
}
/// A remote backing must be replayable under this operation's frozen limits.
pub(super) fn remote_allocation(limits: &rs::Limits, bytes: u64) -> Result<u64> {
    if bytes < PACK_HEADER_BYTES || bytes > constants::PACK_MAX {
        return Err(bad("remote backing exceeds pack format bounds"));
    }
    let bound = allocation(bytes)?;
    if bound > limits.cache_bytes || bound > limits.disk_bytes {
        return Err(bad(
            "remote backing exceeds frozen replay cache/disk admission",
        ));
    }
    Ok(bound)
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Artifact {
    pub name: String,
    pub identity: Option<ObjectId>,
    pub sealed_proof: Option<rs::Digest>,
    pub kind: u8,
    pub bound: u64,
    pub retired: bool,
}
impl Artifact {
    pub fn kind(&self) -> Result<rs::DiskKind> {
        match self.kind {
            0 => Ok(rs::DiskKind::Journal),
            1 => Ok(rs::DiskKind::LocalPayload),
            2 | TRANSFER_COPY => Ok(rs::DiskKind::SealedPack),
            3 => Ok(rs::DiskKind::DownloadCache),
            _ => Err(bad("unknown artifact kind")),
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum FrameMutation {
    Header,
    Capture {
        index: usize,
        count: u64,
        bytes: u64,
        new_local: Option<rs::LocalSlice>,
    },
    Transition {
        file: Uuid,
        ordinal: u64,
    },
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrameIntent {
    pub previous: Option<rs::JournalTip>,
    pub offset: u64,
    pub len: u64,
    pub tip: rs::JournalTip,
    pub mutation: FrameMutation,
    // Only older intents omit this field. A present value must decode to the
    // exact sealed core frame; neither null nor malformed data is legacy.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redo",
        deserialize_with = "deserialize_redo"
    )]
    pub redo_frame: Option<Vec<u8>>,
}

fn serialize_redo<S: serde::Serializer>(
    frame: &Option<Vec<u8>>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    match frame {
        Some(frame) => s.serialize_str(&hex::encode(frame)),
        None => s.serialize_none(),
    }
}

fn deserialize_redo<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<u8>>, D::Error> {
    let hex = <String as serde::Deserialize>::deserialize(d)?;
    if !(2..=2 * rs::MAX_FRAME_BYTES).contains(&hex.len()) {
        return Err(serde::de::Error::custom(
            "native journal redo frame exceeds size bounds",
        ));
    }
    hex::decode(hex.as_bytes())
        .map(Some)
        .map_err(serde::de::Error::custom)
}

impl FrameIntent {
    fn redo_bytes(&self) -> Result<&[u8]> {
        self.redo_frame
            .as_deref()
            .ok_or_else(|| bad("missing authenticated redo frame"))
    }
    pub fn end(&self) -> Result<u64> {
        self.offset
            .checked_add(self.len)
            .ok_or_else(|| bad("journal extent overflow"))
    }
    pub fn validate(&self, checkpoint: &Checkpoint) -> Result<()> {
        let generation = next_generation(checkpoint.tip)?;
        if checkpoint.tip != self.previous
            || checkpoint.journal_bytes != Some(self.offset)
            || (self.previous.is_none() != (self.offset == 0))
            || self.tip.generation != generation
            || !(1..=rs::MAX_FRAME_BYTES as u64).contains(&self.len)
            || self.end()? > checkpoint.header.limits.disk_bytes
            || (self.previous.is_none() != matches!(self.mutation, FrameMutation::Header))
            || self.redo_frame.as_ref().is_some_and(|frame| {
                frame.len() as u64 != self.len || digest(frame) != self.tip.frame_digest
            })
        {
            return Err(bad("invalid native journal append intent"));
        }
        if let FrameMutation::Capture {
            index,
            count,
            bytes,
            ..
        } = &self.mutation
        {
            let (old_count, old_bytes) = checkpoint.tails.get(index).copied().unwrap_or_default();
            if checkpoint.completed.contains_key(index)
                || old_count.checked_add(1) != Some(*count)
                || *bytes <= old_bytes
                || bytes - old_bytes > constants::FASTCDC_MAX as u64
            {
                return Err(bad("native append tail differs from settled capture"));
            }
        }
        Ok(())
    }
}

fn next_generation(previous: Option<rs::JournalTip>) -> Result<u64> {
    previous.map_or(Ok(0), |tip| {
        tip.generation
            .checked_add(1)
            .ok_or_else(|| bad("journal generation exhausted"))
    })
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum ReleaseReason {
    Payload(rs::LocalSlice),
    // The legacy digest-only append never wrote any bytes. This payload was
    // allocated for that append, not reused from an existing reference.
    UnappendedPayload(rs::LocalSlice),
    Pack,
    Cache,
    Transfer,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReleaseIntent {
    name: String,
    identity: ObjectId,
    proof: rs::Digest,
    pub reason: ReleaseReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    BeforeCreate,
    AfterAppendIntent,
    TornAppendEnospc,
    AfterAppendWrite,
    AfterAppendFileSync,
    AfterAppendDirectorySync,
    AfterTip,
    AfterReleaseIntent,
    AfterUnlink,
    AfterReleaseDirectorySync,
}

pub(super) struct Owner {
    pub authority: Arc<dyn crate::native_retry::NativeRetryAuthority>,
    pub root: PrivateRoot,
    pub checkpoint: Checkpoint,
    pub previous: Option<rs::Digest>,
    pub metadata: rs::DiskLease,
    pub poisoned: bool,
    pub transfer_headroom: u64,
    pub checkpoint_saves: u64,
    pub checkpoint_deferred: u64,
    pub checkpoint_size_walks: u64,
    pub progress_bound: u64,
    pub verified_local: HashMap<Uuid, (rs::Digest, rs::Digest)>,
    pub checkpoint_serialized_bytes: u64,
    pub checkpoint_serialize_us: u64,
    pub checkpoint_store_us: u64,
    // Exact pre-admitted names and disk leases. Never serialized as resumable work.
    pub payload_pool: Vec<rs::DiskLease>,
    #[cfg(test)]
    pub fault: Option<Fault>,
}
pub(super) fn directory_allocation(root: &PrivateRoot) -> Result<u64> {
    root.check()?;
    let directory = noland_snapshot::SourcePath::new(root.path())?.open_directory()?;
    if native_metadata::identity_from_file(&directory)? != root.native_identity() {
        return Err(bad("directory allocation identity mismatch"));
    }
    let bytes = directory
        .metadata()?
        .blocks()
        .checked_add(root.read(".cas.lock")?.metadata()?.blocks())
        .and_then(|blocks| blocks.checked_mul(512))
        .ok_or_else(|| bad("directory allocation overflow"))?;
    root.check()?;
    Ok(bytes)
}
impl Owner {
    /// Cheap upper bound for hot-path changes. Existing tails get fixed
    /// per-entry digit headroom; scalar fields share 4 KiB. Pending frames are
    /// bounded independently and never accumulate in the estimate.
    fn reset_progress_bound(&mut self, encoded: u64) {
        self.progress_bound = encoded
            .saturating_add(4096)
            .saturating_add(self.checkpoint.tails.len() as u64 * 128);
    }
    pub fn save_progress(&mut self, growth: u64) -> Result<()> {
        if !self.checkpoint.restart_only || self.previous.is_none() {
            return self.save();
        }
        self.check_progress()?;
        self.progress_bound = self.progress_bound.saturating_add(growth);
        let pending = self.checkpoint.pending_frame.as_ref().map_or(0, |frame| {
            // Redo is hex-encoded; all other frame fields have fixed-size
            // validated identities, digests and integer coordinates.
            4096u64.saturating_add(
                frame
                    .redo_frame
                    .as_ref()
                    .map_or(0, |bytes| bytes.len() as u64 * 2),
            )
        });
        if self.progress_bound.saturating_add(pending) > CHECKPOINT_MAX {
            // Near the ceiling use the exact encoding, rather than rejecting
            // valid state on a conservative estimate.
            return self.save();
        }
        self.checkpoint_deferred = self.checkpoint_deferred.saturating_add(1);
        Ok(())
    }
    pub fn work_limit(&self) -> Result<u64> {
        self.checkpoint
            .header
            .limits
            .disk_bytes
            .checked_sub(self.checkpoint.header.limits.cache_bytes)
            .ok_or_else(|| bad("replay headroom exceeds aggregate disk limit"))
    }
    /// Native intents precede every non-cache allocation and remain charged
    /// until durable retirement. Unlike subtracting live cache bytes from the
    /// shared ledger, this does not race core cache reserve/eviction callbacks.
    pub fn work_reserved(&self) -> Result<u64> {
        self.checkpoint
            .inventory
            .values()
            .filter(|a| !a.retired && a.kind != 3)
            .try_fold(self.metadata.reserved(), |sum, a| {
                sum.checked_add(a.bound)
                    .ok_or_else(|| bad("working disk reservation overflow"))
            })
    }
    fn raw_work_available(&self) -> Result<u64> {
        Ok(self.work_limit()?.saturating_sub(self.work_reserved()?))
    }
    pub fn work_available(&self) -> Result<u64> {
        Ok(self
            .raw_work_available()?
            .saturating_sub(self.unused_transfer_headroom()))
    }
    fn unused_transfer_headroom(&self) -> u64 {
        self.transfer_headroom.saturating_sub(
            self.checkpoint
                .inventory
                .values()
                .filter(|a| a.kind == TRANSFER_COPY && !a.retired)
                .map(|a| a.bound)
                .sum(),
        )
    }
    pub fn transfer_available(&self) -> Result<u64> {
        Ok(self
            .raw_work_available()?
            .min(self.unused_transfer_headroom()))
    }
    pub fn admit_work(&self, bytes: u64) -> Result<()> {
        if bytes > self.work_available()? {
            return Err(bad(
                "working disk budget exhausted; replay headroom protected",
            ));
        }
        Ok(())
    }
    pub fn save(&mut self) -> Result<()> {
        if self.checkpoint.restart_only && self.previous.is_some() {
            // No promise of resumability: retain progress in the bounded owner.
            // Creation, deletion, network and publication call persist explicitly.
            self.check()?;
            // Preserve the same metadata ceiling without allocating another
            // full checkpoint or sending it through encryption/disk barriers.
            let started = Instant::now();
            let mut limit = CheckpointLimit(0);
            if let Err(error) = serde_json::to_writer(&mut limit, &self.checkpoint) {
                self.poisoned = true;
                return Err(error.into());
            }
            self.checkpoint_size_walks = self.checkpoint_size_walks.saturating_add(1);
            self.reset_progress_bound(limit.0);
            self.checkpoint_serialize_us = self
                .checkpoint_serialize_us
                .saturating_add(started.elapsed().as_micros().min(u64::MAX as u128) as u64);
            self.checkpoint_deferred = self.checkpoint_deferred.saturating_add(1);
            return Ok(());
        }
        self.persist()
    }
    pub fn persist(&mut self) -> Result<()> {
        if self.poisoned {
            return Err(bad("native checkpoint owner is poisoned"));
        }
        self.poisoned = true;
        self.authority.authorize(&self.checkpoint.header)?;
        self.root.check()?;
        let started = Instant::now();
        let bytes = serde_json::to_vec(&self.checkpoint)?;
        self.checkpoint_size_walks = self.checkpoint_size_walks.saturating_add(1);
        self.reset_progress_bound(bytes.len() as u64);
        self.checkpoint_serialize_us = self
            .checkpoint_serialize_us
            .saturating_add(started.elapsed().as_micros().min(u64::MAX as u128) as u64);
        self.checkpoint_serialized_bytes = self
            .checkpoint_serialized_bytes
            .saturating_add(bytes.len() as u64);
        if bytes.len() as u64 > CHECKPOINT_MAX {
            return Err(bad(
                if self
                    .checkpoint
                    .pending_frame
                    .as_ref()
                    .is_some_and(|intent| intent.redo_frame.is_some())
                {
                    "native checkpoint including authenticated journal redo exceeds 16 MiB; append not authorized"
                } else {
                    "native checkpoint limit exhausted"
                },
            ));
        }
        let started = Instant::now();
        let stored = self.authority.store(self.previous, &bytes);
        self.checkpoint_store_us = self
            .checkpoint_store_us
            .saturating_add(started.elapsed().as_micros().min(u64::MAX as u128) as u64);
        let observed = self
            .authority
            .checkpoint_allocated_bytes()?
            .checked_add(directory_allocation(&self.root)?)
            .ok_or_else(|| bad("native allocation overflow"))?;
        let accounted = self.metadata.reconcile(observed);
        stored?;
        self.checkpoint_saves = self.checkpoint_saves.saturating_add(1);
        accounted?;
        self.previous = Some(digest(&bytes));
        self.poisoned = false;
        Ok(())
    }
    pub fn check(&self) -> Result<()> {
        if self.poisoned {
            return Err(bad("native checkpoint owner is poisoned"));
        }
        self.root.check()?;
        self.authority.authorize(&self.checkpoint.header)
    }
    pub fn check_progress(&self) -> Result<()> {
        if !self.checkpoint.restart_only {
            return self.check();
        }
        if self.poisoned {
            return Err(bad("native checkpoint owner is poisoned"));
        }
        self.root.check()?;
        self.authority.authorize_progress(&self.checkpoint.header)
    }
    pub fn payload_credit(&self) -> u64 {
        self.payload_pool.last().map_or(0, rs::DiskLease::reserved)
    }
    pub fn release_unused_payloads(&mut self) -> Result<()> {
        if self.payload_pool.is_empty() {
            return Ok(());
        }
        let result = self.release_unused_payloads_inner();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn release_unused_payloads_inner(&mut self) -> Result<()> {
        self.check_progress()?;
        while let Some(mut lease) = self.payload_pool.pop() {
            let id = lease.artifact();
            let artifact = self
                .checkpoint
                .inventory
                .get(&id)
                .filter(|a| a.kind == 1 && a.identity.is_none() && !a.retired)
                .ok_or_else(|| bad("unused payload reservation changed"))?;
            let name = artifact.name.clone();
            lease.release_uncreated(|| require_absent(&self.root, &name))?;
            self.checkpoint.inventory.get_mut(&id).unwrap().retired = true;
        }
        self.save_progress(0)
    }
    pub fn inject(&self, fault: Fault) -> Result<()> {
        #[cfg(test)]
        if self.fault == Some(fault) {
            if fault == Fault::TornAppendEnospc {
                return Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into());
            }
            return Err(bad("injected native durability boundary"));
        }
        let _ = fault;
        Ok(())
    }

    pub fn intent(&mut self, id: Uuid, name: String, kind: u8, bound: u64) -> Result<()> {
        self.check()?;
        if self.checkpoint.inventory.len() >= self.checkpoint.header.limits.max_artifacts as usize
            || self.checkpoint.inventory.contains_key(&id)
        {
            return Err(bad("artifact identity reused or inventory exhausted"));
        }
        if kind == TRANSFER_COPY {
            if bound > self.transfer_available()? {
                return Err(bad("transfer snapshot headroom exhausted"));
            }
        } else if kind != 3 {
            self.admit_work(bound)?;
        }
        self.checkpoint.inventory.insert(
            id,
            Artifact {
                name,
                identity: None,
                sealed_proof: None,
                kind,
                bound,
                retired: false,
            },
        );
        self.persist()
    }

    pub fn release_binding(&self, id: Uuid, why: &ReleaseReason) -> Result<&Artifact> {
        let artifact = self
            .checkpoint
            .inventory
            .get(&id)
            .filter(|a| !a.retired && a.identity.is_some())
            .ok_or_else(|| bad("release is not on a live owned object"))?;
        match why {
            ReleaseReason::Payload(local) | ReleaseReason::UnappendedPayload(local)
                if artifact.kind == 1 && local.artifact == id && local.offset == 0 => {}
            ReleaseReason::Pack if artifact.kind == 2 && artifact.sealed_proof.is_some() => {
                let upload = self
                    .checkpoint
                    .uploads
                    .iter()
                    .find(|upload| upload.plan == id)
                    .filter(|upload| upload.pack.path == self.root.path().join(&artifact.name))
                    .ok_or_else(|| bad("pack release lacks durable native upload receipt"))?;
                if self.checkpoint.sealed.contains_key(&id)
                    || upload.receipt != digest(&serde_json::to_vec(&(id, &upload.pack))?)
                {
                    return Err(bad("pack release differs from durable upload"));
                }
            }
            ReleaseReason::Cache if artifact.kind == 3 => {}
            ReleaseReason::Transfer
                if artifact.kind == TRANSFER_COPY && artifact.sealed_proof.is_some() => {}
            _ => return Err(bad("release reason does not match owned artifact")),
        }
        Ok(artifact)
    }

    pub fn validate_release(&self, id: Uuid, intent: &ReleaseIntent) -> Result<()> {
        let artifact = self.release_binding(id, &intent.reason)?;
        if artifact.name != intent.name || artifact.identity != Some(intent.identity) {
            return Err(bad("release intent native identity changed"));
        }
        match &intent.reason {
            ReleaseReason::Payload(local) | ReleaseReason::UnappendedPayload(local)
                if local.native_proof != intent.proof =>
            {
                Err(bad("release intent local proof changed"))
            }
            ReleaseReason::Pack if artifact.sealed_proof != Some(intent.proof) => {
                Err(bad("release intent pack proof changed"))
            }
            _ => Ok(()),
        }
    }

    pub fn insert_release(&mut self, id: Uuid, held: &mut Held, why: ReleaseReason) -> Result<()> {
        self.check()?;
        let artifact = self.release_binding(id, &why)?;
        if self.checkpoint.releases.contains_key(&id)
            || artifact.name != held.name
            || artifact.identity != Some(held.identity().into())
            || self.root.native_identity() != held.root.native_identity()
        {
            return Err(bad("release owner differs from held object"));
        }
        let intent = ReleaseIntent {
            name: artifact.name.clone(),
            identity: held.identity().into(),
            proof: held.proof()?,
            reason: why,
        };
        self.validate_release(id, &intent)?;
        self.verify_release_file(id, &intent, held)?;
        self.checkpoint.releases.insert(id, intent);
        Ok(())
    }

    pub fn verify_release_file(
        &self,
        id: Uuid,
        intent: &ReleaseIntent,
        held: &mut Held,
    ) -> Result<()> {
        let artifact = self.release_binding(id, &intent.reason)?;
        if held.identity() != intent.identity.native()
            || held.name != intent.name
            || held.proof()? != intent.proof
        {
            return Err(bad("release object changed since authorization"));
        }
        match &intent.reason {
            ReleaseReason::Payload(local) | ReleaseReason::UnappendedPayload(local) => {
                let cached = self.checkpoint.restart_only
                    && self.verified_local.get(&local.artifact)
                        == Some(&(local.native_proof, local.seal));
                if held.len()? != local.object_bytes || (!cached && held.hash()? != local.seal) {
                    return Err(bad("release local seal changed"));
                }
            }
            ReleaseReason::Transfer => {
                if Some(held.hash()?) != artifact.sealed_proof {
                    return Err(bad("release transfer seal changed"));
                }
            }
            ReleaseReason::Pack => {
                let upload = self
                    .checkpoint
                    .uploads
                    .iter()
                    .find(|upload| upload.plan == id)
                    .ok_or_else(|| bad("missing upload receipt"))?;
                if held.len()? != upload.pack.bytes {
                    return Err(bad("release pack length changed"));
                }
            }
            ReleaseReason::Cache => {}
        }
        if held.proof()? != intent.proof {
            return Err(bad("release proof changed during verification"));
        }
        Ok(())
    }

    pub fn finish_release(&mut self, id: Uuid, held: Option<&mut Held>) -> Result<()> {
        self.finish_release_inner(id, held, true)
    }
    pub fn finish_release_batch(
        &mut self,
        releases: &mut [(Uuid, rs::ReleasePermit, Held)],
    ) -> Result<()> {
        self.check()?;
        if !self.checkpoint.restart_only || releases.is_empty() || releases.len() > 64 {
            return Err(bad(
                "bounded payload retirement requires fresh-start authority",
            ));
        }
        let result = (|| {
            let mut entries = Vec::with_capacity(releases.len());
            for (id, permit, held) in releases.iter_mut() {
                let intent = self
                    .checkpoint
                    .releases
                    .get(id)
                    .cloned()
                    .ok_or_else(|| bad("batch release intent missing"))?;
                if permit.operation() != self.checkpoint.header.operation
                    || permit.local().artifact != *id
                    || !matches!(&intent.reason, ReleaseReason::Payload(local) if local == permit.local())
                {
                    return Err(bad("batch release permit differs from owned object"));
                }
                self.validate_release(*id, &intent)?;
                self.verify_release_file(*id, &intent, held)?;
                entries.push((intent.name, intent.identity.native()));
            }
            // Four underlying quarantine syncs for this entire bounded group,
            // not four per payload plus a superficial outer batch flush.
            self.root.remove_files(&entries)?;
            for (_, _, held) in releases.iter_mut() {
                drop(held.file.take());
            }
            self.inject(Fault::AfterUnlink)?;
            self.inject(Fault::AfterReleaseDirectorySync)?;
            for (id, _, held) in releases.iter() {
                held.verify_released()?;
                self.checkpoint.inventory.get_mut(id).unwrap().retired = true;
                self.checkpoint.releases.remove(id);
                self.verified_local.remove(id);
            }
            self.save_progress(0)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    pub fn sync_releases(&mut self) -> Result<()> {
        let result = self
            .root
            .flush()
            .and_then(|()| self.inject(Fault::AfterReleaseDirectorySync));
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn finish_release_inner(
        &mut self,
        id: Uuid,
        held: Option<&mut Held>,
        sync: bool,
    ) -> Result<()> {
        self.check()?;
        let intent = self
            .checkpoint
            .releases
            .get(&id)
            .cloned()
            .ok_or_else(|| bad("missing native release intent"))?;
        self.validate_release(id, &intent)?;
        let result = (|| {
            if let Some(held) = held {
                // The live path verified the content before persisting the
                // intent; reopen verified it during the read-only inventory.
                if held.identity() != intent.identity.native()
                    || held.name != intent.name
                    || held.proof()? != intent.proof
                {
                    return Err(bad("release object changed before unlink"));
                }
                held.release()?;
                self.inject(Fault::AfterUnlink)?;
            }
            require_absent(&self.root, &intent.name)?;
            if sync {
                self.sync_releases()?;
            }
            require_absent(&self.root, &intent.name)?;
            self.checkpoint
                .inventory
                .get_mut(&id)
                .ok_or_else(|| bad("release inventory lost"))?
                .retired = true;
            self.checkpoint.releases.remove(&id);
            self.verified_local.remove(&id);
            self.save_progress(0)
        })();
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub fn settle_frame(&mut self, frame: &FrameIntent, applied: bool) -> Result<()> {
        let old_tails = self.checkpoint.tails.len();
        frame.validate(&self.checkpoint)?;
        if !applied && frame.redo_frame.is_some() {
            return Err(bad("authenticated redo cannot be abandoned"));
        }
        if applied {
            self.checkpoint.tip = Some(frame.tip);
            if let FrameMutation::Capture {
                index,
                count,
                bytes,
                ..
            } = frame.mutation
            {
                self.checkpoint.tails.insert(index, (count, bytes));
            }
        }
        let bytes = if applied { frame.end()? } else { frame.offset };
        self.checkpoint.journal_bytes = Some(bytes);
        let artifact = self
            .checkpoint
            .inventory
            .get_mut(&self.checkpoint.journal)
            .ok_or_else(|| bad("journal inventory lost"))?;
        // Settlement must not shrink a pre-admitted reservation below retained
        // extents. Keep historical reservations too; recovery is not new consent.
        artifact.bound = artifact.bound.max(allocation(bytes)?);
        self.checkpoint.pending_frame = None;
        self.save_progress((self.checkpoint.tails.len() - old_tails) as u64 * 128)
    }
}

pub(super) fn require_absent(root: &PrivateRoot, name: &str) -> Result<()> {
    match root.metadata(name) {
        Err(StateError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => root.check(),
        Err(error) => Err(error),
        Ok(_) => Err(bad("expected absent retry object is present")),
    }
}

pub(super) fn release_owned(
    owner: &SharedOwner,
    id: Uuid,
    held: &mut Held,
    why: ReleaseReason,
) -> Result<()> {
    let mut o = owner.lock().map_err(|_| bad("owner lock"))?;
    o.insert_release(id, held, why)?;
    o.persist()?;
    if let Err(error) = o.inject(Fault::AfterReleaseIntent) {
        o.poisoned = true;
        return Err(error);
    }
    o.finish_release(id, Some(held))
}
pub(super) type SharedOwner = Arc<Mutex<Owner>>;

struct CheckpointLimit(u64);
impl Write for CheckpointLimit {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len() as u64);
        if self.0 > CHECKPOINT_MAX {
            return Err(std::io::Error::other("native checkpoint limit exhausted"));
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// File + parent directory stay held throughout I/O. No journal path is opened.
pub(super) struct Held {
    root: PrivateRoot,
    name: String,
    id: NativeIdentity,
    file: Option<File>,
}
impl Held {
    pub fn verify_released(&self) -> Result<()> {
        if self.file.is_some() {
            return Err(bad(
                "released object still has an allocation-holding handle",
            ));
        }
        require_absent(&self.root, &self.name)
    }
    pub fn create(root: PrivateRoot, name: &str) -> Result<Self> {
        let file = root.create_file(name)?;
        let id = native_metadata::identity_from_file(&file)?;
        let held = Self {
            root,
            name: name.into(),
            id,
            file: Some(file),
        };
        held.verify()?;
        Ok(held)
    }
    pub fn open(root: PrivateRoot, artifact: &Artifact) -> Result<Self> {
        if artifact.retired {
            return Err(bad("retired artifact cannot be reopened"));
        }
        let id = artifact
            .identity
            .ok_or_else(|| bad("unresolved creation intent; retain for native recovery"))?
            .native();
        let file = root.source(&artifact.name)?.open_partial_private(false)?;
        let held = Self {
            root,
            name: artifact.name.clone(),
            id,
            file: Some(file),
        };
        held.verify()?;
        if artifact.kind != TRANSFER_COPY
            && artifact
                .sealed_proof
                .is_some_and(|proof| held.proof().ok() != Some(proof))
        {
            return Err(bad("sealed native generation changed"));
        }
        Ok(held)
    }
    fn file(&self) -> Result<&File> {
        self.file.as_ref().ok_or_else(|| bad("released file"))
    }
    pub fn identity(&self) -> NativeIdentity {
        self.id
    }
    pub fn proof(&self) -> Result<rs::Digest> {
        self.verify()?;
        let m = self.file()?.metadata()?;
        Ok(digest(&serde_json::to_vec(&(
            ObjectId::from(self.id),
            m.len(),
            m.ctime(),
            m.ctime_nsec(),
            m.mtime(),
            m.mtime_nsec(),
        ))?))
    }
    pub fn len(&self) -> Result<u64> {
        Ok(self.file()?.metadata()?.len())
    }
    pub fn allocated(&self) -> Result<u64> {
        let m = self.file()?.metadata()?;
        m.blocks()
            .checked_mul(512)
            .ok_or_else(|| bad("allocated size overflow"))
    }
    pub fn verify(&self) -> Result<()> {
        self.root.check()?;
        let file = self.file()?;
        native_metadata::verify_private_file(file)?;
        if file.metadata()?.nlink() != 1
            || native_metadata::identity_from_file(file)? != self.id
            || self.root.source(&self.name)?.native_identity()? != self.id
        {
            return Err(bad("retry object replaced, linked or foreign"));
        }
        Ok(())
    }
    fn sync_file(&self) -> Result<()> {
        self.verify()?;
        self.file()?.sync_all()?;
        self.verify()
    }
    pub fn sync(&self) -> Result<()> {
        self.sync_file()?;
        self.root.flush()?;
        self.verify()
    }
    pub fn verify_frame(&mut self, intent: &FrameIntent) -> Result<()> {
        let before = self.proof()?;
        if self.len()? != intent.end()? {
            return Err(bad("torn or extra journal bytes; no truncation performed"));
        }
        self.seek(SeekFrom::Start(intent.offset))?;
        let mut bytes =
            vec![0; usize::try_from(intent.len).map_err(|_| bad("journal frame size"))?];
        self.read_exact(&mut bytes)?;
        let exact = match &intent.redo_frame {
            Some(frame) => &bytes == frame,
            None => digest(&bytes) == intent.tip.frame_digest,
        };
        if !exact || self.proof()? != before {
            return Err(bad("journal append intent digest or file proof changed"));
        }
        Ok(())
    }
    pub fn verify_redo_prefix(&mut self, intent: &FrameIntent, stamp: rs::Digest) -> Result<usize> {
        let frame = intent.redo_bytes()?;
        let present = self
            .len()?
            .checked_sub(intent.offset)
            .filter(|&n| n <= frame.len() as u64)
            .ok_or_else(|| bad("journal has missing settled or extra bytes; not a redo prefix"))?
            as usize;
        self.seek(SeekFrom::Start(intent.offset))?;
        let mut prefix = vec![0; present];
        self.read_exact(&mut prefix)?;
        if prefix != frame[..present] || self.proof()? != stamp {
            return Err(bad(
                "journal suffix is not the exact authenticated redo prefix",
            ));
        }
        Ok(present)
    }
    pub fn release(&mut self) -> Result<()> {
        self.verify()?;
        self.root.remove_file(&self.name, self.id)?;
        // No other file clones are created by this adapter. Closing precedes
        // freeing the ledger charge, including cache eviction.
        self.file.take();
        Ok(())
    }
    pub fn hash(&mut self) -> Result<rs::Digest> {
        self.hash_checked(|| Ok(()))
    }
    pub fn hash_checked(&mut self, check: impl Fn() -> Result<()>) -> Result<rs::Digest> {
        self.hash_with(check, false)
    }
    // Only isolated provider snapshots may have backend-owned staging links.
    // Neither journal plaintext nor authoritative sealed ciphertext uses this.
    pub fn transfer_hash(&mut self) -> Result<rs::Digest> {
        self.hash_with(|| Ok(()), true)
    }
    fn check_hash_source(&self, transfer: bool) -> Result<()> {
        if !transfer {
            return self.verify();
        }
        self.root.check()?;
        let file = self.file()?;
        native_metadata::verify_private_object(file, true)?;
        if native_metadata::identity_from_file(file)? != self.id
            || self.root.source(&self.name)?.native_identity()? != self.id
        {
            return Err(bad("transfer copy replaced"));
        }
        Ok(())
    }
    fn hash_with(&mut self, check: impl Fn() -> Result<()>, transfer: bool) -> Result<rs::Digest> {
        self.check_hash_source(transfer)?;
        let before = self.file()?.metadata()?;
        self.seek(SeekFrom::Start(0))?;
        let mut hash = blake3::Hasher::new();
        let mut buffer = [0u8; 65536];
        loop {
            check()?;
            let n = self.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        self.check_hash_source(transfer)?;
        if !noland_snapshot::same_file_identity(&before, &self.file()?.metadata()?) {
            return Err(bad("retry object mutated while hashing"));
        }
        Ok(*hash.finalize().as_bytes())
    }
}
impl Read for Held {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("released file"))?
            .read(bytes)
    }
}
impl Write for Held {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("released file"))?
            .write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("released file"))?
            .flush()
    }
}
impl Seek for Held {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("released file"))?
            .seek(pos)
    }
}

pub(super) fn create_owned(owner: &SharedOwner, id: Uuid, kind: u8, bound: u64) -> Result<Held> {
    let mut o = owner.lock().map_err(|_| bad("owner lock poisoned"))?;
    let name = format!("{id}.data");
    o.intent(id, name, kind, bound)?;
    create_intended(&mut o, id)
}

/// Admit up to sixteen exact payload names in one durable transaction. Reserve
/// each future slot at the maximum chunk extent; claiming it only shrinks that
/// charge. Tight-budget and historical owners keep single-object admission.
pub(super) fn create_payload(
    owner: &SharedOwner,
    budget: &rs::DiskBudget,
    bytes: u64,
    spare: u64,
) -> Result<(Held, rs::DiskLease)> {
    let bound = allocation(bytes)?;
    let mut o = owner.lock().map_err(|_| bad("owner lock"))?;
    let result = (|| {
        let mut lease = if let Some(lease) = o.payload_pool.pop() {
            o.check_progress()?;
            lease
        } else {
            o.check()?;
            o.admit_work(bound)?;
            if o.checkpoint.inventory.len() >= o.checkpoint.header.limits.max_artifacts as usize {
                return Err(bad("payload inventory exhausted"));
            }
            let slot = allocation(constants::FASTCDC_MAX)?;
            let free_ids = (o.checkpoint.header.limits.max_artifacts as usize)
                .saturating_sub(o.checkpoint.inventory.len())
                .saturating_sub(2);
            let extra = if o.checkpoint.restart_only {
                (spare.min(o.work_available()?.saturating_sub(bound)) / slot)
                    .min(15)
                    .min(free_ids as u64) as usize
            } else {
                0
            };
            let id = Uuid::new_v4();
            let lease = budget.reserve(id, rs::DiskKind::LocalPayload, bound)?;
            o.checkpoint.inventory.insert(
                id,
                Artifact {
                    name: format!("{id}.data"),
                    identity: None,
                    sealed_proof: None,
                    kind: 1,
                    bound,
                    retired: false,
                },
            );
            for _ in 0..extra {
                let id = Uuid::new_v4();
                let reserved = budget.reserve(id, rs::DiskKind::LocalPayload, slot)?;
                o.checkpoint.inventory.insert(
                    id,
                    Artifact {
                        name: format!("{id}.data"),
                        identity: None,
                        sealed_proof: None,
                        kind: 1,
                        bound: slot,
                        retired: false,
                    },
                );
                o.payload_pool.push(reserved);
            }
            o.persist()?;
            lease
        };
        let id = lease.artifact();
        let artifact = o
            .checkpoint
            .inventory
            .get_mut(&id)
            .filter(|a| a.kind == 1 && a.identity.is_none() && !a.retired && a.bound >= bound)
            .ok_or_else(|| bad("payload exceeds its durable allocation intent"))?;
        artifact.bound = bound;
        lease.resize(bound)?;
        Ok((create_intended(&mut o, id)?, lease))
    })();
    if result.is_err() {
        o.poisoned = true;
    }
    result
}

/// Independent CoW snapshot on APFS, never a hardlink to authoritative ciphertext.
/// Unsupported filesystems use the existing bounded copy path.
pub(super) fn create_transfer(
    owner: &SharedOwner,
    id: Uuid,
    bound: u64,
    source: &Held,
) -> Result<(Held, bool)> {
    let mut o = owner.lock().map_err(|_| bad("owner lock"))?;
    let name = format!("{id}.data");
    o.intent(id, name.clone(), TRANSFER_COPY, bound)?;
    #[cfg(target_os = "macos")]
    {
        let result = (|| {
            let before = source.proof()?;
            let directory = noland_snapshot::SourcePath::new(o.root.path())?.open_directory()?;
            if native_metadata::identity_from_file(&directory)? != o.root.native_identity() {
                return Err(bad("transfer snapshot directory changed"));
            }
            let target =
                std::ffi::CString::new(name.as_str()).map_err(|_| bad("invalid snapshot name"))?;
            require_absent(&o.root, &name)?;
            // Both descriptors are held native objects. fclonefileat creates a
            // new exclusive destination; it cannot overwrite an existing name.
            let cloned = unsafe {
                libc::fclonefileat(
                    source.file()?.as_raw_fd(),
                    directory.as_raw_fd(),
                    target.as_ptr(),
                    0,
                )
            };
            if cloned != 0 {
                let error = std::io::Error::last_os_error();
                require_absent(&o.root, &name)?;
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENOTSUP | libc::EXDEV | libc::EINVAL)
                ) {
                    return Ok(None);
                }
                return Err(error.into());
            }
            let file = o.root.source(&name)?.open_partial_private(false)?;
            let id = native_metadata::identity_from_file(&file)?;
            let held = Held {
                root: o.root.clone(),
                name: name.clone(),
                id,
                file: Some(file),
            };
            held.verify()?;
            if id == source.identity()
                || source.proof()? != before
                || held.len()? != source.len()?
            {
                return Err(bad("transfer clone identity or source changed"));
            }
            held.sync()?;
            Ok(Some(held))
        })();
        match result {
            Ok(Some(held)) => {
                o.checkpoint.inventory.get_mut(&id).unwrap().identity =
                    Some(held.identity().into());
                o.save_progress(256)?;
                return Ok((held, true));
            }
            Ok(None) => {}
            Err(error) => {
                o.poisoned = true;
                return Err(error);
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = source;
    Ok((create_intended(&mut o, id)?, false))
}

pub(super) fn create_intended(o: &mut Owner, id: Uuid) -> Result<Held> {
    o.check_progress()?;
    let name = o
        .checkpoint
        .inventory
        .get(&id)
        .filter(|a| !a.retired && a.identity.is_none() && a.sealed_proof.is_none())
        .ok_or_else(|| bad("creation lacks exact native reservation"))?
        .name
        .clone();
    let result = (|| {
        o.inject(Fault::BeforeCreate)?;
        let held = Held::create(o.root.clone(), &name)?;
        if !o.checkpoint.restart_only {
            held.sync()?;
        }
        o.checkpoint.inventory.get_mut(&id).unwrap().identity = Some(held.identity().into());
        o.save_progress(256)?;
        Ok(held)
    })();
    if result.is_err() {
        o.poisoned = true;
    }
    result
}

pub(super) struct JournalFile {
    process_local: bool,
    pub held: Held,
    owner: SharedOwner,
    mutation: Option<FrameMutation>,
    stamp: rs::Digest,
}
impl JournalFile {
    pub fn new(held: Held, owner: SharedOwner) -> Result<Self> {
        let process_local = owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .checkpoint
            .restart_only;
        let stamp = held.proof()?;
        let fd = held.file()?.as_raw_fd();
        // Keep reads seekable, but have the kernel prevent writes from
        // overwriting existing bytes, even if a foreign writer races EOF.
        // SAFETY: the held File owns this descriptor; fcntl only takes integer flags here.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_APPEND) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self {
            process_local,
            held,
            owner,
            mutation: None,
            stamp,
        })
    }
    pub fn finish_redo(
        &mut self,
        intent: &FrameIntent,
        present: usize,
        charge: &mut rs::DiskLease,
    ) -> Result<rs::Digest> {
        let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        o.check()?;
        if charge.artifact() != o.checkpoint.journal
            || charge.reserved() < allocation(intent.end()?)?
            || self.held.verify_redo_prefix(intent, self.stamp)? != present
        {
            return Err(bad("journal redo reservation or verified offset changed"));
        }
        // The exclusive operation lock is held throughout validation and redo.
        let write = self.held.write_all(&intent.redo_bytes()?[present..]);
        let accounted = charge.reconcile(self.held.allocated()?);
        write?;
        accounted?;
        self.stamp = self.held.proof()?;
        self.sync_recovered(charge)
    }
    pub fn sync_recovered(&self, charge: &mut rs::DiskLease) -> Result<rs::Digest> {
        let synced = self.held.sync();
        let accounted = charge.reconcile(self.held.allocated()?);
        synced?;
        accounted?;
        if self.held.proof()? != self.stamp {
            return Err(bad("journal changed during redo sync"));
        }
        Ok(self.stamp)
    }
    pub fn stage(&mut self, mutation: FrameMutation) -> Result<()> {
        if self.mutation.is_some() {
            return Err(bad("journal mutation already staged"));
        }
        self.mutation = Some(mutation);
        Ok(())
    }
}
impl rs::JournalIo for JournalFile {
    fn process_local(&self) -> bool {
        self.process_local
    }
    fn append_process_local(
        &mut self,
        offset: u64,
        frame: &[u8],
        tip: rs::JournalTip,
    ) -> Result<()> {
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        o.check_progress()?;
        if !self.process_local
            || !o.checkpoint.restart_only
            || o.checkpoint.pending_frame.is_some()
            || self.held.len()? != offset
            || self.held.proof()? != self.stamp
            || tip.frame_digest != digest(frame)
            || tip.generation != next_generation(o.checkpoint.tip)?
        {
            return Err(bad("invalid process-local append"));
        }
        let intent = FrameIntent {
            previous: o.checkpoint.tip,
            offset,
            len: frame.len() as u64,
            tip,
            mutation: self.mutation.take().unwrap_or(FrameMutation::Header),
            redo_frame: None,
        };
        intent.validate(&o.checkpoint)?;
        let journal = o.checkpoint.journal;
        let bound = journal_allocation(intent.end()?)?;
        let artifact = o
            .checkpoint
            .inventory
            .get_mut(&journal)
            .ok_or_else(|| bad("journal inventory lost"))?;
        artifact.bound = artifact.bound.max(bound);
        o.checkpoint.pending_frame = Some(intent.clone());
        o.save_progress(0)?;
        let result = (|| {
            o.inject(Fault::AfterAppendIntent)?;
            self.held.write_all(frame)?;
            self.stamp = self.held.proof()?;
            o.inject(Fault::AfterAppendWrite)?;
            if self.held.len()? != intent.end()? || self.held.proof()? != self.stamp {
                return Err(bad("buffered journal append changed"));
            }
            o.settle_frame(&intent, true)?;
            o.inject(Fault::AfterTip)
        })();
        if result.is_err() {
            o.poisoned = true;
        }
        result
    }
    fn allocation_bound(&self, bytes: u64) -> Result<u64> {
        let bound = journal_allocation(bytes)?;
        let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        let old = o
            .checkpoint
            .inventory
            .get(&o.checkpoint.journal)
            .ok_or_else(|| bad("journal inventory missing"))?
            .bound;
        o.admit_work(bound.saturating_sub(old))?;
        Ok(bound.max(old))
    }
    fn append_and_sync(&mut self, offset: u64, frame: &[u8]) -> Result<()> {
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        o.check()?;
        if o.checkpoint.pending_frame.is_some()
            || self.held.len()? != offset
            || self.held.proof()? != self.stamp
        {
            return Err(bad(
                "journal append already pending or offset/identity changed",
            ));
        }
        let previous = o.checkpoint.tip;
        let intent = FrameIntent {
            previous,
            offset,
            len: frame.len() as u64,
            tip: rs::JournalTip {
                generation: next_generation(previous)?,
                frame_digest: digest(frame),
            },
            mutation: self.mutation.take().unwrap_or(FrameMutation::Header),
            redo_frame: Some(frame.to_vec()),
        };
        intent.validate(&o.checkpoint)?;
        let journal = o.checkpoint.journal;
        let bound = journal_allocation(intent.end()?)?;
        let artifact = o
            .checkpoint
            .inventory
            .get_mut(&journal)
            .ok_or_else(|| bad("journal inventory lost"))?;
        artifact.bound = artifact.bound.max(bound);
        o.checkpoint.pending_frame = Some(intent);
        o.save_progress(0)?;
        let result = (|| {
            o.inject(Fault::AfterAppendIntent)?;
            if self.held.len()? != offset || self.held.proof()? != self.stamp {
                return Err(bad("journal offset/identity changed after intent"));
            }
            #[cfg(test)]
            if o.fault == Some(Fault::TornAppendEnospc) {
                self.held.write_all(&frame[..frame.len().min(16)])?;
                return o.inject(Fault::TornAppendEnospc);
            }
            self.held.write_all(frame)?;
            self.stamp = self.held.proof()?;
            o.inject(Fault::AfterAppendWrite)?;
            self.held.sync_file()?;
            if self.held.proof()? != self.stamp {
                return Err(bad("journal changed during append sync"));
            }
            o.inject(Fault::AfterAppendFileSync)
        })();
        if result.is_err() {
            o.poisoned = true;
        }
        result
    }
    fn sync_directory(&mut self) -> Result<()> {
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        o.check()?;
        let result = self
            .held
            .root
            .flush()
            .and_then(|()| o.inject(Fault::AfterAppendDirectorySync));
        if result.is_err() {
            o.poisoned = true;
        }
        result
    }
    fn persist_tip_and_sync(&mut self, tip: rs::JournalTip) -> Result<()> {
        let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
        o.check()?;
        let result = (|| {
            let intent = o
                .checkpoint
                .pending_frame
                .clone()
                .filter(|intent| intent.tip == tip)
                .ok_or_else(|| bad("authoritative tip differs from append intent"))?;
            self.held.verify_frame(&intent)?;
            if self.held.proof()? != self.stamp {
                return Err(bad("journal changed before tip settlement"));
            }
            o.settle_frame(&intent, true)?;
            o.inject(Fault::AfterTip)
        })();
        if result.is_err() {
            o.poisoned = true;
        }
        result
    }
    fn allocated_bytes(&self) -> Result<u64> {
        self.held.allocated()
    }
}

pub(super) struct CacheFactory {
    pub owner: SharedOwner,
    pending_bound: std::cell::Cell<Option<u64>>,
}
impl CacheFactory {
    pub fn new(owner: SharedOwner) -> Self {
        Self {
            owner,
            pending_bound: std::cell::Cell::new(None),
        }
    }
}
struct CacheObject {
    held: Held,
    owner: SharedOwner,
    artifact: Uuid,
}
impl Read for CacheObject {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.held.read(b)
    }
}
impl Write for CacheObject {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.held.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        (|| -> Result<()> {
            self.held.sync()?;
            let proof = self.held.proof()?;
            let mut o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            o.checkpoint
                .inventory
                .get_mut(&self.artifact)
                .ok_or_else(|| bad("cache inventory lost"))?
                .sealed_proof = Some(proof);
            o.save_progress(256)
        })()
        .map_err(std::io::Error::other)
    }
}
impl Seek for CacheObject {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        self.held.seek(p)
    }
}
impl rs::CacheFile for CacheObject {
    fn truncate(&mut self) -> Result<()> {
        self.held.verify()?;
        self.held.file()?.set_len(0)?;
        Ok(())
    }
    fn allocated_bytes(&self) -> Result<u64> {
        self.held.allocated()
    }
    fn verify(&self) -> Result<()> {
        self.held.verify()
    }
    fn release(&mut self) -> Result<()> {
        release_owned(
            &self.owner,
            self.artifact,
            &mut self.held,
            ReleaseReason::Cache,
        )
    }
}
impl rs::CacheFactory for CacheFactory {
    fn allocation_bound(&self, logical: u64) -> Result<u64> {
        let bound = allocation(logical)?;
        self.pending_bound.set(Some(bound));
        Ok(bound)
    }
    fn create(&mut self, operation: Uuid, artifact: Uuid) -> Result<Box<dyn rs::CacheFile>> {
        let bound = {
            let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            if o.checkpoint.header.operation != operation {
                return Err(bad("cache operation mismatch"));
            }
            self.pending_bound
                .take()
                .ok_or_else(|| bad("cache allocation was not reserved"))?
        };
        let held = create_owned(&self.owner, artifact, 3, bound)?;
        Ok(Box::new(CacheObject {
            held,
            owner: self.owner.clone(),
            artifact,
        }))
    }
}

pub(super) struct LocalFiles {
    pub owner: SharedOwner,
}
impl rs::LocalReplay for LocalFiles {
    fn read_exact(&self, operation: Uuid, local: &rs::LocalSlice, output: &mut [u8]) -> Result<()> {
        let (root, artifact) = {
            let o = self.owner.lock().map_err(|_| bad("owner lock"))?;
            o.check()?;
            if o.checkpoint.header.operation != operation {
                return Err(bad("local operation mismatch"));
            }
            (
                o.root.clone(),
                o.checkpoint
                    .inventory
                    .get(&local.artifact)
                    .cloned()
                    .ok_or_else(|| bad("unknown local artifact"))?,
            )
        };
        let mut held = Held::open(root, &artifact)?;
        if held.proof()? != local.native_proof
            || held.len()? != local.object_bytes
            || held.hash()? != local.seal
        {
            return Err(bad("local seal/identity mismatch"));
        }
        held.seek(SeekFrom::Start(local.offset))?;
        held.read_exact(output)?;
        if held.hash()? != local.seal {
            return Err(bad("local changed during replay"));
        }
        held.verify()
    }
}
