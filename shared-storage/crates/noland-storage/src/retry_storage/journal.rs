// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use noland_crypto::{decrypt, encrypt, EncryptedBlob, NONCE_LEN};
use noland_state_core::Result;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroize;

const MAGIC: &[u8; 8] = b"QSRJ\x01\0\0\0";
const AAD: &[u8] = b"quicksave-retry-storage-journal-v1";

/// Supply an operation-native secret, NOT the repository master key. Key
/// separation prevents repository access from granting native capture authority.
pub struct JournalKey([u8; 32]);
impl JournalKey {
    pub fn from_native_secret(secret: &[u8; 32]) -> Self {
        Self(blake3::derive_key(
            "QuickSave native retry journal v1",
            secret,
        ))
    }
}
impl Drop for JournalKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalTip {
    pub generation: u64,
    pub frame_digest: Digest,
}

/// All callbacks run on the native journal owner. Implement append-only writes,
/// file sync, parent-directory durability, and a separately authenticated native
/// tip receipt. Failure is ambiguous: this journal becomes unusable until reopened.
pub trait JournalIo {
    /// Explicit non-resumable execution. Tokens remain process-local until
    /// publication; the native owner must reject reopening this capture.
    fn process_local(&self) -> bool {
        false
    }
    /// Separate from the durable API: append/validate a buffered frame and
    /// advance only the live owner's tip. No durability is promised here.
    fn append_process_local(
        &mut self,
        _offset: u64,
        _frame: &[u8],
        _tip: JournalTip,
    ) -> Result<()> {
        Err(invalid("process-local journal writes are unsupported"))
    }
    /// Include concurrent staging, native tip receipt and directory/block costs.
    fn allocation_bound(&self, logical_bytes: u64) -> Result<u64>;
    /// Verify the held object's identity and exact expected length before append,
    /// and verify identity again after syncing. Never overwrite existing bytes.
    fn append_and_sync(&mut self, expected_offset: u64, frame: &[u8]) -> Result<()>;
    fn sync_directory(&mut self) -> Result<()>;
    fn persist_tip_and_sync(&mut self, tip: JournalTip) -> Result<()>;
    fn allocated_bytes(&self) -> Result<u64>;
}

/// Mandatory admission check BEFORE a reference is accepted. For local
/// slices verify the operation-owned object seal + native identity, and sync
/// when the native owner permits resumable execution (not process-local mode);
/// for parents compare the FULL entry against the authenticated frozen index;
/// for uploads verify the durable immutable receipt, pack plan and ciphertext
/// identity. A queued upload/stat/listing is not a receipt.
pub trait BackingAuthority {
    fn verify(&self, header: &Header, reference: &ChunkReference) -> Result<()>;
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Header {
        header: Header,
    },
    Capture {
        reference: ChunkReference,
    },
    Uploaded {
        previous_reference: Digest,
        reference: ChunkReference,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    binding: Digest,
    generation: u64,
    previous: Digest,
    event: Event,
}

fn seal(key: &JournalKey, frame: &Frame) -> Result<Vec<u8>> {
    let plain = serde_json::to_vec(frame)?;
    if plain.len() + 8 + 4 + NONCE_LEN + 16 > MAX_FRAME_BYTES {
        return Err(invalid("journal frame too large"));
    }
    let blob = encrypt(&key.0, AAD, &plain)?;
    let mut out = Vec::with_capacity(12 + NONCE_LEN + blob.ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(blob.ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&blob.nonce);
    out.extend_from_slice(&blob.ciphertext);
    Ok(out)
}
fn open(key: &JournalKey, bytes: &[u8]) -> Result<Frame> {
    if bytes.len() > MAX_FRAME_BYTES || bytes.len() < 12 + NONCE_LEN + 16 || &bytes[..8] != MAGIC {
        return Err(invalid("unknown/truncated journal frame"));
    }
    let len = u32::from_le_bytes(bytes[8..12].try_into().expect("length")) as usize;
    if len != bytes.len() - 12 - NONCE_LEN {
        return Err(invalid("journal frame length mismatch"));
    }
    let blob = EncryptedBlob {
        nonce: bytes[12..12 + NONCE_LEN].try_into().expect("nonce"),
        ciphertext: bytes[12 + NONCE_LEN..].to_vec(),
    };
    Ok(serde_json::from_slice(&decrypt(&key.0, AAD, &blob)?)?)
}
fn reference_digest(reference: &ChunkReference) -> Result<Digest> {
    Ok(digest(&serde_json::to_vec(reference)?))
}

struct LocalState {
    local: LocalSlice,
    references: u64,
    readers: u64,
    claimed: bool,
}
struct Pin(Arc<Mutex<LocalState>>);
impl Drop for Pin {
    fn drop(&mut self) {
        self.0.lock().expect("local backing").readers -= 1;
    }
}

/// Only Journal can construct replay authority. Clones retain the same local pin
/// until the final clone is dropped; old snapshots cannot race local release.
#[derive(Clone)]
pub struct ReplayRef {
    pub(super) binding: Digest,
    pub(super) reference: ChunkReference,
    _pin: Option<Arc<Pin>>,
}
impl ReplayRef {
    pub fn reference(&self) -> &ChunkReference {
        &self.reference
    }
}

/// Eligibility only, never native deletion authority. Pass to DiskLease plus a
/// held-directory identity-checked release callback. No public constructor.
pub struct ReleasePermit {
    operation: Uuid,
    local: LocalSlice,
}
impl ReleasePermit {
    pub fn operation(&self) -> Uuid {
        self.operation
    }
    pub fn local(&self) -> &LocalSlice {
        &self.local
    }
    pub(super) fn matches(&self, operation: Uuid, artifact: Uuid) -> bool {
        self.operation == operation && self.local.artifact == artifact
    }
}

pub struct Journal {
    header: Header,
    binding: Digest,
    key: JournalKey,
    tip: JournalTip,
    bytes: u64,
    charge: DiskLease,
    poisoned: bool,
    references: BTreeMap<(Uuid, u64), ChunkReference>,
    tails: BTreeMap<Uuid, (u64, u64)>,
    locals: BTreeMap<Uuid, Arc<Mutex<LocalState>>>,
}
impl Journal {
    fn empty(header: Header, key: JournalKey, charge: DiskLease) -> Result<Self> {
        let binding = header.binding_digest()?;
        if charge.operation() != header.operation
            || charge.kind()? != DiskKind::Journal
            || charge.budget().limit() != header.limits.disk_bytes
            || charge.budget().max_artifacts() != header.limits.max_artifacts
        {
            return Err(invalid("journal disk owner mismatch"));
        }
        Ok(Self {
            header,
            binding,
            key,
            charge,
            tip: JournalTip {
                generation: 0,
                frame_digest: [0; 32],
            },
            bytes: 0,
            poisoned: false,
            references: BTreeMap::new(),
            tails: BTreeMap::new(),
            locals: BTreeMap::new(),
        })
    }
    pub fn create(
        header: Header,
        key: JournalKey,
        charge: DiskLease,
        io: &mut dyn JournalIo,
    ) -> Result<Self> {
        let mut j = Self::empty(header, key, charge)?;
        j.persist(
            Event::Header {
                header: j.header.clone(),
            },
            io,
        )?;
        Ok(j)
    }
    /// The tip MUST come from the host's authenticated durable native receipt,
    /// not this journal. Requiring exact tail equality rejects missing complete
    /// generations as well as truncated/tampered frames. Stream bounded frames;
    /// never load an unbounded journal into memory before calling this method.
    pub fn recover<B: AsRef<[u8]>>(
        header: Header,
        key: JournalKey,
        charge: DiskLease,
        frames: impl IntoIterator<Item = B>,
        expected_tip: JournalTip,
    ) -> Result<Self> {
        Self::recover_frames(
            header,
            key,
            charge,
            frames.into_iter().map(Ok),
            expected_tip,
        )
    }
    /// Read concatenated frames from an already-authorized native handle, with
    /// at most MAX_FRAME_BYTES staged. Reject short headers/bodies and exact-tail
    /// rollback; this method never opens a deserialized pathname.
    pub fn recover_from_reader(
        header: Header,
        key: JournalKey,
        charge: DiskLease,
        reader: &mut dyn std::io::Read,
        expected_tip: JournalTip,
    ) -> Result<Self> {
        let frames = std::iter::from_fn(|| match read_frame(reader) {
            Ok(Some(frame)) => Some(Ok(frame)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        });
        Self::recover_frames(header, key, charge, frames, expected_tip)
    }
    fn recover_frames<B: AsRef<[u8]>>(
        header: Header,
        key: JournalKey,
        charge: DiskLease,
        frames: impl IntoIterator<Item = Result<B>>,
        expected_tip: JournalTip,
    ) -> Result<Self> {
        let mut j = Self::empty(header, key, charge)?;
        let mut seen = false;
        for bytes in frames {
            let bytes = bytes?;
            let bytes = bytes.as_ref();
            let frame = open(&j.key, bytes)?;
            if frame.binding != j.binding
                || frame.previous != j.tip.frame_digest
                || frame.generation
                    != if seen {
                        j.tip
                            .generation
                            .checked_add(1)
                            .ok_or_else(|| invalid("generation overflow"))?
                    } else {
                        0
                    }
            {
                return Err(invalid("journal chain/scope mismatch"));
            }
            match frame.event {
                Event::Header { header } if !seen && header == j.header => {}
                Event::Capture { reference } if seen => {
                    j.validate_capture(&reference)?;
                    j.apply_capture(reference);
                }
                Event::Uploaded {
                    previous_reference,
                    reference,
                } if seen => {
                    j.validate_transition(previous_reference, &reference)?;
                    j.apply_transition(reference);
                }
                _ => return Err(invalid("unexpected journal event/header")),
            }
            j.bytes = j
                .bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| invalid("journal size overflow"))?;
            if j.bytes > j.header.limits.disk_bytes {
                return Err(invalid("journal exceeds disk limit"));
            }
            j.tip = JournalTip {
                generation: frame.generation,
                frame_digest: digest(bytes),
            };
            seen = true;
        }
        if !seen || j.tip != expected_tip || j.charge.reserved() < j.bytes {
            return Err(invalid("missing/extra journal generations"));
        }
        Ok(j)
    }
    pub fn header(&self) -> &Header {
        &self.header
    }
    /// Use this SAME ledger for local payload, sealed packs, restore/download
    /// ciphertext, journal staging and all reserved-but-unwritten allocation.
    pub fn disk_budget(&self) -> DiskBudget {
        self.charge.budget()
    }
    pub(super) fn validate_local_accounting(&self) -> Result<()> {
        let budget = self.disk_budget();
        for state in self.locals.values() {
            let s = state.lock().expect("local backing");
            if s.references != 0 {
                budget.validate_local(s.local.artifact, s.local.object_bytes)?;
            }
        }
        Ok(())
    }
    pub fn tip(&self) -> JournalTip {
        self.tip
    }
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }
    pub fn reference_count(&self) -> usize {
        self.references.len()
    }
    fn healthy(&self) -> Result<()> {
        if self.poisoned {
            Err(invalid("ambiguous durability; reopen journal"))
        } else {
            Ok(())
        }
    }
    fn persist(&mut self, event: Event, io: &mut dyn JournalIo) -> Result<()> {
        self.healthy()?;
        let generation = if self.bytes == 0 {
            0
        } else {
            self.tip
                .generation
                .checked_add(1)
                .ok_or_else(|| invalid("generation overflow"))?
        };
        let frame = seal(
            &self.key,
            &Frame {
                binding: self.binding,
                generation,
                previous: self.tip.frame_digest,
                event,
            },
        )?;
        let bytes = self
            .bytes
            .checked_add(frame.len() as u64)
            .ok_or_else(|| invalid("journal size overflow"))?;
        let bound = io.allocation_bound(bytes)?;
        if bound < bytes {
            return Err(invalid("journal allocation bound below logical size"));
        }
        self.charge.resize(bound)?;
        self.poisoned = true;
        if io.process_local() {
            let tip = JournalTip {
                generation,
                frame_digest: digest(&frame),
            };
            let write = io.append_process_local(self.bytes, &frame, tip);
            let accounting = self.charge.reconcile(io.allocated_bytes()?);
            write?;
            accounting?;
            self.tip = tip;
            self.bytes = bytes;
            self.poisoned = false;
            return Ok(());
        }
        let write = io.append_and_sync(self.bytes, &frame);
        // Account partial writes even when sync/write fails.
        let accounting = self.charge.reconcile(io.allocated_bytes()?);
        write?;
        accounting?;
        let directory = io.sync_directory();
        let accounting = self.charge.reconcile(io.allocated_bytes()?);
        directory?;
        accounting?;
        let tip = JournalTip {
            generation,
            frame_digest: digest(&frame),
        };
        let receipt = io.persist_tip_and_sync(tip);
        let accounting = self.charge.reconcile(io.allocated_bytes()?);
        receipt?;
        accounting?;
        self.tip = tip;
        self.bytes = bytes;
        self.poisoned = false;
        Ok(())
    }
    fn validate_capture(&self, r: &ChunkReference) -> Result<()> {
        r.validate(&self.header)?;
        if self.references.len() as u64 >= self.header.limits.max_references
            || self.references.contains_key(&(r.file, r.ordinal))
            || self.tails.get(&r.file).copied().unwrap_or((0, 0)) != (r.ordinal, r.file_offset)
            || r.ordinal == u64::MAX
        {
            return Err(invalid("capture sequence/limit mismatch"));
        }
        if let Some(local) = r.backing.local() {
            if let Some(state) = self.locals.get(&local.artifact) {
                let s = state.lock().expect("local backing");
                if s.claimed || s.references == 0 || !same_object(&s.local, local) {
                    return Err(invalid("local artifact resurrected or identity changed"));
                }
            }
        }
        Ok(())
    }
    fn apply_capture(&mut self, r: ChunkReference) {
        if let Some(local) = r.backing.local() {
            let s = self.locals.entry(local.artifact).or_insert_with(|| {
                Arc::new(Mutex::new(LocalState {
                    local: local.clone(),
                    references: 0,
                    readers: 0,
                    claimed: false,
                }))
            });
            s.lock().expect("local backing").references += 1;
        }
        self.tails.insert(
            r.file,
            (r.ordinal + 1, r.file_offset + u64::from(r.plaintext_len)),
        );
        self.references.insert((r.file, r.ordinal), r);
    }
    pub fn capture(
        &mut self,
        reference: ChunkReference,
        authority: &dyn BackingAuthority,
        io: &mut dyn JournalIo,
    ) -> Result<()> {
        self.healthy()?;
        self.validate_capture(&reference)?;
        if let Some(local) = reference.backing.local() {
            self.disk_budget()
                .validate_local(local.artifact, local.object_bytes)?;
        }
        authority.verify(&self.header, &reference)?;
        self.persist(
            Event::Capture {
                reference: reference.clone(),
            },
            io,
        )?;
        self.apply_capture(reference);
        Ok(())
    }
    fn validate_transition(&self, previous: Digest, r: &ChunkReference) -> Result<()> {
        r.validate(&self.header)?;
        let old = self
            .references
            .get(&(r.file, r.ordinal))
            .ok_or_else(|| invalid("transition missing capture"))?;
        if reference_digest(old)? != previous
            || old.file_offset != r.file_offset
            || old.chunk_hash != r.chunk_hash
            || old.plaintext_len != r.plaintext_len
            || old.backing.local().is_none()
            || !matches!(r.backing, Backing::UploadedPack { .. })
        {
            return Err(invalid("stale/non-upload backing transition"));
        }
        Ok(())
    }
    fn apply_transition(&mut self, r: ChunkReference) {
        let old = self
            .references
            .insert((r.file, r.ordinal), r)
            .expect("validated transition");
        let local = old.backing.local().expect("local transition");
        self.locals[&local.artifact]
            .lock()
            .expect("local backing")
            .references -= 1;
    }
    /// Compare-and-append: the old replay token must identify the exact current
    /// reference. Only local -> durably uploaded is supported; no hidden rebases.
    pub fn transition_uploaded(
        &mut self,
        old: &ReplayRef,
        backing: Backing,
        authority: &dyn BackingAuthority,
        io: &mut dyn JournalIo,
    ) -> Result<()> {
        self.healthy()?;
        if old.binding != self.binding {
            return Err(invalid("foreign transition token"));
        }
        let previous = reference_digest(&old.reference)?;
        let mut r = old.reference.clone();
        r.backing = backing;
        self.validate_transition(previous, &r)?;
        authority.verify(&self.header, &r)?;
        self.persist(
            Event::Uploaded {
                previous_reference: previous,
                reference: r.clone(),
            },
            io,
        )?;
        self.apply_transition(r);
        Ok(())
    }
    pub fn replay_ref(&self, file: Uuid, ordinal: u64) -> Result<ReplayRef> {
        self.healthy()?;
        let reference = self
            .references
            .get(&(file, ordinal))
            .ok_or_else(|| invalid("missing capture reference"))?
            .clone();
        let pin = if let Some(local) = reference.backing.local() {
            let state = self.locals[&local.artifact].clone();
            {
                let mut s = state.lock().expect("local backing");
                if s.claimed {
                    return Err(invalid("local backing released"));
                }
                s.readers = s
                    .readers
                    .checked_add(1)
                    .ok_or_else(|| invalid("reader overflow"))?;
            }
            Some(Arc::new(Pin(state)))
        } else {
            None
        };
        Ok(ReplayRef {
            binding: self.binding,
            reference,
            _pin: pin,
        })
    }
    pub fn release_permit(&mut self, artifact: Uuid) -> Result<ReleasePermit> {
        self.healthy()?;
        let mut s = self
            .locals
            .get(&artifact)
            .ok_or_else(|| invalid("unowned local release"))?
            .lock()
            .expect("local backing");
        if s.references != 0 || s.readers != 0 || s.claimed {
            return Err(invalid("local backing still referenced/pinned"));
        }
        s.claimed = true;
        Ok(ReleasePermit {
            operation: self.header.operation,
            local: s.local.clone(),
        })
    }
}
fn read_frame(reader: &mut dyn std::io::Read) -> Result<Option<Vec<u8>>> {
    let mut prefix = [0u8; 12];
    loop {
        match reader.read(&mut prefix[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    reader.read_exact(&mut prefix[1..])?;
    let len = u32::from_le_bytes(prefix[8..12].try_into().expect("length")) as usize;
    if &prefix[..8] != MAGIC || !(16..=MAX_FRAME_BYTES - 12 - NONCE_LEN).contains(&len) {
        return Err(invalid("unknown/oversized journal frame"));
    }
    let mut frame = vec![0; 12 + NONCE_LEN + len];
    frame[..12].copy_from_slice(&prefix);
    reader.read_exact(&mut frame[12..])?;
    Ok(Some(frame))
}
fn same_object(a: &LocalSlice, b: &LocalSlice) -> bool {
    a.artifact == b.artifact
        && a.object_bytes == b.object_bytes
        && a.seal == b.seal
        && a.native_proof == b.native_proof
}
