// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::{DownloadStreamConsumer, RemoteKey};
use async_trait::async_trait;
use noland_crypto::{encrypt, pack_key, MasterKey};
use noland_pack::PackCompression;
use noland_state_core::Result;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

fn master() -> MasterKey {
    MasterKey::from_bytes([7; 32])
}
fn key() -> JournalKey {
    JournalKey::from_native_secret(&[8; 32])
}

#[test]
fn unused_creation_reservations_require_absence_and_never_release_observed_allocation() {
    let budget = DiskBudget::new(Uuid::new_v4(), 4096, 8).unwrap();
    let id = Uuid::new_v4();
    let mut lease = budget.reserve(id, DiskKind::LocalPayload, 1024).unwrap();
    assert!(lease
        .release_uncreated(|| Err(noland_state_core::StateError::Conflict("present".into())))
        .is_err());
    assert_eq!(budget.usage().charged, 1024);
    lease.reconcile(1).unwrap();
    assert!(lease
        .release_uncreated(|| panic!("allocated reservation must be rejected first"))
        .is_err());
    assert_eq!(budget.usage().charged, 1024);
    let unused_id = Uuid::new_v4();
    let mut unused = budget
        .reserve(unused_id, DiskKind::LocalPayload, 512)
        .unwrap();
    // The native-absence callback is separately exercised by the pipeline tests.
    unused.release_uncreated(|| Ok(())).unwrap();
    assert_eq!(budget.usage().charged, 1024);
    assert!(budget
        .reserve(unused_id, DiskKind::LocalPayload, 512)
        .is_err());
}
fn header() -> Header {
    Header {
        format: FORMAT.into(),
        operation: Uuid::new_v4(),
        revision: 3,
        scope_digest: [1; 32],
        native_authority_digest: [2; 32],
        repository: [3; 32],
        provider_identity: [4; 32],
        key_binding: replay_key_binding(&master()),
        parent: Some(ParentBinding {
            bundle: Uuid::new_v4(),
            commit: Uuid::new_v4(),
            manifest_digest: [5; 32],
            index_digest: [6; 32],
        }),
        capture_policy_digest: [9; 32],
        replay_policy: ReplayPolicy::VerifiedRemotePrefix,
        limits: Limits {
            disk_bytes: 8 * 1024 * 1024,
            memory_bytes: 128 * 1024 * 1024,
            cache_bytes: 1024 * 1024,
            cache_packs: 2,
            workers: 2,
            queued_requests: 1,
            max_references: 128,
            max_artifacts: 128,
            remote_bytes: 8 * 1024 * 1024,
        },
    }
}
#[derive(Default)]
struct Io {
    frames: Vec<Vec<u8>>,
    tip: Option<JournalTip>,
    fail: u8,
    steps: Vec<u8>,
}
impl JournalIo for Io {
    fn allocation_bound(&self, n: u64) -> Result<u64> {
        Ok(n.div_ceil(4096) * 4096)
    }
    fn append_and_sync(&mut self, expected_offset: u64, frame: &[u8]) -> Result<()> {
        if self.frames.iter().map(|b| b.len() as u64).sum::<u64>() != expected_offset {
            return Err(invalid("journal length changed before append"));
        }
        self.steps.push(1);
        if self.fail == 1 {
            return Err(invalid("injected before append"));
        }
        if self.fail == 2 {
            self.frames.push(frame[..frame.len() / 2].to_vec());
            return Err(invalid("injected partial write/ENOSPC"));
        }
        self.frames.push(frame.to_vec());
        if self.fail == 3 {
            return Err(invalid("injected file sync"));
        }
        Ok(())
    }
    fn sync_directory(&mut self) -> Result<()> {
        self.steps.push(4);
        if self.fail == 4 {
            return Err(invalid("injected directory sync"));
        }
        Ok(())
    }
    fn persist_tip_and_sync(&mut self, tip: JournalTip) -> Result<()> {
        self.steps.push(5);
        if self.fail == 5 {
            return Err(invalid("injected native tip receipt"));
        }
        self.tip = Some(tip);
        Ok(())
    }
    fn allocated_bytes(&self) -> Result<u64> {
        self.allocation_bound(self.frames.iter().map(|b| b.len() as u64).sum())
    }
}
// Synthetic host authority: only references explicitly placed in its authenticated
// index/seal/receipt fixture are accepted. No production adapter bypass is provided.
#[derive(Default)]
struct Authority {
    admitted: Vec<ChunkReference>,
}
impl BackingAuthority for Authority {
    fn verify(&self, _: &Header, r: &ChunkReference) -> Result<()> {
        if self.admitted.contains(r) {
            Ok(())
        } else {
            Err(invalid("unsealed/unacknowledged backing"))
        }
    }
}
fn journal(h: Header) -> (Journal, Io) {
    let budget = DiskBudget::new(h.operation, h.limits.disk_bytes, h.limits.max_artifacts).unwrap();
    let charge = budget
        .reserve(Uuid::new_v4(), DiskKind::Journal, 0)
        .unwrap();
    let mut io = Io::default();
    (Journal::create(h, key(), charge, &mut io).unwrap(), io)
}
fn recover(h: Header, frames: &[Vec<u8>], tip: JournalTip, k: JournalKey) -> Result<Journal> {
    let budget = DiskBudget::new(h.operation, h.limits.disk_bytes, h.limits.max_artifacts)?;
    let charge = budget.reserve(
        Uuid::new_v4(),
        DiskKind::Journal,
        frames.iter().map(|b| b.len() as u64).sum(),
    )?;
    Journal::recover(h, k, charge, frames.iter().map(Vec::as_slice), tip)
}
fn local_ref(file: Uuid, payload: &[u8], artifact: Uuid) -> ChunkReference {
    ChunkReference {
        file,
        ordinal: 0,
        file_offset: 0,
        plaintext_len: payload.len() as u32,
        chunk_hash: chunk_hash(payload),
        backing: Backing::LocalSlice {
            local: LocalSlice {
                artifact,
                offset: 0,
                object_bytes: payload.len() as u64,
                seal: digest(payload),
                native_proof: [11; 32],
            },
        },
    }
}
fn capture(j: &mut Journal, io: &mut Io, r: ChunkReference) {
    if let Some(local) = r.backing.local() {
        let budget = j.disk_budget();
        if budget
            .validate_local(local.artifact, local.object_bytes)
            .is_err()
        {
            let allocated = local.object_bytes.div_ceil(4096) * 4096;
            let mut lease = budget
                .reserve(local.artifact, DiskKind::LocalPayload, allocated)
                .unwrap();
            lease.reconcile(allocated).unwrap();
        }
    }
    let auth = Authority {
        admitted: vec![r.clone()],
    };
    j.capture(r, &auth, io).unwrap();
}
fn pack(payloads: &[(&[u8], PackCompression)]) -> (Vec<u8>, Vec<ExactEntry>) {
    let id = Uuid::new_v4();
    let mut bytes = b"NLPK".to_vec();
    bytes.extend_from_slice(&2u32.to_le_bytes());
    bytes.extend_from_slice(id.as_bytes());
    let mut entries = Vec::new();
    for (payload, compression) in payloads {
        let hash = chunk_hash(payload);
        let stored = match compression {
            PackCompression::None => payload.to_vec(),
            PackCompression::Zstd => zstd::bulk::compress(payload, 3).unwrap(),
        };
        let encrypted = encrypt(
            &pack_key(&master(), &id.to_string()),
            hash.as_bytes(),
            &stored,
        )
        .unwrap();
        let entry = ExactEntry {
            pack_id: id.to_string(),
            chunk_hash: hash,
            offset: bytes.len() as u64,
            plaintext_len: payload.len() as u32,
            ciphertext_len: encrypted.ciphertext.len() as u32,
            compression: *compression,
            nonce: encrypted.nonce.to_vec(),
        };
        bytes.extend_from_slice(b"NLCH");
        bytes.extend_from_slice(&entry.plaintext_len.to_le_bytes());
        bytes.extend_from_slice(&entry.ciphertext_len.to_le_bytes());
        bytes.extend_from_slice(&entry.nonce);
        bytes.extend_from_slice(&encrypted.ciphertext);
        entries.push(entry);
    }
    (bytes, entries)
}
fn parent_ref(h: &Header, file: Uuid, entry: ExactEntry, bytes: &[u8]) -> ChunkReference {
    ChunkReference {
        file,
        ordinal: 0,
        file_offset: 0,
        plaintext_len: entry.plaintext_len,
        chunk_hash: entry.chunk_hash.clone(),
        backing: Backing::ParentPack {
            parent: h.parent.clone().unwrap(),
            pack: PackReference {
                repository: h.repository,
                entry,
                ciphertext: CiphertextIdentity {
                    bytes: bytes.len() as u64,
                    blake3: Some(digest(bytes)),
                },
            },
        },
    }
}
fn uploaded(h: &Header, entry: ExactEntry, bytes: &[u8]) -> Backing {
    Backing::UploadedPack {
        operation: h.operation,
        pack_plan: Uuid::new_v4(),
        upload_receipt: [12; 32],
        pack: PackReference {
            repository: h.repository,
            entry,
            ciphertext: CiphertextIdentity {
                bytes: bytes.len() as u64,
                blake3: Some(digest(bytes)),
            },
        },
    }
}

#[test]
fn journal_roundtrip_rejects_tamper_truncation_wrong_key_scope_and_tail_rollback() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let r = local_ref(Uuid::new_v4(), b"sealed bytes", Uuid::new_v4());
    capture(&mut j, &mut io, r.clone());
    assert_eq!(io.steps, [1, 4, 5, 1, 4, 5]);
    let opened = recover(h.clone(), &io.frames, j.tip(), key()).unwrap();
    assert_eq!(opened.replay_ref(r.file, 0).unwrap().reference(), &r);
    assert!(recover(h.clone(), &io.frames[..1], j.tip(), key()).is_err());
    for frame in 0..io.frames.len() {
        let mut bad = io.frames.clone();
        bad[frame].pop();
        assert!(recover(h.clone(), &bad, j.tip(), key()).is_err());
        let mut bad = io.frames.clone();
        let n = bad[frame].len() - 1;
        bad[frame][n] ^= 1;
        assert!(recover(h.clone(), &bad, j.tip(), key()).is_err());
    }
    assert!(recover(
        h.clone(),
        &io.frames,
        j.tip(),
        JournalKey::from_native_secret(&[0; 32])
    )
    .is_err());
    for field in 0..8 {
        let mut wrong = h.clone();
        match field {
            0 => wrong.operation = Uuid::new_v4(),
            1 => wrong.repository[0] ^= 1,
            2 => wrong.scope_digest[0] ^= 1,
            3 => wrong.key_binding[0] ^= 1,
            4 => wrong.revision += 1,
            5 => wrong.native_authority_digest[0] ^= 1,
            6 => wrong.parent.as_mut().unwrap().index_digest[0] ^= 1,
            _ => wrong.limits.remote_bytes += 1,
        }
        assert!(recover(wrong, &io.frames, j.tip(), key()).is_err());
    }
    let mut bad = io.frames.clone();
    bad[0][4] = 2;
    assert!(recover(h, &bad, j.tip(), key()).is_err());
}

#[test]
fn strict_schema_and_full_reference_admission() {
    let h = header();
    let (bytes, entries) = pack(&[(b"payload", PackCompression::None)]);
    let r = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
    let (mut j, mut io) = journal(h.clone());
    assert!(j
        .capture(r.clone(), &Authority::default(), &mut io)
        .is_err());
    assert!(!j.is_poisoned());
    let mut json = serde_json::to_value(&r).unwrap();
    json["backing"]["pack"]["entry"]["ignored"] = true.into();
    assert!(serde_json::from_value::<ChunkReference>(json).is_err());
    let mut json = serde_json::to_value(&r).unwrap();
    json["backing"]["kind"] = "future_pack".into();
    assert!(serde_json::from_value::<ChunkReference>(json).is_err());
    for field in 0..7 {
        let mut wrong = r.clone();
        let Backing::ParentPack { parent, pack } = &mut wrong.backing else {
            unreachable!()
        };
        match field {
            0 => parent.commit = Uuid::new_v4(),
            1 => pack.repository[0] ^= 1,
            2 => pack.entry.plaintext_len += 1,
            3 => pack.entry.chunk_hash = "0".repeat(64),
            4 => pack.entry.offset = u64::MAX,
            5 => pack.entry.nonce.pop().map(|_| ()).unwrap(),
            _ => pack.ciphertext.bytes -= 1,
        }
        assert!(wrong.validate(&h).is_err());
    }
    let mut retained = h.clone();
    retained.replay_policy = ReplayPolicy::RetainLocalPrefix;
    assert!(r.validate(&retained).is_err());
    capture(&mut j, &mut io, r.clone());
    assert!(j.capture(r, &Authority::default(), &mut io).is_err());
}

#[test]
fn durable_transition_release_waits_for_all_refs_pins_and_barriers() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let artifact = Uuid::new_v4();
    let r = local_ref(Uuid::new_v4(), b"old", artifact);
    let mut second = r.clone();
    second.file = Uuid::new_v4();
    capture(&mut j, &mut io, r.clone());
    capture(&mut j, &mut io, second.clone());
    let budget = j.disk_budget();
    let mut lease = budget.resume_lease(artifact).unwrap();
    lease.reconcile(4096).unwrap();
    assert!(lease
        .release_owned(None, || panic!("unowned delete"))
        .is_err());
    let (bytes, entries) = pack(&[(b"old", PackCompression::None)]);
    let backing = uploaded(&h, entries[0].clone(), &bytes);
    let token = j.replay_ref(r.file, 0).unwrap();
    let held = token.clone();
    for file in [r.file, second.file] {
        let old = j.replay_ref(file, 0).unwrap();
        let mut next = old.reference().clone();
        next.backing = backing.clone();
        j.transition_uploaded(
            &old,
            backing.clone(),
            &Authority {
                admitted: vec![next],
            },
            &mut io,
        )
        .unwrap();
        assert!(j.release_permit(artifact).is_err());
    }
    drop(token);
    assert!(j.release_permit(artifact).is_err());
    drop(held);
    let permit = j.release_permit(artifact).unwrap();
    let before = budget.usage();
    assert!(lease
        .release_owned(Some(&permit), || Err(invalid(
            "native replacement detected"
        )))
        .is_err());
    assert_eq!(budget.usage(), before);
    lease.release_owned(Some(&permit), || Ok(())).unwrap();
    assert_eq!(budget.usage().charged, before.charged - 4096);
    assert!(j.release_permit(artifact).is_err());
    assert!(budget.reserve(artifact, DiskKind::LocalPayload, 1).is_err());
    assert!(j
        .capture(
            local_ref(Uuid::new_v4(), b"old", artifact),
            &Authority::default(),
            &mut io
        )
        .is_err());
    let mut recovered = recover(h, &io.frames, j.tip(), key()).unwrap();
    assert!(recovered.release_permit(artifact).is_ok()); // native release still must verify presence/identity
}

#[test]
fn every_durability_failure_retains_old_backing_and_poisoned_owner() {
    for fail in 1..=5 {
        let h = header();
        let (mut j, mut io) = journal(h.clone());
        let r = local_ref(Uuid::new_v4(), b"old", Uuid::new_v4());
        let artifact = r.backing.local().unwrap().artifact;
        capture(&mut j, &mut io, r.clone());
        let previous_tip = j.tip();
        let (bytes, entries) = pack(&[(b"old", PackCompression::None)]);
        let backing = uploaded(&h, entries[0].clone(), &bytes);
        let old = j.replay_ref(r.file, 0).unwrap();
        let mut next = r.clone();
        next.backing = backing.clone();
        io.fail = fail;
        assert!(j
            .transition_uploaded(
                &old,
                backing,
                &Authority {
                    admitted: vec![next]
                },
                &mut io
            )
            .is_err());
        drop(old);
        assert!(j.is_poisoned());
        assert_eq!(j.tip(), previous_tip);
        assert!(j.release_permit(artifact).is_err());
        assert!(j.replay_ref(r.file, 0).is_err());
        let opened = recover(h, &io.frames, previous_tip, key());
        if fail == 1 {
            assert_eq!(
                opened.unwrap().replay_ref(r.file, 0).unwrap().reference(),
                &r
            );
        } else {
            assert!(opened.is_err());
        }
    }
}

#[test]
fn disk_budget_accounts_all_classes_rounding_partial_writes_and_retained_orphans() {
    let budget = DiskBudget::new(Uuid::new_v4(), 16384, 16).unwrap();
    let mut leases = Vec::new();
    for kind in [
        DiskKind::LocalPayload,
        DiskKind::SealedPack,
        DiskKind::DownloadCache,
        DiskKind::Journal,
    ] {
        let mut lease = budget.reserve(Uuid::new_v4(), kind, 4096).unwrap();
        lease.reconcile(1024).unwrap();
        leases.push(lease);
    }
    assert_eq!(budget.usage().charged, 16384);
    assert_eq!(budget.usage().allocated, 4096);
    assert_eq!(budget.usage().reserved_unwritten, 12288);
    assert!(budget
        .reserve(Uuid::new_v4(), DiskKind::DownloadCache, 1)
        .is_err());
    let id = leases[2].artifact();
    assert!(budget.resume_lease(id).is_err());
    assert!(leases[2].reconcile(8192).is_err());
    assert_eq!(budget.usage().charged, 20480);
    drop(leases);
    assert_eq!(budget.usage().charged, 20480);
    let mut lease = budget.resume_lease(id).unwrap();
    assert!(lease
        .release_owned(None, || Err(invalid("native release failure")))
        .is_err());
    assert_eq!(budget.usage().charged, 20480);
    lease.release_owned(None, || Ok(())).unwrap();
    assert_eq!(budget.usage().charged, 12288);
    assert_eq!(budget.usage().peak, 20480);
}

#[derive(Default)]
struct Local {
    data: BTreeMap<Uuid, Vec<u8>>,
    reads: Cell<usize>,
}
impl LocalReplay for Local {
    fn read_exact(&self, _: Uuid, local: &LocalSlice, output: &mut [u8]) -> Result<()> {
        self.reads.set(self.reads.get() + 1);
        let data = self
            .data
            .get(&local.artifact)
            .ok_or_else(|| invalid("missing local"))?;
        if digest(data) != local.seal || local.native_proof != [11; 32] {
            return Err(invalid("native seal/identity"));
        }
        let start = local.offset as usize;
        output.copy_from_slice(
            data.get(start..start + output.len())
                .ok_or_else(|| invalid("short local"))?,
        );
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Mode {
    Good,
    Truncated,
    Tampered,
    Missing,
    AuthFailure,
    Oversized,
    FailAfterFinish,
    IgnoreLateWriteError,
    WaitAfterFinish,
    Restart,
}
struct Provider {
    bytes: Vec<u8>,
    identity: Digest,
    calls: Rc<Cell<u64>>,
    mode: Mode,
}
#[async_trait(?Send)]
impl ReplayProvider for Provider {
    fn identity(&self) -> Result<Digest> {
        Ok(self.identity)
    }
    async fn stream(&self, _: &RemoteKey, consumer: &dyn DownloadStreamConsumer) -> Result<()> {
        self.calls.set(self.calls.get() + 1); // Rc deliberately makes this provider !Send
        if matches!(self.mode, Mode::Missing | Mode::AuthFailure) {
            return Err(invalid("missing/auth fixture"));
        }
        let mut bytes = self.bytes.clone();
        match self.mode {
            Mode::Truncated => {
                bytes.pop();
            }
            Mode::Tampered => {
                let n = bytes.len() - 1;
                bytes[n] ^= 1;
            }
            Mode::Oversized => bytes.push(0),
            _ => {}
        }
        if matches!(self.mode, Mode::Restart) {
            consumer.write(&bytes[..bytes.len() / 2]).await?;
            consumer.restart().await?;
        }
        for slice in bytes.chunks(13) {
            consumer.write(slice).await?;
        }
        consumer.finish().await?;
        if matches!(self.mode, Mode::IgnoreLateWriteError) {
            let _ = consumer.write(b"extra after EOF").await;
        }
        if matches!(self.mode, Mode::FailAfterFinish) {
            return Err(invalid("transport failed after finish"));
        }
        if matches!(self.mode, Mode::WaitAfterFinish) {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
}
#[derive(Default)]
struct FileState {
    bytes: Cursor<Vec<u8>>,
    removed: bool,
    deny_release: bool,
    deny_verify: bool,
    fail_write: bool,
}
struct MemoryFile(Arc<Mutex<FileState>>);
impl Read for MemoryFile {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().bytes.read(b)
    }
}
impl Write for MemoryFile {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let mut s = self.0.lock().unwrap();
        if s.fail_write {
            return Err(std::io::Error::from_raw_os_error(28));
        }
        s.bytes.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Seek for MemoryFile {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        self.0.lock().unwrap().bytes.seek(p)
    }
}
impl CacheFile for MemoryFile {
    fn truncate(&mut self) -> Result<()> {
        self.0.lock().unwrap().bytes = Cursor::new(Vec::new());
        Ok(())
    }
    fn allocated_bytes(&self) -> Result<u64> {
        Ok((self.0.lock().unwrap().bytes.get_ref().len() as u64).div_ceil(4096) * 4096)
    }
    fn verify(&self) -> Result<()> {
        let s = self.0.lock().unwrap();
        if s.removed || s.deny_verify {
            Err(invalid("native identity changed"))
        } else {
            Ok(())
        }
    }
    fn release(&mut self) -> Result<()> {
        let mut s = self.0.lock().unwrap();
        if s.deny_release {
            return Err(invalid("release refused"));
        }
        s.removed = true;
        s.bytes = Cursor::new(Vec::new());
        Ok(())
    }
}
#[derive(Default)]
struct Factory {
    files: Vec<Arc<Mutex<FileState>>>,
    fail_write: bool,
}
impl CacheFactory for Factory {
    fn allocation_bound(&self, n: u64) -> Result<u64> {
        Ok(n.div_ceil(4096) * 4096)
    }
    fn create(&mut self, _: Uuid, _: Uuid) -> Result<Box<dyn CacheFile>> {
        let s = Arc::new(Mutex::new(FileState {
            fail_write: self.fail_write,
            ..Default::default()
        }));
        self.files.push(s.clone());
        Ok(Box::new(MemoryFile(s)))
    }
}
async fn request(
    cache: &mut ReplayCache,
    worker: &mut ReplayWorker,
    token: ReplayRef,
    provider: &Provider,
    local: &Local,
    factory: &mut Factory,
) -> Result<Vec<u8>> {
    let (read, served) = tokio::join!(
        worker.read_async(token),
        cache.serve_once(provider, local, factory)
    );
    assert!(served.unwrap());
    read.map(|r| r.as_ref().to_vec())
}

#[tokio::test]
async fn mixed_local_parent_uploaded_replay_and_shared_pack_cache() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let payload = vec![b'z'; 32768];
    let (bytes, entries) = pack(&[
        (b"remote", PackCompression::None),
        (&payload, PackCompression::Zstd),
    ]);
    let local_r = local_ref(Uuid::new_v4(), b"local", Uuid::new_v4());
    let mut local = Local::default();
    local
        .data
        .insert(local_r.backing.local().unwrap().artifact, b"local".to_vec());
    capture(&mut j, &mut io, local_r.clone());
    let parent = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
    capture(&mut j, &mut io, parent.clone());
    let mut upload = parent_ref(&h, Uuid::new_v4(), entries[1].clone(), &bytes);
    upload.backing = uploaded(&h, entries[1].clone(), &bytes);
    capture(&mut j, &mut io, upload.clone());
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let provider = Provider {
        bytes: bytes.clone(),
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::Good,
    };
    let mut factory = Factory::default();
    for (r, expected) in [
        (&local_r, b"local".as_slice()),
        (&parent, b"remote".as_slice()),
        (&upload, payload.as_slice()),
        (&parent, b"remote".as_slice()),
    ] {
        assert_eq!(
            request(
                &mut cache,
                &mut workers[0],
                j.replay_ref(r.file, 0).unwrap(),
                &provider,
                &local,
                &mut factory
            )
            .await
            .unwrap(),
            expected
        );
    }
    assert_eq!(provider.calls.get(), 1);
    assert_eq!(factory.files.len(), 1);
    assert_eq!(cache.metrics().cache_hits, 2);
    assert_eq!(cache.metrics().replay_local_bytes, 5);
    assert_eq!(cache.metrics().replay_remote_bytes, bytes.len() as u64);
    assert_eq!(cache.cache_reserved_bytes(), 4096);
    let before = j.disk_budget().usage().charged;
    factory.files[0].lock().unwrap().deny_release = true;
    assert!(cache.release_cache().is_err());
    assert_eq!(j.disk_budget().usage().charged, before);
    factory.files[0].lock().unwrap().deny_release = false;
    cache.release_cache().unwrap();
    assert_eq!(j.disk_budget().usage().charged, before - 4096);
}

#[tokio::test]
async fn remote_faults_never_expose_bytes_and_failures_can_retry() {
    for mode in [
        Mode::Truncated,
        Mode::Tampered,
        Mode::Missing,
        Mode::AuthFailure,
        Mode::Oversized,
        Mode::FailAfterFinish,
        Mode::IgnoreLateWriteError,
    ] {
        let h = header();
        let (mut j, mut io) = journal(h.clone());
        let (bytes, entries) = pack(&[(b"verified only", PackCompression::None)]);
        let mut r = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
        // Exercise AEAD failure independent of a whole-object checksum.
        if matches!(mode, Mode::Tampered) {
            let Backing::ParentPack { pack, .. } = &mut r.backing else {
                unreachable!()
            };
            pack.ciphertext.blake3 = None;
        }
        capture(&mut j, &mut io, r.clone());
        let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
        let mut provider = Provider {
            bytes,
            identity: h.provider_identity,
            calls: Rc::default(),
            mode,
        };
        let mut factory = Factory::default();
        let local = Local::default();
        assert!(request(
            &mut cache,
            &mut workers[0],
            j.replay_ref(r.file, 0).unwrap(),
            &provider,
            &local,
            &mut factory
        )
        .await
        .is_err());
        provider.mode = Mode::Good;
        assert_eq!(
            request(
                &mut cache,
                &mut workers[0],
                j.replay_ref(r.file, 0).unwrap(),
                &provider,
                &local,
                &mut factory
            )
            .await
            .unwrap(),
            b"verified only"
        );
        assert_eq!(provider.calls.get(), 2);
    }
}

#[tokio::test]
async fn cancellation_after_consumer_finish_cannot_promote_unfinished_transport() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let (bytes, entries) = pack(&[(b"pending transport", PackCompression::None)]);
    let r = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
    capture(&mut j, &mut io, r.clone());
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let mut provider = Provider {
        bytes,
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::WaitAfterFinish,
    };
    let mut factory = Factory::default();
    let local = Local::default();
    let (result, served) = tokio::join!(
        workers[0].read_async(j.replay_ref(r.file, 0).unwrap()),
        tokio::time::timeout(
            std::time::Duration::from_millis(20),
            cache.serve_once(&provider, &local, &mut factory)
        )
    );
    assert!(result.is_err());
    assert!(served.is_err());
    assert_eq!(cache.cache_reserved_bytes(), 4096);
    provider.mode = Mode::Good;
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_ok());
    assert_eq!(provider.calls.get(), 2);
    assert_eq!(factory.files.len(), 1);
}

#[tokio::test]
async fn cache_and_aggregate_disk_and_network_limits_are_enforced() {
    let mut h = header();
    h.limits.cache_bytes = 4096;
    h.limits.remote_bytes = 10;
    let (mut j, mut io) = journal(h.clone());
    let (bytes, entries) = pack(&[(b"network ceiling", PackCompression::None)]);
    let r = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
    capture(&mut j, &mut io, r.clone());
    let budget = j.disk_budget();
    let _payload = budget
        .reserve(
            Uuid::new_v4(),
            DiskKind::LocalPayload,
            h.limits.disk_bytes - budget.usage().charged,
        )
        .unwrap();
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let provider = Provider {
        bytes,
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::Good,
    };
    let mut factory = Factory::default();
    let local = Local::default();
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert_eq!(provider.calls.get(), 0);
    assert!(factory.files.is_empty());
    drop(_payload); // A drop must NOT make physical disk available.
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());

    let (mut j, mut io) = journal(h);
    capture(&mut j, &mut io, r.clone());
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert_eq!(cache.metrics().replay_remote_bytes, 0);
    assert_eq!(provider.calls.get(), 0);
    assert!(cache.cache_reserved_bytes() <= 4096);
}

#[tokio::test]
async fn native_enospc_scope_and_cached_ciphertext_mutation_fail_closed() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let (bytes, entries) = pack(&[(b"payload", PackCompression::None)]);
    let r = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
    capture(&mut j, &mut io, r.clone());
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let mut provider = Provider {
        bytes,
        identity: [0; 32],
        calls: Rc::default(),
        mode: Mode::Good,
    };
    let mut factory = Factory {
        fail_write: true,
        ..Default::default()
    };
    let local = Local::default();
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert_eq!(provider.calls.get(), 0);
    provider.identity = h.provider_identity;
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    factory.files[0].lock().unwrap().fail_write = false;
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_ok());
    let n = factory.files[0].lock().unwrap().bytes.get_ref().len();
    factory.files[0].lock().unwrap().bytes.get_mut()[n - 1] ^= 1;
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert!(ReplayCache::new(&j, MasterKey::from_bytes([0; 32])).is_err());
}

#[tokio::test]
async fn blocking_reader_reconstructs_exact_order_and_rejects_missing_tail() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let file = Uuid::new_v4();
    let first = local_ref(file, b"first", Uuid::new_v4());
    let mut second = local_ref(file, b"second", Uuid::new_v4());
    second.ordinal = 1;
    second.file_offset = 5;
    let mut local = Local::default();
    local
        .data
        .insert(first.backing.local().unwrap().artifact, b"first".to_vec());
    local
        .data
        .insert(second.backing.local().unwrap().artifact, b"second".to_vec());
    capture(&mut j, &mut io, first);
    capture(&mut j, &mut io, second);
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let mut worker = workers.pop().unwrap();
    drop(workers);
    let refs = vec![
        Ok(j.replay_ref(file, 0).unwrap()),
        Ok(j.replay_ref(file, 1).unwrap()),
    ];
    let producer = tokio::task::spawn_blocking(move || {
        let mut reader = worker.reader(file, 3, 12, refs.into_iter());
        let mut out = Vec::new();
        assert!(reader.read_to_end(&mut out).is_err());
        assert_eq!(out, b"firstsecond");
        assert!(reader.read(&mut [0; 1]).is_err());
    });
    let provider = Provider {
        bytes: Vec::new(),
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::Missing,
    };
    let mut factory = Factory::default();
    while cache
        .serve_once(&provider, &local, &mut factory)
        .await
        .unwrap()
    {}
    producer.await.unwrap();
    assert_eq!(provider.calls.get(), 0);
}

#[tokio::test]
async fn provider_restart_counts_all_network_and_queue_close_unblocks_worker() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let (bytes, entries) = pack(&[(b"restart", PackCompression::None)]);
    let size = bytes.len() as u64;
    let r = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
    capture(&mut j, &mut io, r.clone());
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let provider = Provider {
        bytes,
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::Restart,
    };
    let mut factory = Factory::default();
    let local = Local::default();
    assert_eq!(
        request(
            &mut cache,
            &mut workers[0],
            j.replay_ref(r.file, 0).unwrap(),
            &provider,
            &local,
            &mut factory
        )
        .await
        .unwrap(),
        b"restart"
    );
    assert_eq!(cache.metrics().replay_remote_bytes, size + size / 2);
    cache.close();
    assert!(workers[0]
        .read_async(j.replay_ref(r.file, 0).unwrap())
        .await
        .is_err());
}

#[test]
fn local_capture_and_recovered_replay_require_the_same_operation_disk_ledger() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let r = local_ref(Uuid::new_v4(), b"bytes", Uuid::new_v4());
    let authority = Authority {
        admitted: vec![r.clone()],
    };
    assert!(j.capture(r.clone(), &authority, &mut io).is_err());
    assert!(!j.is_poisoned());
    assert_eq!(j.reference_count(), 0);
    capture(&mut j, &mut io, r.clone());
    let recovered = recover(h, &io.frames, j.tip(), key()).unwrap();
    assert!(ReplayCache::new(&recovered, master()).is_err());
    let local = r.backing.local().unwrap();
    let mut charge = recovered
        .disk_budget()
        .reserve(local.artifact, DiskKind::LocalPayload, 4096)
        .unwrap();
    charge.reconcile(4096).unwrap();
    assert!(ReplayCache::new(&recovered, master()).is_ok());
}

#[test]
fn frozen_memory_artifact_and_chunk_limits_are_not_advisory() {
    let mut h = header();
    h.limits.memory_bytes = h.limits.core_memory_bound().unwrap() - 1;
    assert!(h.validate().is_err());
    h.limits.memory_bytes += 1;
    assert!(h.validate().is_ok());
    h.limits.workers = 0;
    assert!(h.validate().is_err());
    let budget = DiskBudget::new(Uuid::new_v4(), 8192, 1).unwrap();
    let mut lease = budget
        .reserve(Uuid::new_v4(), DiskKind::DownloadCache, 4096)
        .unwrap();
    lease.release_owned(None, || Ok(())).unwrap();
    assert!(budget
        .reserve(Uuid::new_v4(), DiskKind::DownloadCache, 4096)
        .is_err());
    let mut r = local_ref(Uuid::new_v4(), b"bytes", Uuid::new_v4());
    r.plaintext_len = noland_state_core::constants::FASTCDC_MAX as u32 + 1;
    assert!(r.validate(&header()).is_err());
}

#[test]
fn bounded_journal_handle_reader_rejects_short_oversized_and_extra_frames() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    capture(
        &mut j,
        &mut io,
        local_ref(Uuid::new_v4(), b"bytes", Uuid::new_v4()),
    );
    let stream: Vec<u8> = io.frames.concat();
    let read = |bytes: &[u8]| {
        let budget =
            DiskBudget::new(h.operation, h.limits.disk_bytes, h.limits.max_artifacts).unwrap();
        let charge = budget
            .reserve(Uuid::new_v4(), DiskKind::Journal, stream.len() as u64)
            .unwrap();
        Journal::recover_from_reader(h.clone(), key(), charge, &mut Cursor::new(bytes), j.tip())
    };
    assert_eq!(read(&stream).unwrap().reference_count(), 1);
    for end in [0, 1, 11, 12, io.frames[0].len(), stream.len() - 1] {
        assert!(read(&stream[..end]).is_err());
    }
    let mut oversized = stream.clone();
    oversized[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(read(&oversized).is_err());
    let mut extra = stream.clone();
    extra.extend_from_slice(&io.frames[1]);
    assert!(read(&extra).is_err());
    let mut unknown = h;
    unknown.format = "native-capture-v4".into();
    assert!(unknown.validate().is_err());
}

#[test]
fn unacknowledged_upload_and_stale_transitions_never_release_plaintext() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let r = local_ref(Uuid::new_v4(), b"sealed", Uuid::new_v4());
    capture(&mut j, &mut io, r.clone());
    let old = j.replay_ref(r.file, 0).unwrap();
    let tip = j.tip();
    let (bytes, entries) = pack(&[(b"sealed", PackCompression::None)]);
    let backing = uploaded(&h, entries[0].clone(), &bytes);
    assert!(j
        .transition_uploaded(&old, backing.clone(), &Authority::default(), &mut io)
        .is_err());
    assert_eq!(j.tip(), tip);
    assert!(!j.is_poisoned());
    let parent = parent_ref(&h, r.file, entries[0].clone(), &bytes);
    assert!(j
        .transition_uploaded(&old, parent.backing, &Authority::default(), &mut io)
        .is_err());
    let mut next = r.clone();
    next.backing = backing.clone();
    let auth = Authority {
        admitted: vec![next],
    };
    j.transition_uploaded(&old, backing.clone(), &auth, &mut io)
        .unwrap();
    assert!(j
        .transition_uploaded(&old, backing, &auth, &mut io)
        .is_err());
    assert!(j
        .release_permit(r.backing.local().unwrap().artifact)
        .is_err());
}

#[tokio::test]
async fn lru_eviction_respects_cache_bytes_and_never_releases_replaced_objects() {
    let mut h = header();
    h.limits.cache_bytes = 4096;
    let (mut j, mut io) = journal(h.clone());
    let (one, e1) = pack(&[(b"one", PackCompression::None)]);
    let (two, e2) = pack(&[(b"two", PackCompression::None)]);
    let (big, e3) = pack(&[(&vec![1; 4096], PackCompression::None)]);
    let r1 = parent_ref(&h, Uuid::new_v4(), e1[0].clone(), &one);
    let r2 = parent_ref(&h, Uuid::new_v4(), e2[0].clone(), &two);
    let r3 = parent_ref(&h, Uuid::new_v4(), e3[0].clone(), &big);
    for r in [&r1, &r2, &r3] {
        capture(&mut j, &mut io, r.clone());
    }
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let mut provider = Provider {
        bytes: one,
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::Good,
    };
    let mut factory = Factory::default();
    let local = Local::default();
    assert_eq!(
        request(
            &mut cache,
            &mut workers[0],
            j.replay_ref(r1.file, 0).unwrap(),
            &provider,
            &local,
            &mut factory
        )
        .await
        .unwrap(),
        b"one"
    );
    factory.files[0].lock().unwrap().deny_verify = true;
    provider.bytes = two;
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r2.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert_eq!(provider.calls.get(), 1);
    assert!(!factory.files[0].lock().unwrap().removed);
    factory.files[0].lock().unwrap().deny_verify = false;
    assert_eq!(
        request(
            &mut cache,
            &mut workers[0],
            j.replay_ref(r2.file, 0).unwrap(),
            &provider,
            &local,
            &mut factory
        )
        .await
        .unwrap(),
        b"two"
    );
    assert!(factory.files[0].lock().unwrap().removed);
    assert_eq!(cache.cache_reserved_bytes(), 4096);
    provider.bytes = big;
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r3.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert_eq!(provider.calls.get(), 2);
    assert_eq!(factory.files.len(), 2);
    assert!(j.disk_budget().usage().peak <= h.limits.disk_bytes);
}

#[tokio::test]
async fn foreign_replay_and_local_hash_corruption_never_expose_bytes() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let mut r = local_ref(Uuid::new_v4(), b"bytes", Uuid::new_v4());
    let mut local = Local::default();
    local
        .data
        .insert(r.backing.local().unwrap().artifact, b"bytes".to_vec());
    r.chunk_hash = chunk_hash(b"other");
    capture(&mut j, &mut io, r.clone());
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let provider = Provider {
        bytes: Vec::new(),
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::Missing,
    };
    let mut factory = Factory::default();
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert_eq!(cache.metrics().replay_local_bytes, 0);
    let mut foreign = h;
    foreign.operation = Uuid::new_v4();
    let (mut j2, mut io2) = journal(foreign);
    capture(&mut j2, &mut io2, r.clone());
    assert!(request(
        &mut cache,
        &mut workers[0],
        j2.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
    assert_eq!(local.reads.get(), 1);
    assert_eq!(provider.calls.get(), 0);
}

#[tokio::test]
async fn authenticated_compressed_payload_cannot_exceed_referenced_plaintext_length() {
    let h = header();
    let (mut j, mut io) = journal(h.clone());
    let (mut bytes, mut entries) = pack(&[(&vec![b'z'; 32768], PackCompression::Zstd)]);
    // The record is valid AEAD but its authenticated index claims a much smaller
    // output. Even matching on-disk headers must not bypass the decoder bound.
    entries[0].plaintext_len = 4;
    bytes[28..32].copy_from_slice(&4u32.to_le_bytes());
    let r = parent_ref(&h, Uuid::new_v4(), entries[0].clone(), &bytes);
    capture(&mut j, &mut io, r.clone());
    let (mut cache, mut workers) = ReplayCache::new(&j, master()).unwrap();
    let provider = Provider {
        bytes,
        identity: h.provider_identity,
        calls: Rc::default(),
        mode: Mode::Good,
    };
    let mut factory = Factory::default();
    let local = Local::default();
    assert!(request(
        &mut cache,
        &mut workers[0],
        j.replay_ref(r.file, 0).unwrap(),
        &provider,
        &local,
        &mut factory
    )
    .await
    .is_err());
}
