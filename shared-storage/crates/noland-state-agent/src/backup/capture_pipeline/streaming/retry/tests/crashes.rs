// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use files::{Fault, FrameMutation, ReleaseReason};

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    owner: Arc<TestAuthority>,
    provider: LocalStorage,
    master: MasterKey,
    header: rs::Header,
    _temp: Temp,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("quicksave-unix-crash-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let temp = Temp(root);
        let op = Uuid::new_v4();
        let owner = TestAuthority::new(&temp.0.join("native"), op);
        let provider = LocalStorage::new(temp.0.join("provider"));
        let master = MasterKey::generate();
        let header = header(op, &master, &provider);
        Self {
            owner,
            provider,
            master,
            header,
            _temp: temp,
        }
    }
    fn open(&self) -> Result<Runtime> {
        Runtime::open(self.owner.clone(), self.header.clone(), BTreeMap::new())
    }
    fn checkpoint(&self) -> Checkpoint {
        serde_json::from_slice(&self.owner.load().unwrap().unwrap()).unwrap()
    }
    fn replace(&self, checkpoint: &Checkpoint) {
        self.owner
            .store(
                self.owner.load().unwrap().as_deref().map(digest),
                &serde_json::to_vec(checkpoint).unwrap(),
            )
            .unwrap();
    }
    fn journal_path(&self) -> PathBuf {
        let checkpoint = self.checkpoint();
        self.owner
            .data
            .path()
            .join(&checkpoint.inventory[&checkpoint.journal].name)
    }
    fn artifact_path(&self, id: Uuid) -> PathBuf {
        self.owner
            .data
            .path()
            .join(&self.checkpoint().inventory[&id].name)
    }
}
fn inject(runtime: &Runtime, fault: Fault) {
    runtime.owner.lock().unwrap().fault = Some(fault);
}
fn counts(runtime: &Runtime) -> usize {
    runtime.journal.lock().unwrap().reference_count()
}
fn assert_native_accounting(runtime: &Runtime, f: &Fixture, checkpoint: &Checkpoint) {
    use std::os::unix::fs::MetadataExt;

    let mut reserved = runtime.owner.lock().unwrap().metadata.reserved();
    let mut allocated = f.owner.checkpoint_allocated_bytes().unwrap()
        + files::directory_allocation(&f.owner.data).unwrap();
    for artifact in checkpoint.inventory.values().filter(|a| !a.retired) {
        let blocks = std::fs::metadata(f.owner.data.path().join(&artifact.name))
            .unwrap()
            .blocks();
        assert!(blocks * 512 <= artifact.bound);
        allocated += blocks * 512;
        reserved += artifact.bound;
    }
    let usage = runtime.budget.usage();
    assert_eq!(usage.charged, reserved);
    assert_eq!(usage.allocated, allocated);
    assert_eq!(usage.reserved_unwritten, reserved - allocated);
}
const FIRST: &[u8] = b"a journaled prefix that must never be recaptured";
const NEXT: &[u8] = b"the exact next independently sealed payload";

#[test]
fn fresh_start_hot_updates_do_not_walk_full_metadata_or_sync_each_frame() {
    let f = Fixture::new();
    f.owner.restart_only.store(true, Ordering::Release);
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let walks = runtime.owner.lock().unwrap().checkpoint_size_walks;
    // This boundary is reached only by the durable journal API.
    inject(&runtime, Fault::AfterAppendFileSync);
    for ordinal in 1..100 {
        runtime.capture(0, ordinal, chunk(FIRST), FIRST).unwrap();
        let o = runtime.owner.lock().unwrap();
        assert!(serde_json::to_vec(&o.checkpoint).unwrap().len() as u64 <= o.progress_bound);
    }
    assert_eq!(runtime.owner.lock().unwrap().checkpoint_size_walks, walks);
    assert_eq!(runtime.owner.lock().unwrap().verified_local.len(), 1);
    // Cached hashing never permits a changed native object.
    let id = runtime.local_by_hash[&chunk(FIRST).hash].artifact;
    let path = {
        let o = runtime.owner.lock().unwrap();
        o.root.path().join(&o.checkpoint.inventory[&id].name)
    };
    std::fs::write(path, vec![b'x'; FIRST.len()]).unwrap();
    assert!(runtime.capture(0, 100, chunk(FIRST), FIRST).is_err());
    drop(runtime);
    assert!(f.open().is_err());
}

#[tokio::test]
async fn fresh_start_batches_progress_preserves_upload_and_refuses_resume() {
    let mut saves = Vec::new();
    for restart_only in [false, true] {
        let f = Fixture::new();
        f.owner.restart_only.store(restart_only, Ordering::Release);
        let mut runtime = f.open().unwrap();
        for ordinal in 0..12 {
            let payload = format!("isolated payload {ordinal}");
            runtime
                .capture(0, ordinal, chunk(payload.as_bytes()), payload.as_bytes())
                .unwrap();
        }
        runtime.flush_pack(&f.provider, &f.master).await.unwrap();
        for ordinal in 0..12 {
            assert_eq!(
                replay(&runtime, &f.provider, &f.master, ordinal)
                    .await
                    .unwrap(),
                format!("isolated payload {ordinal}").as_bytes()
            );
        }
        runtime.owner.lock().unwrap().persist().unwrap();
        let checkpoint = f.checkpoint();
        assert_eq!(checkpoint.uploads.len(), 1);
        assert!(checkpoint
            .inventory
            .values()
            .filter(|a| a.kind == 1 || a.kind == 2)
            .all(|a| a.retired));
        saves.push(runtime.owner.lock().unwrap().checkpoint_saves);
        drop(runtime);
        if restart_only {
            assert!(f
                .open()
                .err()
                .unwrap()
                .to_string()
                .contains("cannot resume"));
            // A caller cannot downgrade a durable fresh-start checkpoint.
            f.owner.restart_only.store(false, Ordering::Release);
            assert!(f
                .open()
                .err()
                .unwrap()
                .to_string()
                .contains("cannot resume"));
        } else {
            assert!(f.open().is_ok());
        }
    }
    eprintln!(
        "checkpoint saves: resumable={}, fresh_start={}",
        saves[0], saves[1]
    );
    assert!(
        saves[1] * 3 < saves[0],
        "fresh-start must remove most checkpoint writes"
    );
}

#[test]
fn fresh_start_crash_retains_owned_files_and_cannot_replay_partial_capture() {
    for fault in [
        Fault::BeforeCreate,
        Fault::AfterAppendWrite,
        Fault::AfterTip,
    ] {
        let f = Fixture::new();
        f.owner.restart_only.store(true, Ordering::Release);
        let mut runtime = f.open().unwrap();
        inject(&runtime, fault);
        assert!(runtime.capture(0, 0, chunk(FIRST), FIRST).is_err());
        drop(runtime);
        let before = f.owner.data.names().unwrap();
        assert!(f.open().is_err());
        assert_eq!(f.owner.data.names().unwrap(), before);
        assert!(f.checkpoint().restart_only);
    }
}

#[test]
fn fresh_payload_batch_precedes_creation_and_unused_names_cannot_hide_foreign_files() {
    let f = Fixture::new();
    f.owner.restart_only.store(true, Ordering::Release);
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let durable = f.checkpoint();
    let owner = runtime.owner.lock().unwrap();
    assert!(!owner.payload_pool.is_empty());
    for lease in &owner.payload_pool {
        let intent = &durable.inventory[&lease.artifact()];
        assert!(intent.identity.is_none() && !intent.retired);
        assert!(intent.bound >= lease.reserved());
        assert!(!owner.root.path().join(&intent.name).exists());
    }
    let id = owner.payload_pool.last().unwrap().artifact();
    let foreign = owner
        .root
        .path()
        .join(&owner.checkpoint.inventory[&id].name);
    drop(owner);
    let charged = runtime.budget.usage().charged;
    std::fs::write(&foreign, b"foreign replacement").unwrap();
    assert!(runtime
        .owner
        .lock()
        .unwrap()
        .release_unused_payloads()
        .is_err());
    assert_eq!(runtime.budget.usage().charged, charged);
    assert_eq!(std::fs::read(foreign).unwrap(), b"foreign replacement");
    drop(runtime);
    assert!(f.open().is_err());
}

#[test]
fn fresh_start_metadata_ceiling_still_poisons_oversized_progress() {
    let f = Fixture::new();
    f.owner.restart_only.store(true, Ordering::Release);
    let runtime = f.open().unwrap();
    let durable = f.owner.load().unwrap();
    let mut owner = runtime.owner.lock().unwrap();
    owner
        .checkpoint
        .completed
        .insert(0, vec![b'a'; files::CHECKPOINT_MAX as usize]);
    assert!(owner.save_progress(files::CHECKPOINT_MAX * 6).is_err());
    assert!(owner.poisoned);
    assert_eq!(f.owner.load().unwrap(), durable);
}

#[tokio::test]
async fn fresh_start_retirement_batch_is_durable_before_any_payload_unlink() {
    let f = Fixture::new();
    f.owner.restart_only.store(true, Ordering::Release);
    let mut runtime = f.open().unwrap();
    for ordinal in 0..4 {
        let payload = format!("retirement batch {ordinal}");
        runtime
            .capture(0, ordinal, chunk(payload.as_bytes()), payload.as_bytes())
            .unwrap();
    }
    let payloads = runtime
        .local_by_hash
        .values()
        .map(|slice| slice.artifact)
        .collect::<Vec<_>>();
    inject(&runtime, Fault::AfterReleaseIntent);
    assert!(runtime.flush_pack(&f.provider, &f.master).await.is_err());
    let checkpoint = f.checkpoint();
    assert_eq!(checkpoint.uploads.len(), 1);
    // The first durable upload receipt must already contain the deletion
    // transaction: no redundant receipt-only checkpoint before this boundary.
    let generation = f.owner.anchor.lock().unwrap().unwrap().0;
    let mut encrypted = Vec::new();
    f.owner
        .receipts
        .read(&format!("{}.receipt", generation - 1))
        .unwrap()
        .read_to_end(&mut encrypted)
        .unwrap();
    let previous: Vec<u8> =
        noland_storage::open_metadata(&[83; 32], f.owner.operation.as_bytes(), encrypted).unwrap();
    let previous: Checkpoint = serde_json::from_slice(&previous).unwrap();
    assert!(previous.uploads.is_empty());
    for id in payloads {
        assert!(checkpoint.releases.contains_key(&id));
        assert!(f
            .owner
            .data
            .path()
            .join(&checkpoint.inventory[&id].name)
            .is_file());
    }
    drop(runtime);
    assert!(f.open().is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn transfer_clone_has_independent_identity_and_bytes() {
    use std::io::{Seek, SeekFrom, Write};
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let source_id = runtime.local_by_hash[&chunk(FIRST).hash].artifact;
    let mut source = {
        let o = runtime.owner.lock().unwrap();
        Held::open(o.root.clone(), &o.checkpoint.inventory[&source_id]).unwrap()
    };
    let id = Uuid::new_v4();
    let bound = files::transfer_allocation(FIRST.len() as u64).unwrap();
    runtime.owner.lock().unwrap().transfer_headroom = bound;
    let (mut snapshot, cloned) =
        files::create_transfer(&runtime.owner, id, bound, &source).unwrap();
    assert!(
        cloned,
        "macOS test fixture must support independent filesystem clones"
    );
    assert_ne!(snapshot.identity(), source.identity());
    assert_eq!(snapshot.hash().unwrap(), source.hash().unwrap());
    snapshot.seek(SeekFrom::Start(0)).unwrap();
    snapshot.write_all(b"changed").unwrap();
    snapshot.sync().unwrap();
    assert_eq!(source.hash().unwrap(), digest(FIRST));
    assert_ne!(snapshot.hash().unwrap(), source.hash().unwrap());
}

#[test]
fn retry_unix_legacy_append_absence_retires_only_exact_unappended_payload() {
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let old = f.checkpoint();
    let original_bytes = std::fs::read(f.journal_path()).unwrap();
    inject(&runtime, Fault::AfterAppendIntent);
    assert!(runtime.capture(0, 1, chunk(NEXT), NEXT).is_err());
    let mut staged = f.checkpoint();
    staged.pending_frame.as_mut().unwrap().redo_frame = None; // Historical digest-only format.
    let frame = staged.pending_frame.as_ref().unwrap();
    let FrameMutation::Capture {
        new_local: Some(local),
        ..
    } = &frame.mutation
    else {
        panic!("expected original owned payload")
    };
    assert_eq!(frame.previous, old.tip);
    assert_eq!(frame.offset, original_bytes.len() as u64);
    assert_eq!(staged.tails, old.tails);
    assert_eq!(std::fs::read(f.journal_path()).unwrap(), original_bytes);
    assert_eq!(
        std::fs::read(f.artifact_path(local.artifact)).unwrap(),
        NEXT
    );
    assert!(runtime.journal.lock().unwrap().is_poisoned());
    drop(runtime);
    f.replace(&staged);

    let mut reopened = f.open().unwrap();
    assert_eq!(counts(&reopened), 1);
    let settled = f.checkpoint();
    assert_eq!(settled.tip, old.tip);
    assert_eq!(settled.tails, old.tails);
    assert!(settled.pending_frame.is_none());
    assert!(settled.inventory[&local.artifact].retired);
    assert!(!f.artifact_path(local.artifact).exists());
    assert_eq!(std::fs::read(f.journal_path()).unwrap(), original_bytes);
    reopened.capture(0, 1, chunk(NEXT), NEXT).unwrap();
    assert_eq!(counts(&reopened), 2);
}

#[test]
fn retry_unix_complete_exact_frame_recovers_across_file_directory_and_tip_barriers() {
    for fault in [
        Fault::AfterAppendWrite,
        Fault::AfterAppendFileSync,
        Fault::AfterAppendDirectorySync,
        Fault::AfterTip,
    ] {
        let f = Fixture::new();
        let mut runtime = f.open().unwrap();
        runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
        let old = f.checkpoint();
        inject(&runtime, fault);
        assert!(
            runtime.capture(0, 1, chunk(NEXT), NEXT).is_err(),
            "{fault:?}"
        );
        let bytes = std::fs::read(f.journal_path()).unwrap();
        let interrupted = f.checkpoint();
        let next_tip = if fault == Fault::AfterTip {
            assert!(interrupted.pending_frame.is_none());
            interrupted.tip.unwrap()
        } else {
            let frame = interrupted.pending_frame.as_ref().unwrap();
            assert_eq!(interrupted.tails, old.tails);
            assert_eq!(
                digest(&bytes[frame.offset as usize..]),
                frame.tip.frame_digest
            );
            frame.tip
        };
        drop(runtime);
        let reopened = f.open().unwrap();
        assert_eq!(counts(&reopened), 2);
        let checkpoint = f.checkpoint();
        assert_eq!(checkpoint.tip, Some(next_tip));
        assert_eq!(checkpoint.journal_bytes, Some(bytes.len() as u64));
        assert_eq!(checkpoint.tails[&0], (2, (FIRST.len() + NEXT.len()) as u64));
        assert!(checkpoint.pending_frame.is_none());
        assert_eq!(std::fs::read(f.journal_path()).unwrap(), bytes);
    }
}

#[test]
fn retry_unix_zero_and_torn_enospc_redo_settle_exact_capture_and_preserve_payload() {
    for (torn, fail_settlement) in [(false, false), (true, false), (true, true)] {
        let f = Fixture::new();
        let mut runtime = f.open().unwrap();
        runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
        let old = f.checkpoint();
        let path = f.journal_path();
        let original = std::fs::read(&path).unwrap();
        inject(
            &runtime,
            if torn {
                Fault::TornAppendEnospc
            } else {
                Fault::AfterAppendIntent
            },
        );
        let error = runtime.capture(0, 1, chunk(NEXT), NEXT).unwrap_err();
        if torn {
            assert!(
                matches!(error, StateError::Io(error) if error.raw_os_error() == Some(libc::ENOSPC))
            );
        }
        let staged = f.checkpoint();
        let intent = staged.pending_frame.as_ref().unwrap();
        let reserved = files::journal_allocation(intent.end().unwrap()).unwrap();
        assert_eq!(staged.inventory[&staged.journal].bound, reserved);
        assert_native_accounting(&runtime, &f, &staged);
        drop(runtime);
        let frame = intent.redo_frame.as_ref().unwrap();
        let FrameMutation::Capture {
            new_local: Some(local),
            ..
        } = &intent.mutation
        else {
            panic!("expected a sealed local payload");
        };
        assert_eq!(intent.previous, old.tip);
        assert_eq!(staged.tails, old.tails);
        assert_eq!(digest(frame), intent.tip.frame_digest);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            [original.as_slice(), &frame[..if torn { 16 } else { 0 }]].concat()
        );
        let expected = [original.as_slice(), frame.as_slice()].concat();
        let payload = f.artifact_path(local.artifact);

        // A second restart must be able to settle without rewriting the frame
        // if redo succeeded but its settlement CAS did not.
        if fail_settlement {
            f.owner.fail.store(true, Ordering::Release);
            assert!(f.open().is_err());
            assert_eq!(f.checkpoint().tip, old.tip);
            assert_eq!(std::fs::read(&path).unwrap(), expected);
            f.owner.fail.store(false, Ordering::Release);
        }
        let mut reopened = f.open().unwrap();
        let current = f.checkpoint();
        assert_eq!(counts(&reopened), 2);
        assert_eq!(current.tip, Some(intent.tip));
        assert_eq!(current.journal_bytes, Some(intent.end().unwrap()));
        assert_eq!(current.tails[&0], (2, (FIRST.len() + NEXT.len()) as u64));
        assert!(current.pending_frame.is_none() && current.releases.is_empty());
        assert_eq!(current.inventory[&current.journal].bound, reserved);
        assert_native_accounting(&reopened, &f, &current);
        assert!(
            current.inventory[&current.journal].identity == old.inventory[&old.journal].identity
        );
        assert!(!current.inventory[&local.artifact].retired);
        assert_eq!(std::fs::read(payload).unwrap(), NEXT);
        assert_eq!(std::fs::read(path).unwrap(), expected);
        reopened.capture(0, 2, chunk(NEXT), NEXT).unwrap();
        assert_eq!(counts(&reopened), 3);
    }
}

#[test]
fn retry_unix_invalid_redo_leaves_journal_checkpoint_and_payload_untouched() {
    for scenario in [
        "candidate",
        "torn_suffix",
        "settled_prefix",
        "short_settled",
        "extra",
        "tail",
        "seal",
        "redo_digest",
        "reservation",
    ] {
        let f = Fixture::new();
        let mut runtime = f.open().unwrap();
        runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
        let old = f.checkpoint();
        inject(
            &runtime,
            if matches!(scenario, "candidate" | "extra") {
                Fault::AfterAppendWrite
            } else {
                Fault::TornAppendEnospc
            },
        );
        assert!(runtime.capture(0, 1, chunk(NEXT), NEXT).is_err());
        drop(runtime);
        let path = f.journal_path();
        let mut checkpoint = f.checkpoint();
        let intent = checkpoint.pending_frame.as_mut().unwrap();
        let FrameMutation::Capture {
            bytes: tail,
            new_local: Some(local),
            ..
        } = &mut intent.mutation
        else {
            panic!("expected capture with sealed local backing");
        };
        let payload = f.artifact_path(local.artifact);
        let mut bytes = std::fs::read(&path).unwrap();
        match scenario {
            "candidate" => bytes[old.journal_bytes.unwrap() as usize + 16] ^= 1,
            "torn_suffix" => bytes[old.journal_bytes.unwrap() as usize + 15] ^= 1,
            "settled_prefix" => bytes[16] ^= 1,
            "short_settled" => bytes.truncate(old.journal_bytes.unwrap() as usize - 1),
            "extra" => bytes.push(7),
            "tail" => {
                *tail += 1;
                f.replace(&checkpoint);
            }
            "seal" => std::fs::write(&payload, b"changed local backing").unwrap(),
            "redo_digest" => {
                intent.redo_frame.as_mut().unwrap()[16] ^= 1;
                f.replace(&checkpoint);
            }
            "reservation" => {
                checkpoint
                    .inventory
                    .get_mut(&checkpoint.journal)
                    .unwrap()
                    .bound = 0;
                f.replace(&checkpoint);
            }
            _ => unreachable!(),
        }
        if matches!(
            scenario,
            "candidate" | "torn_suffix" | "settled_prefix" | "short_settled" | "extra"
        ) {
            std::fs::write(&path, &bytes).unwrap();
        }
        let before = f.owner.load().unwrap().unwrap();
        let payload_bytes = std::fs::read(&payload).unwrap();
        assert!(f.open().is_err(), "{scenario} must not be adopted");
        assert_eq!(std::fs::read(path).unwrap(), bytes);
        assert_eq!(std::fs::read(payload).unwrap(), payload_bytes);
        assert_eq!(f.owner.load().unwrap().unwrap(), before);
    }
}

#[test]
fn retry_unix_journal_growth_reservation_survives_settlement_and_legacy_recovery() {
    for legacy in [false, true] {
        let f = Fixture::new();
        let mut runtime = f.open().unwrap();
        runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
        inject(&runtime, Fault::AfterAppendFileSync);
        assert!(runtime.capture(0, 1, chunk(NEXT), NEXT).is_err());
        drop(runtime);
        let mut checkpoint = f.checkpoint();
        if legacy {
            let end = checkpoint.pending_frame.as_ref().unwrap().end().unwrap();
            checkpoint
                .inventory
                .get_mut(&checkpoint.journal)
                .unwrap()
                .bound = files::allocation(end).unwrap();
            let previous = f.owner.load().unwrap().unwrap();
            f.owner
                .store(
                    Some(digest(&previous)),
                    &serde_json::to_vec(&checkpoint).unwrap(),
                )
                .unwrap();
        }
        let reserved = checkpoint.inventory[&checkpoint.journal].bound;
        let mut reopened = f.open().unwrap();
        assert_eq!(
            f.checkpoint().inventory[&checkpoint.journal].bound,
            reserved
        );
        reopened.capture(0, 2, chunk(FIRST), FIRST).unwrap();
        let next = f.checkpoint();
        assert!(
            next.inventory[&next.journal].bound
                >= files::journal_allocation(next.journal_bytes.unwrap()).unwrap()
        );
    }
}

#[test]
fn retry_unix_redo_checkpoint_cap_does_not_fall_back_to_digest_only_or_write() {
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let before = f.owner.load().unwrap().unwrap();
    let path = f.journal_path();
    let bytes = std::fs::read(&path).unwrap();
    {
        let mut o = runtime.owner.lock().unwrap();
        // Only pad the in-memory checkpoint. Reusing FIRST means no unrelated
        // creation CAS before arming the append intent we want to reject.
        o.checkpoint.completed.insert(1, Vec::new());
        let bare = serde_json::to_vec(&o.checkpoint).unwrap().len();
        // Compact receipts encode printable UTF-8 at one byte per character.
        let pad = files::CHECKPOINT_MAX as usize - bare - 64;
        o.checkpoint.completed.insert(1, vec![b'x'; pad]);
        assert!(serde_json::to_vec(&o.checkpoint).unwrap().len() as u64 <= files::CHECKPOINT_MAX);
    }
    let error = runtime.capture(0, 1, chunk(FIRST), FIRST).unwrap_err();
    assert!(error
        .to_string()
        .contains("including authenticated journal redo exceeds 16 MiB"));
    assert_eq!(f.owner.load().unwrap().unwrap(), before);
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    drop(runtime);
    assert_eq!(counts(&f.open().unwrap()), 1);
}

#[test]
fn retry_unix_digest_only_intent_accepts_complete_but_never_reconstructs_partial_frame() {
    for torn in [false, true] {
        let f = Fixture::new();
        let mut runtime = f.open().unwrap();
        runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
        inject(
            &runtime,
            if torn {
                Fault::TornAppendEnospc
            } else {
                Fault::AfterAppendWrite
            },
        );
        assert!(runtime.capture(0, 1, chunk(NEXT), NEXT).is_err());
        drop(runtime);
        let mut staged = f.checkpoint();
        let intent = staged.pending_frame.as_mut().unwrap();
        intent.redo_frame = None;
        let tip = intent.tip;
        f.replace(&staged);
        let path = f.journal_path();
        let bytes = std::fs::read(&path).unwrap();
        let before = f.owner.load().unwrap().unwrap();
        if torn {
            let error = f.open().err().expect("digest-only short append must fail");
            assert!(error.to_string().contains("without authenticated redo"));
            assert_eq!(f.owner.load().unwrap().unwrap(), before);
        } else {
            assert_eq!(counts(&f.open().unwrap()), 2);
            assert_eq!(f.checkpoint().tip, Some(tip));
        }
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn retry_unix_legacy_tip_still_requires_exact_eof_without_inferred_intent() {
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    drop(runtime);
    let mut legacy = f.checkpoint();
    legacy.journal_bytes = None;
    f.replace(&legacy);
    let reopened = f.open().unwrap();
    assert_eq!(counts(&reopened), 1);
    drop(reopened);
    let path = f.journal_path();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    file.write_all(b"unattested bytes").unwrap();
    drop(file);
    let bytes = std::fs::read(&path).unwrap();
    assert!(f.open().is_err());
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    assert!(f.checkpoint().pending_frame.is_none());
}

#[test]
fn retry_unix_absent_creation_intents_are_retired_without_accepting_unbound_names() {
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let id = Uuid::new_v4();
    inject(&runtime, Fault::BeforeCreate);
    assert!(files::create_owned(&runtime.owner, id, 1, files::allocation(16).unwrap()).is_err());
    let intent = f.checkpoint();
    assert!(intent.inventory[&id].identity.is_none());
    assert!(!intent.inventory[&id].retired);
    drop(runtime);
    let mut unproven = f
        .owner
        .data
        .create_file(&intent.inventory[&id].name)
        .unwrap();
    unproven.write_all(b"unknown bytes").unwrap();
    let id_on_disk = noland_snapshot::native_metadata::identity_from_file(&unproven).unwrap();
    drop(unproven);
    assert!(f.open().is_err());
    assert_eq!(
        std::fs::read(f.artifact_path(id)).unwrap(),
        b"unknown bytes"
    );
    f.owner
        .data
        .remove_file(&intent.inventory[&id].name, id_on_disk)
        .unwrap(); // Fixture-owned, not recovery.
    let reopened = f.open().unwrap();
    assert_eq!(counts(&reopened), 1);
    assert!(f.checkpoint().inventory[&id].retired);
    assert_eq!(reopened.leases[&id].reserved(), 0);
}

#[test]
fn retry_unix_initial_empty_journal_resumes_after_absent_reservation_or_header_intent() {
    for mode in [
        "reservation",
        "empty",
        "pending_zero",
        "pending_complete",
        "redo_zero",
        "redo_torn",
    ] {
        let f = Fixture::new();
        let runtime = f.open().unwrap();
        let mut checkpoint = f.checkpoint();
        let completed = checkpoint.tip.take().unwrap();
        let bound = files::allocation(0).unwrap();
        let len = checkpoint.journal_bytes.replace(0).unwrap();
        let id = checkpoint.journal;
        let path = f.journal_path();
        let original = std::fs::read(&path).unwrap();
        drop(runtime);
        match mode {
            "reservation" => {
                checkpoint.inventory.get_mut(&id).unwrap().identity = None;
                checkpoint.inventory.get_mut(&id).unwrap().bound = bound;
                std::fs::remove_file(&path).unwrap();
            }
            "empty" => {
                checkpoint.inventory.get_mut(&id).unwrap().bound = bound;
                std::fs::write(&path, []).unwrap();
            }
            "pending_zero" | "pending_complete" | "redo_zero" | "redo_torn" => {
                checkpoint.pending_frame = Some(files::FrameIntent {
                    previous: None,
                    offset: 0,
                    len,
                    tip: completed,
                    mutation: FrameMutation::Header,
                    redo_frame: mode.starts_with("redo_").then(|| original.clone()),
                });
                if mode != "pending_complete" {
                    std::fs::write(&path, &original[..if mode == "redo_torn" { 16 } else { 0 }])
                        .unwrap();
                }
            }
            _ => unreachable!(),
        }
        f.replace(&checkpoint);
        let reopened = f.open().unwrap();
        assert_eq!(counts(&reopened), 0);
        let current = f.checkpoint();
        assert_eq!(current.journal, id);
        assert_eq!(current.tip.unwrap().generation, 0);
        if mode == "pending_complete" || mode.starts_with("redo_") {
            assert_eq!(current.tip, Some(completed));
            assert_eq!(std::fs::read(path).unwrap(), original);
        }
        assert!(current.pending_frame.is_none());
    }
}

#[tokio::test]
async fn retry_unix_payload_release_intent_requires_exact_object_and_journal_eligibility() {
    for (fault, replace) in [
        (Fault::AfterReleaseIntent, false),
        (Fault::AfterReleaseIntent, true),
        (Fault::AfterUnlink, false),
        (Fault::AfterReleaseDirectorySync, false),
    ] {
        let f = Fixture::new();
        let mut runtime = f.open().unwrap();
        runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
        let payload = runtime.local_by_hash[&chunk(FIRST).hash].artifact;
        let path = f.artifact_path(payload);
        inject(&runtime, fault);
        let result = runtime.flush_pack(&f.provider, &f.master).await;
        assert!(result.is_err(), "{fault:?}");
        assert_eq!(path.exists(), fault == Fault::AfterReleaseIntent);
        let pending = f.checkpoint();
        assert!(pending.releases.contains_key(&payload));
        assert!(!pending.inventory[&payload].retired);
        assert!(!pending.uploads.is_empty());
        drop(runtime);
        if replace {
            // Same private pathname but a different inode cannot inherit
            // release authority. Keep the fixture's old inode outside data/.
            let held = f._temp.0.join("synthetic-hold");
            std::fs::rename(&path, &held).unwrap();
            f.owner
                .data
                .create_file(&pending.inventory[&payload].name)
                .unwrap()
                .write_all(b"foreign replacement")
                .unwrap();
            assert!(f.open().is_err());
            assert_eq!(std::fs::read(&path).unwrap(), b"foreign replacement");
            // Rename changes the saved native stamp, so this deliberately
            // ambiguous scenario cannot subsequently reopen even if restored.
            continue;
        }
        let mut reopened = f.open().unwrap();
        assert!(f.checkpoint().inventory[&payload].retired);
        assert!(f.checkpoint().releases.is_empty());
        assert_eq!(counts(&reopened), 1);
        assert_eq!(
            replay(&mut reopened, &f.provider, &f.master, 0)
                .await
                .unwrap(),
            FIRST
        );
    }
}

#[tokio::test]
async fn retry_unix_uploaded_transition_frame_recovers_before_payload_release() {
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let payload = runtime.local_by_hash[&chunk(FIRST).hash].artifact;
    runtime.seal_pack(&f.master).await.unwrap();
    inject(&runtime, Fault::TornAppendEnospc);
    let error = runtime
        .flush_pack(&f.provider, &f.master)
        .await
        .unwrap_err();
    assert!(matches!(error, StateError::Io(error) if error.raw_os_error() == Some(libc::ENOSPC)));
    let staged = f.checkpoint();
    assert_eq!(staged.uploads.len(), 1);
    let intent = staged.pending_frame.unwrap();
    assert!(matches!(
        intent.mutation,
        FrameMutation::Transition { ordinal: 0, .. }
    ));
    assert!(staged.releases.is_empty());
    assert!(f.artifact_path(payload).exists());
    drop(runtime);
    let mut reopened = f.open().unwrap();
    assert_eq!(f.checkpoint().tip, Some(intent.tip));
    assert!(reopened.local_tokens().unwrap().is_empty());
    assert!(f.artifact_path(payload).exists());
    reopened.transition_and_release(None).unwrap();
    reopened.release_uploaded_ciphertext(None).unwrap();
    assert!(!f.artifact_path(payload).exists());
    assert_eq!(
        replay(&mut reopened, &f.provider, &f.master, 0)
            .await
            .unwrap(),
        FIRST
    );
}

#[test]
fn retry_unix_unexplained_missing_owned_file_is_not_retired() {
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    let id = runtime.local_by_hash[&chunk(FIRST).hash].artifact;
    let path = f.artifact_path(id);
    drop(runtime);
    std::fs::remove_file(path).unwrap();
    assert!(f.open().is_err());
    let checkpoint = f.checkpoint();
    assert!(checkpoint.releases.is_empty());
    assert!(!checkpoint.inventory[&id].retired);
}

#[tokio::test]
async fn retry_unix_pack_cache_and_transfer_missing_names_need_durable_release_intents() {
    let f = Fixture::new();
    let mut runtime = f.open().unwrap();
    runtime.capture(0, 0, chunk(FIRST), FIRST).unwrap();
    runtime.seal_pack(&f.master).await.unwrap();
    let (plan, pack) = f.checkpoint().sealed.into_iter().next().unwrap();
    let remote = noland_storage::RemoteKey::new(pack_key(&pack.pack_id));
    f.provider.ensure_root().await.unwrap();
    let ack = f
        .provider
        .upload_immutable(&pack.path, &remote)
        .await
        .unwrap();
    assert_eq!(ack.size, pack.bytes);
    {
        let mut o = runtime.owner.lock().unwrap();
        o.checkpoint.sealed.remove(&plan);
        o.checkpoint.uploads.push(Uploaded {
            plan,
            receipt: digest(&serde_json::to_vec(&(plan, &pack)).unwrap()),
            pack,
        });
        o.save().unwrap();
        for (entry_index, entry) in o.checkpoint.uploads[0].pack.entries.iter().enumerate() {
            runtime
                .uploaded_by_hash
                .insert(entry.chunk_hash.clone(), (0, entry_index));
        }
    }
    runtime.transition_and_release(Some(plan)).unwrap();
    inject(&runtime, Fault::AfterUnlink);
    assert!(runtime.release_uploaded_ciphertext(Some(plan)).is_err());
    assert!(matches!(
        f.checkpoint().releases[&plan].reason,
        ReleaseReason::Pack
    ));
    drop(runtime);
    let runtime = f.open().unwrap();
    assert!(f.checkpoint().inventory[&plan].retired);
    drop(runtime);

    for (kind, why) in [
        (3, ReleaseReason::Cache),
        (files::TRANSFER_COPY, ReleaseReason::Transfer),
    ] {
        let runtime = f.open().unwrap();
        let id = Uuid::new_v4();
        let bound = files::allocation(1024).unwrap();
        let mut lease = runtime
            .budget
            .reserve(
                id,
                if kind == 3 {
                    rs::DiskKind::DownloadCache
                } else {
                    rs::DiskKind::SealedPack
                },
                bound,
            )
            .unwrap();
        if kind == files::TRANSFER_COPY {
            runtime.owner.lock().unwrap().transfer_headroom = bound;
        }
        let mut held = files::create_owned(&runtime.owner, id, kind, bound).unwrap();
        held.write_all(NEXT).unwrap();
        held.sync().unwrap();
        {
            let mut o = runtime.owner.lock().unwrap();
            o.checkpoint.inventory.get_mut(&id).unwrap().sealed_proof = Some(if kind == 3 {
                held.proof().unwrap()
            } else {
                digest(NEXT)
            });
            o.save().unwrap();
        }
        inject(&runtime, Fault::AfterReleaseDirectorySync);
        assert!(lease
            .release_owned(None, || files::release_owned(
                &runtime.owner,
                id,
                &mut held,
                why
            ))
            .is_err());
        assert!(f.checkpoint().releases.contains_key(&id));
        assert!(!f.artifact_path(id).exists());
        drop(held);
        drop(runtime);
        let reopened = f.open().unwrap();
        assert!(f.checkpoint().inventory[&id].retired);
        assert!(f.checkpoint().releases.is_empty());
        drop(reopened);
    }
}
