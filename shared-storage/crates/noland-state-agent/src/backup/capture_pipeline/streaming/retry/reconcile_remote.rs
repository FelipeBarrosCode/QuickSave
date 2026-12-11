// SPDX-License-Identifier: GPL-3.0-only
//! First-backup retry inventory admission. The canonical-ID and extent checks
//! follow live No Land (7e826552278a21577cc7dfd2b62cefde3afc3430,
//! `state-agent/crates/noland-state-agent/src/docker_upload.rs::verify_reused_packs`).
//! Unlike that committed-pack check, this verifies every present pack's bytes.

use super::{bad, cancellation_error, checksum, files, pack_key, rs, BuiltPack, Runtime};
use noland_state_core::Result;
use noland_storage::{DownloadStreamConsumer, RemoteEntry, RemoteKey, SharedStorageProvider};
use std::collections::{BTreeMap, BTreeSet};
use std::future::{poll_fn, Future};
use std::path::Path;
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;
use uuid::Uuid;

// Folder providers create the setup scaffold, LocalStorage adds commits and
// objects, and the active repository claim can create maintenance.
const ROOT_DIRS: &[&str] = &[
    "bundles",
    "catalog",
    "checkpoints",
    "commits",
    "instances",
    "maintenance",
    "objects",
    "packs",
];
const CLAIM_DIR: &str = "maintenance/activity";
const CLAIM_MAX_BYTES: u64 = 16 * 1024; // repository_activities' authenticated read bound
const CHECK_INTERVAL: Duration = Duration::from_millis(100);
const HASH_STEP: usize = 256 * 1024;

struct ExpectedPack {
    plan: Uuid,
    confirmed: bool,
    present: bool,
    bytes: u64,
    hash: rs::Digest,
}

fn canonical_id(text: &str) -> bool {
    Uuid::parse_str(text).is_ok_and(|id| !id.is_nil() && id.to_string() == text)
}

fn check_cancelled(cancelled: &impl Fn() -> bool) -> Result<()> {
    if cancelled() {
        return Err(cancellation_error());
    }
    Ok(())
}

/// `claim_key` must come from the already-verified, held exclusive guard for
/// this provider. Neither admission to that guard nor claim authentication
/// belongs to this inventory check.
pub(super) async fn reconcile_first_backup(
    runtime: &mut Runtime,
    provider: &dyn SharedStorageProvider,
    claim_key: &RemoteKey,
    cancelled: impl Fn() -> bool,
) -> Result<()> {
    check_cancelled(&cancelled)?;
    if !claim_key
        .as_str()
        .strip_prefix("maintenance/activity/")
        .and_then(|name| name.strip_suffix(".enc"))
        .is_some_and(canonical_id)
    {
        return Err(bad("invalid active repository claim key"));
    }
    let mut expected = {
        let owner = runtime.owner.lock().map_err(|_| bad("owner lock"))?;
        owner.check()?;
        let cp = &owner.checkpoint;
        if cp.header.parent.is_some() {
            return Err(bad("first-backup reconciliation requires no parent"));
        }
        let limits = &cp.header.limits;
        if cp.uploads.len().saturating_add(cp.sealed.len()) > limits.max_artifacts as usize {
            return Err(bad("first-backup pack inventory exceeds frozen admission"));
        }
        let mut plans = BTreeSet::new();
        let mut expected = BTreeMap::new();
        for (plan, pack, receipt) in cp
            .uploads
            .iter()
            .map(|upload| (upload.plan, &upload.pack, Some(upload.receipt)))
            .chain(cp.sealed.iter().map(|(&plan, pack)| (plan, pack, None)))
        {
            check_cancelled(&cancelled)?;
            if plan.is_nil() || !plans.insert(plan) || !canonical_id(&pack.pack_id) {
                return Err(bad("duplicate or noncanonical first-backup pack plan"));
            }
            if !cp.inventory.get(&plan).is_some_and(|artifact| {
                artifact.kind == 2
                    && artifact.identity.is_some()
                    && (receipt.is_some() || !artifact.retired)
            }) {
                return Err(bad("first-backup pack lacks native inventory binding"));
            }
            files::remote_allocation(limits, pack.bytes)?;
            if pack.checksum.len() != "blake3:".len() + 64 {
                return Err(bad("invalid first-backup ciphertext checksum size"));
            }
            let hash = checksum(&pack.checksum)?;
            if let Some(receipt) = receipt {
                let mut hasher = blake3::Hasher::new();
                serde_json::to_writer(&mut hasher, &(plan, pack))?;
                if *hasher.finalize().as_bytes() != receipt {
                    return Err(bad("first-backup upload receipt differs from its pack"));
                }
            }
            if expected
                .insert(
                    pack_key(&pack.pack_id),
                    ExpectedPack {
                        plan,
                        confirmed: receipt.is_some(),
                        present: false,
                        bytes: pack.bytes,
                        hash,
                    },
                )
                .is_some()
            {
                return Err(bad("duplicate first-backup pack key"));
            }
        }
        expected
    };

    let entries = cancellable(&cancelled, provider.list_prefix(&RemoteKey::new(""))).await?;
    check_inventory(&mut expected, entries, claim_key, &cancelled)?;

    // Reserve the entire pass before starting any stream. A failed or cancelled
    // pass does not refund this charge, even for packs it never began to read.
    let pass_bytes = expected
        .values()
        .filter(|pack| pack.present)
        .try_fold(0u64, |total, pack| total.checked_add(pack.bytes))
        .ok_or_else(|| bad("first-backup verification extent overflow"))?;
    if pass_bytes != 0 && !provider.supports_streaming_downloads() {
        return Err(bad("first-backup verification requires direct streaming"));
    }
    check_cancelled(&cancelled)?;
    let reserve = |bytes| reserve_remote(&runtime.owner, bytes);
    reserve(pass_bytes)?;
    for (key, pack) in expected.iter().filter(|(_, pack)| pack.present) {
        check_cancelled(&cancelled)?;
        let key = RemoteKey::new(key);
        let sink = Verifier::new(pack, &reserve);
        // A streaming provider must ignore the fallback scratch argument.
        cancellable(
            &cancelled,
            provider.download_stream_observed(&key, Path::new(""), &sink, None),
        )
        .await?;
        sink.require_verified()?;
    }

    // Confirmed receipts already crossed accept_upload's sealed-to-uploaded
    // barrier. Normal drain settles any interrupted transition/release for them.
    check_cancelled(&cancelled)?;
    for pack in expected
        .values()
        .filter(|pack| pack.present && !pack.confirmed)
    {
        check_cancelled(&cancelled)?;
        let sealed: BuiltPack = runtime
            .owner
            .lock()
            .map_err(|_| bad("owner lock"))?
            .checkpoint
            .sealed
            .get(&pack.plan)
            .ok_or_else(|| bad("verified first-backup seal no longer exists"))?
            .clone();
        runtime.accept_upload(pack.plan, sealed)?;
    }
    Ok(())
}

fn reserve_remote(owner: &files::SharedOwner, bytes: u64) -> Result<()> {
    let mut owner = owner.lock().map_err(|_| bad("owner lock"))?;
    let cp = &mut owner.checkpoint;
    let next = cp
        .remote_reserved
        .checked_add(bytes)
        .filter(|&next| next <= cp.header.limits.remote_bytes)
        .ok_or_else(|| bad("first-backup verification exceeds frozen remote byte limit"))?;
    if bytes != 0 {
        cp.remote_reserved = next;
        owner.save()?;
    }
    Ok(())
}

fn check_inventory(
    expected: &mut BTreeMap<String, ExpectedPack>,
    entries: Vec<RemoteEntry>,
    claim_key: &RemoteKey,
    cancelled: &impl Fn() -> bool,
) -> Result<()> {
    let shards = expected
        .keys()
        .filter_map(|key| key.rsplit_once('/').map(|(dir, _)| dir.to_owned()))
        .collect::<BTreeSet<_>>();
    // Providers bound materializing the Vec; this tighter limit is the largest
    // inventory that can be reconciled with this particular checkpoint.
    if entries.len() > expected.len() + shards.len() + ROOT_DIRS.len() + 2 {
        return Err(bad("first-backup root inventory exceeds possible entries"));
    }
    let mut dirs = BTreeSet::new();
    let mut claim_seen = false;
    for entry in entries {
        check_cancelled(cancelled)?;
        let key = entry.key.as_str();
        if entry.is_prefix {
            // Known empty shards can be left by mkdir before an interrupted
            // upload. Unrelated shards (even syntactically valid ones) are not
            // scaffold; a provider may omit all intermediate directories.
            // Directory sizes are provider metadata, not object extents.
            if !(ROOT_DIRS.contains(&key) || key == CLAIM_DIR || shards.contains(key))
                || !dirs.insert(entry.key.0)
            {
                return Err(bad("unexpected or duplicate first-backup directory"));
            }
        } else if entry.key == *claim_key {
            if claim_seen || entry.size == 0 || entry.size > CLAIM_MAX_BYTES {
                return Err(bad(
                    "invalid or duplicate active repository claim in inventory",
                ));
            }
            claim_seen = true;
        } else {
            let pack = expected
                .get_mut(key)
                .ok_or_else(|| bad("unexpected first-backup object"))?;
            if pack.present || entry.size != pack.bytes {
                return Err(bad("duplicate or wrongly sized first-backup pack"));
            }
            pack.present = true;
        }
    }
    if !claim_seen {
        return Err(bad("active repository claim missing from root inventory"));
    }
    // Every durable upload receipt proves remote progress and requires its
    // exact leaf, even if no pack was listed at all. Seals and byte reservations
    // alone are not upload receipts and do not prove that an object was written.
    if expected
        .values()
        .any(|pack| pack.confirmed && !pack.present)
    {
        return Err(bad(
            "confirmed first-backup pack missing from root inventory",
        ));
    }
    Ok(())
}

// Poll the caller's cancellation predicate on the owner task, including when a
// provider is stalled. It need not be Sync to implement the stream callbacks.
async fn cancellable<T>(
    cancelled: &impl Fn() -> bool,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    let timer = tokio::time::sleep(CHECK_INTERVAL);
    tokio::pin!(future, timer);
    poll_fn(|cx| {
        if let Err(error) = check_cancelled(cancelled) {
            return Poll::Ready(Err(error));
        }
        if timer.as_mut().poll(cx).is_ready() {
            timer
                .as_mut()
                .reset(tokio::time::Instant::now() + CHECK_INTERVAL);
            let _ = timer.as_mut().poll(cx);
        }
        future.as_mut().poll(cx)
    })
    .await
}

// Force a return to the outer cancellation poll even for an always-ready
// provider (such as LocalStorage), without copying a provider-owned slice.
async fn yield_for_cancellation() {
    let mut yielded = false;
    poll_fn(|cx| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

#[derive(PartialEq, Eq)]
enum Phase {
    Reading,
    Verified,
    Failed,
}

struct Attempt {
    phase: Phase,
    hash: blake3::Hasher,
    bytes: u64,
}

struct Verifier<'a> {
    expected: &'a ExpectedPack,
    reserve_restart: &'a (dyn Fn(u64) -> Result<()> + Sync),
    attempt: Mutex<Attempt>,
}

impl<'a> Verifier<'a> {
    fn new(
        expected: &'a ExpectedPack,
        reserve_restart: &'a (dyn Fn(u64) -> Result<()> + Sync),
    ) -> Self {
        Self {
            expected,
            reserve_restart,
            attempt: Mutex::new(Attempt {
                phase: Phase::Reading,
                hash: blake3::Hasher::new(),
                bytes: 0,
            }),
        }
    }

    fn require_verified(self) -> Result<()> {
        let state = self
            .attempt
            .into_inner()
            .map_err(|_| bad("verification lock"))?;
        if state.phase != Phase::Verified {
            return Err(bad(
                "provider did not finish first-backup stream verification",
            ));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl DownloadStreamConsumer for Verifier<'_> {
    async fn restart(&self) -> Result<()> {
        yield_for_cancellation().await;
        let mut state = self.attempt.lock().map_err(|_| bad("verification lock"))?;
        if state.phase != Phase::Reading {
            state.phase = Phase::Failed;
            return Err(bad("invalid first-backup stream restart"));
        }
        // As in bridge.rs, charge every callback, including an eager initial
        // restart: it cannot distinguish that case from a zero-byte failure.
        if let Err(error) = (self.reserve_restart)(self.expected.bytes) {
            state.phase = Phase::Failed;
            return Err(error);
        }
        state.hash.reset();
        state.bytes = 0;
        Ok(())
    }

    async fn write(&self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            yield_for_cancellation().await;
        }
        {
            let mut state = self.attempt.lock().map_err(|_| bad("verification lock"))?;
            let count = bytes.len() as u64;
            if state.phase != Phase::Reading || count > self.expected.bytes - state.bytes {
                state.phase = Phase::Failed;
                return Err(bad("first-backup stream exceeds its reserved extent"));
            }
            state.bytes += count;
        }
        for part in bytes.chunks(HASH_STEP) {
            yield_for_cancellation().await;
            self.attempt
                .lock()
                .map_err(|_| bad("verification lock"))?
                .hash
                .update(part);
        }
        Ok(())
    }

    async fn finish(&self) -> Result<()> {
        yield_for_cancellation().await;
        let mut state = self.attempt.lock().map_err(|_| bad("verification lock"))?;
        if state.phase != Phase::Reading
            || state.bytes != self.expected.bytes
            || state.hash.finalize().as_bytes() != &self.expected.hash
        {
            state.phase = Phase::Failed;
            return Err(bad("first-backup stream length or BLAKE3 checksum differs"));
        }
        state.phase = Phase::Verified;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_retry::NativeRetryAuthority;
    use noland_cas::native::PrivateRoot;
    use noland_crypto::MasterKey;
    use noland_state_core::ChunkRef;
    use noland_storage::{repository_activities, LocalStorage, RepositoryGuard};
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn expected(bytes: &[u8], confirmed: bool) -> ExpectedPack {
        ExpectedPack {
            plan: Uuid::new_v4(),
            confirmed,
            present: false,
            bytes: bytes.len() as u64,
            hash: *blake3::hash(bytes).as_bytes(),
        }
    }

    fn entry(key: &str, size: u64, is_prefix: bool) -> RemoteEntry {
        RemoteEntry {
            key: RemoteKey::new(key),
            size,
            is_prefix,
        }
    }

    #[test]
    fn inventory_allows_only_exact_witnesses_and_associated_directories() {
        let key = "packs/ab/abcdef00-1234-5678-9012-34567890abcd.pack";
        let claim = "maintenance/activity/12345678-1234-5678-9012-34567890abcd.enc";
        let check = |confirmed, mut additional: Vec<RemoteEntry>| {
            let mut packs = BTreeMap::from([(key.into(), expected(b"abc", confirmed))]);
            additional.push(entry(claim, 256, false));
            check_inventory(&mut packs, additional, &RemoteKey::new(claim), &|| false)
        };

        // A directory created for an authorized but absent sealed pack is safe.
        assert!(check(false, vec![entry("packs/ab", 0, true)]).is_ok());
        // Object stores need not return directories at all.
        assert!(check(true, vec![entry(key, 3, false)]).is_ok());
        assert!(check(true, vec![entry("packs/ab", 0, true)]).is_err());
        for foreign in [
            entry("packs/cc", 0, true),
            entry("packs/AB", 0, true),
            entry("packs/ab/", 0, true),
            entry("packs/ab", 0, false),
            entry("catalog", 0, false),
            entry("catalog/commits", 0, true),
            entry("bundles/foreign", 1, false),
            entry("maintenance/pending", 0, true),
            entry("maintenance/activity/other.enc", 256, false),
            entry(claim, 256, false),
            entry(claim, 0, true),
            entry(key, 3, true),
            entry(key, 4, false),
        ] {
            assert!(check(false, vec![foreign.clone()]).is_err(), "{foreign:?}");
        }
        assert!(check(false, vec![entry("packs", 0, true); 2]).is_err());
        assert!(check(false, vec![entry(key, 3, false); 2]).is_err());
        assert!(check_inventory(
            &mut BTreeMap::new(),
            vec![],
            &RemoteKey::new(claim),
            &|| false,
        )
        .is_err());
    }

    #[tokio::test]
    async fn stream_requires_exact_content_and_reserves_each_restart() -> Result<()> {
        let pack = expected(b"abc", false);
        let remaining = Mutex::new(pack.bytes);
        let reserve = |bytes| {
            let mut left = remaining.lock().unwrap();
            *left = left.checked_sub(bytes).ok_or_else(|| bad("test budget"))?;
            Ok(())
        };
        let sink = Verifier::new(&pack, &reserve);
        sink.write(b"x").await?;
        sink.restart().await?;
        sink.write(b"ab").await?;
        sink.write(b"c").await?;
        sink.finish().await?;
        sink.require_verified()?;
        assert_eq!(*remaining.lock().unwrap(), 0);

        let sink = Verifier::new(&pack, &reserve);
        sink.write(b"x").await?;
        assert!(sink.restart().await.is_err());
        assert!(sink.require_verified().is_err());

        for bytes in [b"ab".as_slice(), b"abd", b"abcd"] {
            let sink = Verifier::new(&pack, &reserve);
            let result = async {
                sink.write(bytes).await?;
                sink.finish().await
            }
            .await;
            assert!(result.is_err());
            assert!(sink.require_verified().is_err());
        }
        assert!(Verifier::new(&pack, &reserve).require_verified().is_err());
        Ok(())
    }

    #[tokio::test]
    async fn cancellation_stops_stream_before_finish() -> Result<()> {
        let pack = expected(b"abc", false);
        let sink = Verifier::new(&pack, &|_| Err(bad("unexpected restart")));
        let requested = Cell::new(false);
        let result = cancellable(&|| requested.get(), async {
            sink.write(b"a").await?;
            requested.set(true);
            sink.write(b"bc").await?;
            sink.finish().await
        })
        .await;
        assert_eq!(
            result.unwrap_err().to_string(),
            cancellation_error().to_string(),
        );
        assert!(sink.require_verified().is_err());
        Ok(())
    }

    struct TestRoot(PathBuf);

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // The fixture owns and pins the exact checkpoint in memory. Journal,
    // ciphertext, and payload transitions still exercise actual native files.
    struct Authority {
        root: PrivateRoot,
        header: rs::Header,
        checkpoint: Mutex<Option<Vec<u8>>>,
    }

    impl NativeRetryAuthority for Authority {
        fn operation(&self) -> Uuid {
            self.header.operation
        }
        fn revision(&self) -> u64 {
            self.header.revision
        }
        fn directory(&self) -> Result<PrivateRoot> {
            Ok(self.root.clone())
        }
        fn journal_key(&self) -> Result<rs::JournalKey> {
            Ok(rs::JournalKey::from_native_secret(&[17; 32]))
        }
        fn authorize(&self, header: &rs::Header) -> Result<()> {
            if header != &self.header {
                return Err(bad("fixture header differs"));
            }
            Ok(())
        }
        fn load(&self) -> Result<Option<Vec<u8>>> {
            Ok(self.checkpoint.lock().unwrap().clone())
        }
        fn store(&self, previous: Option<rs::Digest>, bytes: &[u8]) -> Result<()> {
            let mut checkpoint = self.checkpoint.lock().unwrap();
            if checkpoint.as_deref().map(super::super::digest) != previous {
                return Err(bad("fixture compare-and-swap failed"));
            }
            *checkpoint = Some(bytes.to_vec());
            Ok(())
        }
        fn checkpoint_allocation_bound(&self, max: u64) -> Result<u64> {
            Ok(max)
        }
        fn checkpoint_allocated_bytes(&self) -> Result<u64> {
            Ok(0)
        }
    }

    fn capture(runtime: &mut Runtime, index: usize, bytes: &[u8]) -> Result<()> {
        runtime.capture(
            index,
            0,
            ChunkRef {
                hash: format!("blake3:{}", blake3::hash(bytes).to_hex()),
                size: bytes.len() as u64,
            },
            bytes,
        )
    }

    #[tokio::test]
    async fn restart_verifies_all_packs_before_promoting_and_leaves_absent_seals() -> Result<()> {
        let root = TestRoot(
            std::env::temp_dir()
                .canonicalize()?
                .join(format!("quicksave-reconcile-{}", Uuid::new_v4())),
        );
        let provider = LocalStorage::new(root.0.join("remote"));
        provider.ensure_root().await?;
        let master = MasterKey::generate();
        let header = rs::Header {
            format: rs::FORMAT.into(),
            operation: Uuid::new_v4(),
            revision: 1,
            scope_digest: [1; 32],
            native_authority_digest: [2; 32],
            repository: [3; 32],
            provider_identity: rs::provider_binding(&provider)?,
            key_binding: rs::replay_key_binding(&master),
            parent: None,
            capture_policy_digest: [4; 32],
            replay_policy: rs::ReplayPolicy::VerifiedRemotePrefix,
            limits: super::super::RetryPolicy::new().limits,
        };
        let guard =
            RepositoryGuard::acquire(&provider, &master, header.operation, "fixture").await?;
        let claim_id = repository_activities(&provider, &master).await?[0].claim_id;
        let claim = RemoteKey::new(format!("{CLAIM_DIR}/{claim_id}.enc"));
        let authority = Arc::new(Authority {
            root: PrivateRoot::create(&root.0.join("retry"))?,
            header: header.clone(),
            checkpoint: Mutex::new(None),
        });
        let mut runtime = Runtime::open(authority.clone(), header.clone(), BTreeMap::new())?;
        capture(&mut runtime, 0, b"confirmed")?;
        runtime.flush_pack(&provider, &master).await?;
        for (index, payload) in [b"pending A".as_slice(), b"pending B", b"pending C"]
            .into_iter()
            .enumerate()
        {
            capture(&mut runtime, index + 1, payload)?;
            runtime.seal_pack(&master).await?;
        }
        let (mut sealed, confirmed) = {
            let owner = runtime.owner.lock().unwrap();
            let cp = &owner.checkpoint;
            (
                cp.sealed
                    .iter()
                    .map(|(&id, pack)| (pack_key(&pack.pack_id), id, pack.path.clone()))
                    .collect::<Vec<_>>(),
                pack_key(&cp.uploads[0].pack.pack_id),
            )
        };
        sealed.sort_unstable();
        for (key, _, path) in &sealed[..2] {
            provider
                .upload_immutable(path, &RemoteKey::new(key))
                .await?;
        }
        let absent = &sealed[2];
        let present_bytes = std::fs::metadata(provider.root.join(&confirmed))?.len()
            + std::fs::metadata(provider.root.join(&sealed[0].0))?.len()
            + std::fs::metadata(provider.root.join(&sealed[1].0))?.len();
        std::fs::create_dir_all(provider.root.join(&absent.0).parent().unwrap())?;
        drop(runtime);
        let mut runtime = Runtime::open(authority.clone(), header, BTreeMap::new())?;
        let before = authority.load()?;

        runtime.owner.lock().unwrap().checkpoint.uploads[0].receipt[0] ^= 1;
        let error = reconcile_first_backup(&mut runtime, &provider, &claim, || false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("upload receipt"));
        runtime.owner.lock().unwrap().checkpoint.uploads[0].receipt[0] ^= 1;
        assert_eq!(authority.load()?, before);

        // The first pending pack is valid; an equally long corrupt second pack
        // must still prevent both promotions, including any local release.
        let damaged_path = provider.root.join(&sealed[1].0);
        let original = std::fs::read(&damaged_path)?;
        let mut damaged = original.clone();
        damaged[0] ^= 1;
        std::fs::write(&damaged_path, damaged)?;
        assert!(
            reconcile_first_backup(&mut runtime, &provider, &claim, || false)
                .await
                .is_err()
        );
        let charged = authority.load()?;
        let mut checkpoint: super::super::Checkpoint =
            serde_json::from_slice(charged.as_deref().unwrap())?;
        let spent = checkpoint.remote_reserved;
        assert!(spent >= present_bytes);
        checkpoint.remote_reserved = 0;
        assert_eq!(Some(serde_json::to_vec(&checkpoint)?), before);
        assert!(sealed.iter().all(|(_, _, path)| path.is_file()));
        std::fs::write(damaged_path, original)?;

        let confirmed_path = provider.root.join(confirmed);
        let original = std::fs::read(&confirmed_path)?;
        std::fs::remove_file(&confirmed_path)?;
        assert!(
            reconcile_first_backup(&mut runtime, &provider, &claim, || false)
                .await
                .is_err()
        );
        assert_eq!(authority.load()?, charged);
        std::fs::write(confirmed_path, original)?;

        reconcile_first_backup(&mut runtime, &provider, &claim, || false).await?;
        {
            let owner = runtime.owner.lock().unwrap();
            // LocalStorage calls restart() once before every direct stream.
            assert_eq!(owner.checkpoint.remote_reserved, spent + 2 * present_bytes);
            assert_eq!(owner.checkpoint.uploads.len(), 3);
            assert_eq!(owner.checkpoint.sealed.len(), 1);
            assert!(owner.checkpoint.sealed.contains_key(&absent.1));
        }
        assert!(sealed[..2].iter().all(|(_, _, path)| !path.exists()));
        assert!(absent.2.is_file());
        guard.release().await
    }
}
