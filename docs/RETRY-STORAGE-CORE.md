<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Retry-storage core: native host handoff

Implemented in `noland_storage::retry_storage`, now used by explicitly versioned
production Unix and Windows capture paths. This module itself performs no native
journal migration. Existing journal readers, NLPK packs, manifests and publication
contracts are unchanged. Native wiring and remaining acceptance are documented in
[RETRY-STORAGE-UNIX.md](RETRY-STORAGE-UNIX.md),
[RETRY-STORAGE-WINDOWS.md](RETRY-STORAGE-WINDOWS.md) and
[RETRY-STORAGE-AUTHORITY.md](RETRY-STORAGE-AUTHORITY.md).
No new dependency was needed (`noland-pack` already supplies the verifier).

## Source provenance

Read-only source oracle: `Documents/no_land`, HEAD verified as
`6054cdf4d6223488f19a9a07ad10557b0b102b9f`:

- `state-agent/crates/noland-state-agent/src/docker_upload/filesystem.rs`,
  `capture_files`, lines 498–524: hash opened source; retain only chunks absent
  from authenticated remote chunks and this capture's retained set.
- `state-agent/crates/noland-state-agent/src/docker_upload.rs`,
  `verify_reused_packs`, lines 749–778: complete index-record extent, canonical
  UUID and pack-availability checks; lines 805–843: reload parent selection and
  reject a deleted parent (the disposable source implementation may reread a
  changed selection). **The new frozen journal never silently redirects it.**
- Existing active-fork `noland-pack::PackStreamDecoder`: NLPK v1/v2 header and
  record checks, AEAD, bounded zstd, exact plaintext length and prefixed
  `blake3:<hex>` chunk identity. Reused, not copied/reimplemented.

The protocol/coordinator/ledger here are new GPL-3.0-only code implementing the
approved redesign. No source worktree, upstream snapshot or provenance file was
modified. Source behavior is an oracle, not permission to bypass native approval.

## Public surface

| API | Responsibility |
| --- | --- |
| `Header`, `Limits`, `ParentBinding`, `ReplayPolicy` | Frozen operation/revision, scope/native-authority, repository/provider/key, exact parent digests, capture-policy digest and limits |
| `ChunkReference`, `Backing`, `LocalSlice`, `PackReference`, `ExactEntry` | Strict full backing records, file/ordinal/offset/hash/length; no source paths |
| `JournalKey::from_native_secret`, `Journal::create` | Domain-separated operation-native key and encrypted/authenticated initial frame |
| `Journal::capture`, `transition_uploaded` | Ordered capture, compare-and-append local → durable uploaded transition |
| `Journal::recover`, `recover_from_reader` | Authenticate every frame, hash chain and exact externally anchored tail |
| `Journal::replay_ref` → `ReplayRef` | Unforgeable-in-safe-Rust scoped replay capability; pins old local objects |
| `Journal::release_permit` → `ReleasePermit` | No remaining durable local references or replay pins; no artifact resurrection |
| `DiskBudget::{new,reserve,resume_lease,usage}`, `DiskLease::{resize,reconcile,release_owned}` | Shared operation allocation/reservation accounting and explicit release |
| `Journal::disk_budget` | The same ledger for host capture, pack sealing, journal, restore and replay |
| `ReplayCache::new(&Journal, MasterKey)` | One cache/coordinator plus exactly `Limits::workers` non-cloneable clients |
| `ReplayCache::{serve_once,close,release_cache,metrics}` | Provider-owner async service, cancellation, exact owned cache eviction and metrics |
| `ReplayWorker::{read,read_async,reader}` | Blocking worker bridge, async client and lazy ordered `std::io::Read` prefix |
| `replay_key_binding`, `provider_binding`, `StreamingReplayProvider` | Frozen binding helpers and existing direct-stream provider adapter |

### Frozen header and version dispatch

Use `FORMAT == "quicksave-retry-storage-v1"`; frames start with
`QSRJ\x01\0\0\0`. This intentionally does **not** claim the tentative
`native-capture-v4` discriminator or any existing Unix/Windows version. Unknown
versions, enum tags, fields and missing required fields fail. Native hosts must
explicitly dispatch the new format, leaving old versions with old decoders.

`Header::native_authority_digest` must cover the host-authenticated software
instance, approved root/layout identities, selection, ordering/ranges,
consistency declaration and required native proof type. `capture_policy_digest`
must cover canonical FastCDC/hash parameters and pack/compression policy. The
core treats these canonical document digests as opaque, compares all binding
fields exactly, and does not substitute for authenticating those native documents.

Set `key_binding = replay_key_binding(master)` and, for the supplied provider
adapter, `provider_identity = provider_binding(provider)?`. Missing provider
identity or non-streaming providers fail explicitly. A custom `ReplayProvider`
may have `!Send` futures and must return the same approved identity.

The journal key comes from an **operation-native secret**, not the repository
master key. Repository authentication alone must not grant native-root authority.
The host supplies this already-authorized secret; the core acquires no credentials.

### Create and append (exact API example)

```rust
use noland_state_core::Result;
use noland_storage::retry_storage::*;
use uuid::Uuid;

fn begin(
    frozen: Header,
    operation_native_secret: &[u8; 32],
    persistence: &mut dyn JournalIo,
) -> Result<Journal> {
    let budget = DiskBudget::new(
        frozen.operation,
        frozen.limits.disk_bytes,
        frozen.limits.max_artifacts,
    )?;
    let journal_charge = budget.reserve(Uuid::new_v4(), DiskKind::Journal, 0)?;
    Journal::create(
        frozen,
        JournalKey::from_native_secret(operation_native_secret),
        journal_charge,
        persistence,
    )
}

fn acknowledge_uploaded_backing(
    journal: &mut Journal,
    file: Uuid,
    ordinal: u64,
    uploaded: Backing, // UploadedPack, not merely queued/in-progress
    authority: &dyn BackingAuthority,
    persistence: &mut dyn JournalIo,
    payload_charge: &mut DiskLease,
    release_exact_native_object: impl FnOnce(&LocalSlice) -> Result<()>,
) -> Result<()> {
    let old = journal.replay_ref(file, ordinal)?;
    journal.transition_uploaded(&old, uploaded, authority, persistence)?;
    drop(old); // other file references/readers may still pin this object
    let permit = journal.release_permit(payload_charge.artifact())?;
    payload_charge.release_owned(Some(&permit), || {
        release_exact_native_object(permit.local())
    })
}
```

For inherited capture, construct a `Backing::ParentPack` using the authenticated
parent's **complete** entry and call `Journal::capture`. No local plaintext slice
or payload reservation is needed. For a new chunk, reserve a `LocalPayload`
artifact before allocating, write/seal/sync it through native ownership, reconcile
allocated bytes, then call `capture` with `LocalSlice`. A capture sequence starts
at ordinal/offset zero and must be contiguous per file. Duplicate chunk bytes
may be shared across files using the same object identity and distinct slices.

`BackingAuthority::verify` is mandatory and must fail unless:

- Local: operation-owned object, native proof and seal match, exact extent is
  covered, and seal/file durability is established.
- Parent: frozen authenticated parent/manifest/index matches, and **all** entry
  fields (including compression, nonce and offsets) match that index. Bind object
  length from authenticated metadata or exact availability checking; length alone
  is never payload proof.
- Uploaded: operation + pack-plan match a **durable authenticated immutable-upload
  receipt**, including exact complete entry, ciphertext size and checksum.

This callback is a trusted native boundary, not a default-success verifier. A
listing, queued upload, successful stat or hash-only lookup must not implement it.

### Durable append and restart

`JournalIo` provides `allocation_bound`, `append_and_sync`, `sync_directory`,
`persist_tip_and_sync` and `allocated_bytes`. Append ordering is:

1. Reserve the complete simultaneous allocation bound, including staging, native
   tip receipt and filesystem rounding/metadata costs.
2. `append_and_sync(expected_offset, frame)` verifies the exact held identity
   and expected file length, appends (never overwrites), syncs and rechecks identity.
3. Complete the native parent-directory durability barrier.
4. Persist/sync `JournalTip` in the host's authenticated authoritative operation
   receipt. Its freshness must not be inferred from the same journal being read.
5. Only then update in-memory backing and allow local-release eligibility.

Allocation is reconciled after append, directory and tip callbacks, including
error returns. An ambiguous write/sync/tip failure poisons this journal owner;
no new refs, transitions or release permits can be obtained from it. There is no
in-place rewrite, automatic tail truncation, hidden rebase or cleanup on Drop.

On restart, retain the native exclusive writer/operation lock, reconstruct the
**whole operation** disk inventory/reservations first, and call
`recover_from_reader` with an already-authorized held journal reader and the
current authoritative `JournalTip`. The reader stages at most 64 KiB per frame.
Missing complete frames, short frames, extra frames and a wrong tail fail. If a
crash left extra bytes beyond the authoritative tip, native recovery must resolve
that ambiguity explicitly; the core does not truncate or salvage automatically.
A host must not run two independent owners for the same operation concurrently.

Retained Rust leases can be reacquired with `DiskBudget::resume_lease` only after
the original lease was dropped. This is accounting ownership, not permission to
open/delete a path. After process restart, native inventory must re-register all
owned artifacts before scheduling; if existing bytes exceed the frozen budget,
stop rather than omitting charges. Unknown artifacts are retained.

### Replay on the provider-owning task

```rust
use noland_crypto::MasterKey;
use noland_state_core::Result;
use noland_storage::retry_storage::*;

async fn serve_until_stopped(
    cache: &mut ReplayCache,
    provider: &dyn ReplayProvider,
    local: &dyn LocalReplay,
    files: &mut dyn CacheFactory,
    mut stop: impl std::future::Future<Output = ()> + Unpin,
) -> Result<()> {
    loop {
        tokio::select! {
            _ = &mut stop => {
                cache.close();
                return Ok(());
            }
            served = cache.serve_once(provider, local, files) => {
                if !served? { return Ok(()); }
            }
        }
    }
}

fn coordinator(journal: &Journal, master: MasterKey)
    -> Result<(ReplayCache, Vec<ReplayWorker>)>
{
    ReplayCache::new(journal, master)
}
```

Use `StreamingReplayProvider(existing_provider)` for existing direct-streaming
`SharedStorageProvider` implementations. It borrows the provider: no `Arc`,
`tokio::spawn`, `Send` future or second credential session is required. The empty
legacy scratch argument is unused by the current LocalStorage/RcloneStorage
streaming overrides; custom implementations must not allocate an unbudgeted
fallback file.

Move each `ReplayWorker` into a capture thread. For a prefix use
`worker.reader(file_id, expected_chunk_count, expected_prefix_bytes, iterator)`
and stream it into the existing chunker/file hasher before the identity-checked
live suffix. The iterator yields `Result<ReplayRef>` lazily, e.g. acquiring the
native journal owner briefly for each `replay_ref(file_id, ordinal)`. Do not hold
that lock across a blocking read/provider wait and do not build an unbounded
vector of prefix tokens. The reader rejects wrong file/order/offset or a missing
expected tail and stays failed after an error.

For individual chunks, `worker.read(token)` is blocking and must run off Tokio's
executor; `read_async` is the async alternative. Both return `ReplayBytes<'_>`
whose `AsRef<[u8]>` borrows verified bytes. A worker cannot request another chunk
while that output is held. Do not copy outputs into an unbounded external queue.

Requests use bounded Tokio mpsc; exactly the frozen number of worker capabilities
is issued. There is one active transfer/decoder and at most `FASTCDC_MAX` decoded
output per worker. `serve_once` returns worker-specific errors through the reply,
not as a successful payload. Cancelling it drops the current reply but retains
the cache object and disk charge. Even cancellation **after consumer.finish()**
cannot promote a transfer that did not return success. In a select loop with
unrelated upload/progress events, **pin and retain the active `serve_once` future**
across those events; dropping it is an intentional worker-request cancellation,
not a harmless poll. Cache decoding yields every 64 KiB without holding a native
lock, so operation cancellation can interrupt a whole-pack verification scan.

At shutdown: close/drop the coordinator channel to unblock workers, cancel/join
producer/hash/codec/transfer tasks, then explicitly call `release_cache` if the
native owner authorizes releasing these exact operation cache objects. Drop never
unlinks files. Failed release keeps the cache entry and charge.

### Cache and verification

`CacheFactory` creates operation-owned **held handles**, after reservation.
`CacheFile` implements Read/Write/Seek, truncate, allocated-size observation,
identity verification and exact owned release. Successful release must close all
allocation-holding handles and finish native release/directory barriers before
returning; unlinking an open file alone is insufficient to free its disk charge.
Its Drop closes only. Native
adapters must use approved no-follow directory handles, reject hardlinks/reparse
points/replacement/foreign objects and never repair permissions. `LocalReplay`
resolves a sealed slice through the same native authority, verifies identity
before/after and fills exactly the core-sized output buffer.

Downloaded ciphertext is streamed into the shared bounded cache, never into a
whole-pack memory buffer or plaintext disk copy. It must have exact referenced
length and, when present, exact ciphertext BLAKE3. Before exposing **any** payload,
the core rereads the held cache through `PackStreamDecoder`, verifies selected
record AEAD/header/nonce/compression/bounded output/plaintext length/chunk hash,
checks exact complete object length and cached ciphertext hash again, and verifies
the held object's identity. Payloads decoded before EOF are not exposed early.
Legacy parent indexes may lack a whole-pack checksum; their selected record still
requires full authenticated-index + AEAD + plaintext hash verification. Uploaded
packs always require a sealed whole-ciphertext checksum.

LRU cache entries are reused across files, including different selected records
of the same ciphertext identity. Reuse avoids another network download, **not**
a whole-object encrypted disk reread: the current implementation rehashes the
cached ciphertext per request to fail closed on cache mutation. This is an
explicit CPU/disk-I/O tradeoff; native identity-safe indexed extraction can be a
later measured optimization, not a weaker current integrity path.

## Admission and diagnostics

- `DiskBudget` charges `max(reserved, observed_allocated)` for every artifact,
  across local plaintext, sealed/in-flight packs, restore/download ciphertext,
  journal/staging and outstanding reservations. Use `journal.disk_budget()` in
  existing restore/download code; do not create a separate replay quota ledger.
- Local capture is rejected unless its artifact has a `LocalPayload` reservation
  in the same ledger covering the sealed object size. Coordinator creation also
  rejects recovered current local references missing from the ledger; local reads
  recheck accounting. Native recovery must still inventory other live artifacts.
- Reserve before allocation, with host block/metadata bounds. Actual allocation
  above reservation remains charged **before** an error is returned. Partial
  writes/ENOSPC and failed native deletion do not free disk. Dropping a lease does
  not free its charge. Only successful explicit owned release does.
- `DiskLease::release_owned` requires a `ReleasePermit` for local payload. Native
  callbacks remain responsible for exact identity/unlink barriers. For sealed
  upload packs, the host also retains its existing durable-upload/worker-join
  release gate; this module does not own the host's upload scheduler.
- `Limits::cache_bytes` bounds simultaneously reserved cache allocation;
  `cache_packs` bounds handles. Cache eviction also runs when the **aggregate**
  ledger is full. No unrelated cache/history sweeping is performed.
- `max_references`, `max_artifacts` and memory admission bound core metadata.
  Artifact IDs cannot be reused within a ledger; retired IDs count toward the
  operation's artifact ceiling. Exhaustion is explicit, not unlimited growth.
- `Limits::core_memory_bound()` is a conservative admission envelope for core
  reference/ledger/cache metadata, journal staging and decoder/worker buffers.
  The host must additionally admit producer stacks/queues, provider buffers,
  codecs and caller-held token copies against its operation memory ceiling.
- Remote bytes include failed/restarted transfers. A full referenced object must
  fit the remaining frozen network budget before starting/restarting; oversize
  provider callbacks are counted and rejected before disk writes. Providers must
  honor stream backpressure and must not buffer/unaccount arbitrarily large reads.
- `ReplayMetrics` reports remote bytes, successfully verified local replay bytes,
  cache hits and downloads. `DiskUsage` reports allocated, reserved-unwritten,
  charged and peak bytes. The host reports fresh-source I/O separately; never
  label remote-prefix recovery network-free.

## Tests and integration gaps

Host-only, offline synthetic tests cover authenticated roundtrip, wrong
operation/revision/scope/repository/key/parent, unknown format/tags/entry fields,
missing/truncated/tampered/reordered generations, streaming frame bounds,
authority denial, stale/non-upload transitions, five durability failure points,
shared local references and replay pins, native release refusal, aggregate disk
and allocation overrun, mixed local/parent/uploaded raw+zstd replay, shared-pack
reuse, LRU bounds, missing/auth/truncated/oversized/tampered providers, cached
ciphertext mutation, decompression bounds, `!Send` providers, restart accounting,
ENOSPC, post-finish cancellation, channel close and blocking ordered prefix reads.
Fixtures implement native contracts in memory; they are **not** Unix/Windows
filesystem-security or physical power-loss acceptance evidence.

Native integrations implement the following host responsibilities; this core's
mock tests alone do not validate them. Consult the native reports for implemented
paths, executed fixtures and remaining recovery/acceptance gaps:

1. Unix and Windows `BackingAuthority`, `JournalIo`, `LocalReplay`, `CacheFactory`
   and `CacheFile` implementations with real existing native owners/handles,
   allocated-byte observation and directory/receipt barriers; persistent inventory.
2. Explicit new-format dispatch and frozen policy/limits approval. No old pending
   journal is migrated in place; no new credential/cost boundary is crossed here.
3. Capture callback selection, source-stamp checks, exact file completion/hash
   receipts, zero-source-read completed-file reuse and suffix reconstruction.
4. Final parent selection/deletion/pack-availability revalidation, COMMITTED,
   catalog and native completion barriers. Transfer/replay is not publication.
5. Memory admission of the existing producer/provider/codec stacks, progress/UI,
   cancellation joins and platform end-to-end fixtures. No native/cloud/live-state
   acceptance, automatic cloud deletion, chmod repair or new credentials occurred.

Validation command (all bounds supplied by the task):

```sh
env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --manifest-path shared-storage/Cargo.toml --offline --locked -p noland-storage --lib retry_storage --jobs 2
```

Use the `shared-storage` manifest: the outer workspace cannot run dev-dependency
unit tests for this excluded workspace member. Each validation invocation is
bounded to 180 seconds; no Docker or network is used.

Results: **19 retry-storage tests passed**, plus **2 existing noland-pack
streaming-decoder tests passed** using the same environment and
`cargo test --manifest-path shared-storage/Cargo.toml --offline --locked -p noland-pack --lib streaming_decoder --jobs 2`.
Existing workspace/deprecation and `rclone.rs` warnings were left unchanged.
