<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Unix/macOS retry storage: native adapter and integration handoff

## Status — production wiring, synthetic Linux validation

The production Unix v4 consumer overlaps held readers, two bounded pack-builder
lanes, joined codecs and rolling immutable uploads. Group-capable providers can
refill on individual durable member receipts; already-sealed retry packs use
that same window before prefix replay starts. The native owner alone authorizes
seal and backing transitions. Frozen policies, native file/range IDs, sealed
receipt addresses and the remote pack format are unchanged. The native service
installs the authority in production, including for ordinary and signed-batch
restart (see [service authority](RETRY-STORAGE-AUTHORITY.md)).

Latest offline validation: **36 retry tests, 3 prepared-boundary tests and 49
legacy capture-pipeline tests passed**. The earlier low-disk legacy run below was
superseded after restoring fixture headroom. Exact append/release intent recovery,
commands and remaining ambiguous states are in
[RETRY-STORAGE-BOUNDARIES.md](RETRY-STORAGE-BOUNDARIES.md). These results do not
establish macOS or physical power-loss acceptance.

### Historical initial v4 validation

The state-agent now has an executable, explicitly dispatched Unix capture/replay
path, not just schema helpers. **It is not yet a production-ready rollout.** The
parent owns installation of the mandatory native retry authority described below.
**Final authorized validation: 21 passed, 0 failed, 0 ignored, 341 filtered out.**
Build/link completed in **48.57 seconds**; tests completed in **12.21 seconds**.
This includes the SQLite-shortcut fix, all four new-policy/admission tests,
periodic diagnostics, shared-held readers, replay and overlap/cancellation.
The parent freed disk after the earlier linker ENOSPC failure; this successful
run supersedes the historical pending-test/linker-blocker notes below. No source
code or defaults were changed during this final validation turn. Remaining
throughput/crash/native acceptance gaps prevent a production-readiness claim.
There is no repository-key fallback or default-success native verifier.

No Docker, network, live provider, account, credential vault or live No Land state
was used for this implementation. The parent authorized the exclusive
`target/diagnostics-ui-validation` build slot for bounded offline tests. Available
disk was 568 MiB before compilation, 269 MiB after the bridge-hardening test run,
and 271 MiB after the earlier formatting/revalidation and legacy regression.
The earlier 16-test validation started with 210 MiB and finished with 209 MiB.
After the final 21-test run, free disk was **211 MiB**, rising to **294 MiB** after
removing only its resulting test executable under explicit parent authorization.
Before unlink, the exact executable path listed in the cleanup section was
recorded and reverified: device **64512**, inode **6432489**, one hard link,
logical size **87,514,216 bytes**, 170,304 allocated 512-byte blocks, modified
`2026-12-07 17:57:39.746229335 +0000`, SHA-256
`97a92e3847f07127e01746d2b1b0e6a51dfdae3d6a1690eff9e3d684734cd4d7`.
No object files, dependencies or other executables were deleted. The parent
reports service policy now matches the new limits and retains prior-policy
recognition; this turn ran only the engine tests, not service acceptance.
No Windows, core storage, upstream or `no_land` files were edited.

## Source oracle and scope

Read-only oracle: live `Documents/no_land`, verified HEAD
`6054cdf4d6223488f19a9a07ad10557b0b102b9f`:

- `state-agent/crates/noland-state-agent/src/docker_upload/filesystem.rs`,
  `capture_files`: stable held-file capture and avoiding retention of remotely
  indexed/current-capture duplicate chunks.
- `state-agent/crates/noland-state-agent/src/docker_upload.rs`,
  `verify_reused_packs`: complete authenticated index extents and current remote
  pack availability.
- `state-agent/crates/noland-state-agent/src/backup/capture_pipeline/streaming.rs`
  and `streaming/scheduler.rs`: worker ceilings, pack/count/byte admission,
  first-pack cap, partial-builder deadline and rolling upload lookahead. The Unix
  v4 implementation reuses the fork's port of those admission helpers.

The new protocol/native adapter is GPL-3.0-only. It reuses the fork's existing
FastCDC/BLAKE3 reader, NLPK v2/zstd-level-1 packer, private native filesystem
primitives and the actual `noland_storage::retry_storage` API. It does not modify
the remote pack/manifest format or persist implementation-internal hash state.

## Dispatch and changed files

Paths below are relative to `shared-storage/crates/noland-state-agent/`:

| File | Change |
| --- | --- |
| `src/backup.rs` | New Unix native operations require an installed retry authority, freeze the new policy, then call `native_capture::bind_pending_capture(agent, op_id, &mut manifest)` before constructing `PreparedBackup`. Existing prepared jobs are not migrated. |
| `src/backup/capture_pipeline.rs` | Optional frozen `retry_storage` discriminator/limits; validation rejects unsupported layouts. Missing field retains the original V2/V3 path. |
| `src/backup/capture_pipeline/streaming.rs` | Explicit `quicksave-unix-capture-v4` dispatch; old streaming implementation remains intact. |
| `src/backup/capture_pipeline/streaming/retry.rs` | Actual capture, authenticated parent selection, journal recovery, replay service, pack sealing/upload receipts, transitions, release, completed-file replay and final metadata handoff. |
| `src/backup/capture_pipeline/streaming/retry/files.rs` | Held no-follow file/directory adapters, native inventory, core journal I/O, local replay, ciphertext cache and allocation accounting. |
| `src/backup/capture_pipeline/streaming/retry/bridge.rs` | Joined single-thread core verifier executor and bounded streaming bridge; provider stays borrowed on the operation task. Durable network reservation uses authenticated pack extents. |
| `src/backup/capture_pipeline/streaming/retry/pipeline.rs` | Count/byte-bounded rolling uploads overlap acknowledged capture and multiple joined codecs. Actual admission predicates drive resource-wait diagnostics. |
| `src/backup/capture_pipeline/streaming/retry/codec.rs` | Immutable per-plan journal pins and native input proof, joined codec threads, bounded completion channel and exact native ciphertext results. |
| `src/backup/capture_pipeline/streaming/retry/upload.rs` | Reuses the source group admission and rolling window with an owner-only completion bridge, per-member credits and bounded provider snapshots. |
| `src/backup/capture_pipeline/streaming/retry/diagnostics.rs` | Periodic aggregate-only progress, frozen limits, native persistent network reservations, disk ledger allocation/unwritten reservations, replay/download and scheduler counters. |
| `src/backup/capture_pipeline/streaming/retry/tests/diagnostics.rs` | Previously passing periodic/privacy/reopen, reader-admission, simultaneous held-reader and multi-reader dispatch/retry fixtures. |
| `src/backup/capture_pipeline/streaming/retry/tests/admission.rs` | New-policy/old-decode, exact maximum-pack allocation boundaries, remote acknowledgement and protected-headroom synthetic tests (execution blocked at link by disk exhaustion). |
| `src/native_retry.rs` | Required native-only operation authority API and registration/removal methods. |
| `src/native_host.rs`, `src/lib.rs` | Unix-gated capability registry/module export. |
| `src/backup/capture_pipeline/automatic_ceilings.rs` | Legacy fixture explicitly sets the new optional field to `None`. |
| `src/backup/capture_pipeline/streaming/retry/tests.rs`, `retry/tests/overlap.rs` | Offline synthetic fixtures listed below, including held-upload overlap/cancellation and real replay bridge failures. |
| `Cargo.toml` | Dev-only storage `native-test-runtime` feature for an existing native test helper; no lockfile change. |

The outer prepared-backup envelope remains version 3. The nested capture
explicitly selects `quicksave-unix-capture-v4`; its shared core journal uses
`quicksave-retry-storage-v1`. Missing nested format means legacy decoding; an
unknown nested format is rejected. No V3 receipt, range or lease is rewritten.

## Required parent integration: native authority

Install an `Arc<dyn native_retry::NativeRetryAuthority>` using
`StateAgent::native_set_retry_authority` **before scheduling a new native capture
or resuming a v4 capture**. Remove it only after operation tasks have joined.
The existing publication guard, native capture sink and original-capture
reattachment remain required independently.

This interface is intentionally mandatory and has no default implementations:

- `operation`, `revision`: exact original approved operation/revision, not the
  current UI request's replacement identity.
- `directory`: an already approved, private, operation-exclusive `PrivateRoot`.
  Its device/inode identity is frozen in the native checkpoint. The state-agent
  additionally holds the native exclusive store lock.
- `journal_key`: a `JournalKey` derived from the device/operation-native secret,
  **not** the repository master key. Acquire/reuse existing authorized key access;
  do not open a new credential trust boundary or persist the secret in settings.
- `authorize`: validate original operation, scope, software/root grants, provider,
  key binding, revision, and explicit consent to the frozen replay/disk/network
  policy. Use retained native capabilities/epochs; do not fetch a vault/config
  document for every chunk. This callback must not reenter the retry owner.
- `load`: bounded, authenticated **current** native checkpoint. Enforce the 16 MiB
  plaintext limit before allocating/returning data. Missing is valid only for a
  never-initialized owner, not a missing/corrupt receipt on an existing operation.
- `store(previous_digest, bytes)`: atomic compare-and-swap of the authoritative
  operation checkpoint, with device authentication, independent freshness anchor,
  encryption/privacy protection where required, file and directory durability.
  The freshness anchor cannot be inferred from the journal being recovered.
- `checkpoint_allocation_bound`, `checkpoint_allocated_bytes`: include all
  simultaneous native receipt/staging/history allocation, including failures.
  The adapter additionally charges its private directory/lock allocation.

**Integration gap:** the existing state-agent publication/original-capture
callbacks expose revalidation/evidence, but not an operation-native journal key
or a monotonic authoritative checkpoint store. Those are owned outside this
agent's permitted write scope. The parent must adapt its existing device signer
and authenticated operation store to this interface. A repository-key metadata
file is not an acceptable implementation. Fresh native uploads now fail closed
when this owner is absent; old frozen pending captures do not require it.

No shared-core API changes were required. The test authority is synthetic: its
independent freshness anchor survives adapter reopen in the fixture, not a
physical process/device reboot. It is not a production device-signing backend.

## Data and durability behavior

1. Load the exact committed parent selected by the frozen manifest, authenticate
   manifest/index using existing readers, freeze their digests/commit identity,
   and check each distinct pack's exact available size and index extents.
2. Capture runs off the provider-owning task with a bounded acknowledged payload
   bridge. Source handles/stamps are checked before and after capture. FastCDC
   output matching a full authenticated parent entry produces `ParentPack`
   references without plaintext CAS or payload files. Current-operation duplicate
   local chunks share the same owned object; durable uploads can back later refs.
3. New payloads receive a shared-ledger reservation and persistent creation
   intent before file creation, then held identity, seal and durability checks.
   Core journal append, directory barrier and authoritative native tip persistence
   precede acknowledgement to the reader.
4. On retry, completed-file receipts are checked against their original ordered
   journal refs and bypass source opens/content reads. Partial files stream core
   `ReplayWorker::reader` output into FastCDC/BLAKE3 before reading the source
   suffix from its frozen offset. There is no silent live-prefix recapture.
5. A joined native decoder thread runs the core's deliberately non-Send replay
   verifier on a current-thread executor. The existing authorized provider stays
   borrowed on the operation task, using one queued, individually acknowledged
   frame of at most 64 KiB. A separate provider-completion frame prevents
   `consumer.finish()` followed by provider failure from exposing plaintext.
   Core verifies full ciphertext identity/length, selected index/AEAD/nonce/
   compression/bounds and plaintext hash before exposing bytes. Cache files are
   encrypted held native objects, not per-file plaintext reconstruction files.
   Cancellation closes the decoder bridge before joining a blocked source worker.
6. Persist frozen sealed packs before upload. Retries upload the identical sealed
   bytes/pack ID, not a newly encrypted replacement. A successful immutable
   upload becomes a durable native receipt binding operation, plan, complete
   index entries and ciphertext size/checksum.
7. Only then append/sync local-to-uploaded core transitions and the native tip.
   Drop replay/codec pins, acquire core release permits, revalidate exact owned
   identity/seal, unlink, close allocation-holding handles, sync directories, and
   persist retirement before freeing disk charges. Cache and ciphertext release
   also require exact owned objects. Drop never unlinks retry artifacts.
8. Reconstruct the entire native inventory and ledger before scheduling on
   restart, including retained ciphertext/cache, outstanding intents and retired
   identities. Known stale replay-cache files may be explicitly released after
   exact ownership and sealed native-generation checks (device/inode, size,
   ctime and mtime). Interrupted unsealed caches, unknown files/links, unresolved
   creation/seal intents, missing inventory objects and extra/missing journal frames block recovery;
   nothing is swept or silently truncated.
9. Recheck parent digests and pack availability before handing the manifest back.
   Existing `accept_prepared`, current-head/deletion checks, native publication
   guard, COMMITTED/catalog and completion barriers remain in the surrounding
   finish path. Successful upload/replay is not publication or app consistency.

## Admission and diagnostics

New policy currently freezes:

- shared retained-disk limit for **new policies: 4 GiB (4,294,967,296 bytes)**;
- core memory envelope: **256 MiB**, with additional native source/codec/
  checkpoint, explicit 2 MiB decoder stack, bounded bridge frames and extent-map
  memory admitted against detected available memory;
- encrypted replay cache for **new policies: 2 × (PACK_MAX + 64 KiB)** =
  **2,147,614,720 bytes**, at most two pack handles;
- replay/source worker ceiling frozen from admitted hashing workers and job count,
  bounded by the held-queue descriptor ceiling and the core's **256 MiB** envelope;
  queued replay requests equal that frozen worker ceiling. Existing one-worker
  policies remain one-worker policies. Current host admission may reduce active
  readers without rewriting the frozen limits;
- 32,768 journal chunk references and 65,536 artifact IDs (including retired IDs);
- 16 GiB conservative cumulative replay-network reservation;
- requested pack target **512 MiB**, from source `constants::PACK_TARGET`, using
  the existing NLPK maximum/codec policy. The initial v4 policy without a stored
  `pack_target` retains **32 MiB**; legacy V2/V3 jobs are never upgraded.
  Current provider byte/count lookahead and aggregate disk admission lower the
  effective target. The first-pack cap remains **64 MiB**;
- 16 MiB native checkpoint plaintext cap.

Payload, future ciphertext sealing, journal, native checkpoint/staging,
private-directory metadata, download-cache and unwritten reservations share the
same ledger. Allocation observes Unix `st_blocks * 512`; an allocation overrun
remains charged and fails. Small-file admission flushes pending payloads when
needed to preserve space for their encrypted pack, not only at a logical-byte
threshold. Failure/ENOSPC does not free charges or permit recapture.

Replay network reservations are durably charged before invoking a provider and
before each explicit provider restart; failed transfers remain charged. An eager
initial restart callback conservatively charges a second reservation. This is a
reservation ceiling, not claimed actual network usage; it also covers providers
that omit an initial restart callback. Reservations use authenticated parent extents
or durable uploaded-receipt lengths, never an unchecked provider `stat` result.
Stat must match that exact length before download. Cache reuse saves network,
not the core's whole-ciphertext integrity reread. Periodic and final diagnostics
under `detail_json.retry_storage` include `fresh_source_bytes`,
`replay_remote_bytes`, `replay_local_bytes`, `cache_hits`, retained/peak disk,
`peak_uploads`, `chunks_during_upload`, `pack_target_requested` and
`pack_target_admitted`.

Capture acknowledgement waits for durable journal/native tip persistence, **not
for upload**. Readers feed bounded regular and small-save builders while admitted
codecs run. `RollingUploadWindow`, existing `Limits`/`upload_slots`, the 64 MiB
first regular pack cap, 16 MiB small-save target, and one-second partial-builder
flush remain in use. Small-save classification uses the frozen job's size and
`UserState`/`Secret` role; duplicate chunks share the first owner's plan. Pack
estimates include each complete record and header. Sealing plans
charge the uncompressed upper bound against the same logical count/byte window
as ready/in-flight packs; accepted seals use exact ciphertext bytes. The shared
retained-disk ledger separately charges all payloads, ciphertext, staging and
metadata before allocation, and protects the original replay headroom.

Before scheduling a codec, the owner freezes an exact sorted input set, pins
one journal reference per unique owned local object, and persists the native
creation intent under the existing plan ID scheme. A worker can verify and seal
that plan but cannot mutate the journal/checkpoint or invoke the provider. The
owner reconciles the exact ciphertext allocation, verifies the held result and
persists the sealed pack before dropping that plan's pins or offering it for
upload. Out-of-order upload completions transition all matching local references,
including late duplicates, only for the completed plan. Exact payload and
ciphertext release still follows immutable completion, the authenticated native
upload receipt and the synchronized journal tip. A slow first pack does not hold
other upload slots as a wave. Retry drains already-sealed packs with their
original IDs/bytes concurrently in that window, and can seal remaining unplanned
local inputs while transfers are live. It still finishes the pre-replay drain
before starting replay readers, avoiding release races on old local prefixes.
Recovery does not guess which builder originally owned an unplanned chunk: only
frozen sealed plans keep their exact pack membership. An unresolved seal intent
still fails closed without guessing or regenerating an ambiguous output.

The new reader pool uses one existing `noland_cas::held::HeldProducer` and shared
ID-tagged held queue, not per-file open threads or per-reader open queues.
Existing `CaptureQueue` claim policy may reorder which frozen file starts, never
its file index or chunk ordinal. Each reader owns one core replay worker and
acknowledges one chunk at a time; only the operation task writes the journal and
native checkpoint. Completed receipts are skipped before requesting handles.
Memory admission includes the frozen core envelope, source/held workspaces,
explicit source stacks and one queued payload copy per reader, checked per-file
claim/tail/completion queue overhead, each admitted codec workspace/stack,
checkpoint buffers and the decoder bridge. Codec count is bounded by frozen and
current packing admission, the available memory after retaining reader capacity,
the upper bound on codec jobs, and the scheduler's pack-count window. Cancellation
signals all codecs, closes their result channel and joins them before releasing
operation ownership. It closes replay/message paths, cancels the held producer
and joins all source threads. It does not accept partial codec output or release
retry artifacts on drop.

## SQLite completion projection is not upload authority

Read-only inspection of `noland-storage/src/commit.rs::upload_packs_in_session`
confirmed that supplying both DB and operation ID enables an unconditional
`sync_journal_completed(operation, remote_key)` shortcut. A `COMPLETED` SQLite
row skips the provider, and an empty remaining upload list returns success before
root checks, remote stat or immutable upload. Treating that result as a new native
receipt could authorize `UploadedPack` and release the only local copy even when
the remote pack does not exist. The final publication check is too late to make
that release safe.

The Unix v4 path directly calls the additive immutable provider API. It uses
observed bulk uploads only for providers that advertise parallel groups, without
SQLite or the known-inventory size-only shortcut. Source `ready_group_len`
limits actual ready groups (at most eight members and 64 MiB combined for
multi-pack groups); it never waits to fill a group. The live and recovery paths
use the same window. Each callback must match an exact submitted key, the
verified snapshot and frozen plan. Final metadata is checked against all keys
and sizes; a successful provider that omits callbacks uses that final metadata.
The owner consumes member notices, writes the native receipt, crosses the
journal and release barriers, then refunds that member's count and bytes. A
still-running group retains one process slot. Failure preserves unconfirmed
members; a sibling's valid completion is not discarded or repeated merely
because the group subsequently failed. The generic legacy helper was not changed.

Rclone's transport staging may hard-link the submitted file and stat it again
after emitting completion. Group-capable transfers therefore receive separate
native, checksum-sealed ciphertext snapshots, never links to authoritative retry
ciphertext. Their reservation covers the snapshot plus a possible cross-volume
provider copy. A protected part of the working lane leaves room for transport
without borrowing replay cache. Provider snapshot paths and charges stay alive
until the child exits; rolling network credits can therefore refill only when
both the transfer window and the physical snapshot lane admit more work. The
owner retires exact isolated snapshots only after successful group exit or
on authenticated reopen. Group failure leaves them recoverable; an unsealed,
mutated or still-linked snapshot fails closed. No provider staging files are swept.
The authenticated inventory has a new transport-copy kind; older checkpoint
readers cannot resume a checkpoint containing that kind. Older checkpoints
require no rewrite to be read by this code.

Added regression (not run yet):
`retry_unix_forged_sqlite_completion_cannot_authorize_missing_pack`.
It seals a small synthetic pack, forges the exact SQLite completion row while the
remote object is absent, and first demonstrates that the generic DB-enabled
session skips without calling the provider. It then exercises the production
Unix consumer: a rejecting provider must be called, no native upload receipt may
appear, all local references and sealed artifacts must remain owned/unretired.
Finally, allowing the same sealed plan's actual upload must create the remote
pack and native receipt before the local transition/release, despite the stale
SQLite projection. This adds one fixture to the prior 16; the four admission
fixtures below bring the current expected filter count to **21**.

## Implemented new policy and protected replay headroom

`RetryPolicy::new` now uses `disk_bytes = 4 << 30` and
`cache_bytes = 2 * (PACK_MAX + (64 << 10))`; `cache_packs` remains 2. Source
`PACK_TARGET` (512 MiB), `PACK_MAX` (1 GiB), chunking and batching policies are
unchanged. Limits are serialized fields, not defaults substituted at decode:
existing 384 MiB disk / 128 MiB cache jobs retain those exact values, including
single/multiple readers and the earliest missing-field 32 MiB pack-target case.

`files::remote_allocation` checks full ciphertext format bounds and the native
allocation bound (round up to 64 KiB plus 64 KiB overhead) against the frozen
cache and disk limits. Both `ParentPack` and `UploadedPack` go through this check
in the backing authority and before capture changes native tails or acknowledges
a journal reference. Native upload acceptance also checks fit before storing a
new upload receipt, so an incompatible sealed pack cannot release its inputs.

The host protects the **entire cache allowance** as a scheduling lane; it does
not fabricate allocated bytes or add an unrelated second disk ledger. Non-cache
intents and journal growth are admitted against `disk_bytes - cache_bytes`,
which is **2,147,352,576 bytes** under the new policy. That working lane includes
the already reserved native metadata/staging/directory allowance, journal,
payloads and sealed/in-flight ciphertext. `capture_fits_with_seal` and initial
rolling-upload byte admission use this available working space, not the unused
cache space. Payload admission also leaves a maximum journal-frame allocation
of slack. Native intents precede allocation and persist until retirement;
non-cache allocations exceeding their stored bound fail recovery rather than
silently undercounting the lane.

Cache download creation/eviction remains managed by the existing core against
the **same aggregate disk ledger**. Core cache admission is bounded by the
frozen cache allowance, and ordinary upload/capture/journal work cannot consume
that allowance even while the cache is empty. Working usage is computed directly
from native non-cache intents and the native metadata lease; it does not subtract
live cache totals from a concurrently changing ledger and thus avoids races with
core eviction/reservation callbacks. If work cannot fit, it drains admitted
uploads or fails explicitly; it must not borrow replay headroom and deadlock a
prefix request behind the upload it is needed to finish.

Three additional aggregate-only diagnostics expose this policy partition:
`replay_headroom_bytes`, `working_disk_limit_bytes`,
`working_disk_reserved_bytes`. The first is protected capacity, **not** a new
allocated/unwritten lease; actual `reserved_unwritten_bytes` still comes only
from the shared core ledger.

**Parent/service coordination required:** update `retry_control::limits`,
`native_retry_policy` and service/UI approval policy to the new exact values.
`cache_packs = 2`, core memory 256 MiB, reader-ceiling calculation (maximum 10),
network ceiling 16 GiB, checkpoint limit 16 MiB and requested pack target 512 MiB
are unchanged. `supported_retry_policy` must retain explicit recognition of old
384 MiB / 128 MiB documents (single and multi-reader), not just the new values
with one reader. Existing operation approvals and native headers must not be
rewritten or widened. No service, UI or shared-core code was edited here.

New synthetic tests, compiled through code generation but **not run due to disk**:

- `retry_unix_new_cache_policy_preserves_old_frozen_limits_on_decode`
- `retry_unix_exact_max_pack_cache_admission_includes_native_overhead`
- `retry_unix_parent_and_uploaded_cache_fit_precedes_capture_acknowledgement`
- `retry_unix_full_working_lane_leaves_two_max_pack_replay_reservations`

They test exact 1 GiB extents and one-byte-over admission boundaries with small
synthetic index/native records and unwritten ledger reservations. No 1 GiB file
or buffer is allocated. The full-working-lane case leaves capacity for **two**
maximum-pack reservations while rejecting additional payload/journal growth.

## Earlier parent-pack compatibility assessment (superseded proposal)

Earlier frozen defaults (`cache_bytes = 128 MiB`, `disk_bytes = 384 MiB`) do not
cover the source format's legitimate large packs. The shared core caches and
verifies the **entire ciphertext object**, even to replay one selected chunk.
Native cache admission uses:

`A(P) = ceil(P / 65,536) * 65,536 + 65,536` bytes.

| Ciphertext pack size | Required native cache reservation |
| --- | ---: |
| Largest admitted by current 128 MiB cache | **128 MiB - 64 KiB = 134,152,192 bytes** of ciphertext |
| Exactly 512 MiB (`PACK_TARGET`) | **512 MiB + 64 KiB = 536,936,448 bytes** |
| Exactly 1 GiB (`PACK_MAX`) | **1 GiB + 64 KiB = 1,073,807,360 bytes** |

The 384 MiB aggregate disk limit independently cannot hold a 512 MiB ciphertext
object. Compression may make some packs fit, but cannot be assumed. Before the admission changes above,
`parent_references` accepted valid extents up to `PACK_MAX` without a matching
cache-capacity check before acknowledging a `ParentPack` reference. A capture
could therefore acknowledge remote-backed chunks it could not later replay
under its own frozen policy. This is a compatibility/admission gap, not a reason to reduce
source pack sizes or retain plaintext CAS.

Earlier recommendations (the implemented section above supersedes the proposed
cache size and admission details; service coordination remains required):

1. For **new explicitly approved policies**, set the aggregate cache ceiling to
   at least `A(PACK_MAX)` (**1,073,807,360 bytes**). Keeping `cache_packs = 2` is
   valid: it is a count ceiling, not a promise that two maximum packs fit. Core
   LRU eviction can keep one maximum pack or multiple smaller ones within that
   byte ceiling. The 256 MiB core memory envelope need not scale to 1 GiB: cached
   ciphertext is disk-backed and selective decoding is chunk-bounded.
2. Raise the aggregate disk envelope jointly, not the cache limit alone. Its
   exact admission requirement is **cache reservation + authoritative checkpoint/
   staging/directory and journal charges + retained payload allocations + codec
   output reservations + retained/in-flight ciphertext**. A proposed **4 GiB**
   new-job ceiling provides useful headroom, but is not a guarantee for arbitrary
   upload concurrency or inventory. Even 2 GiB can be insufficient for a 1 GiB
   replay cache plus a 512 MiB incompressible plaintext builder, its sealed copy,
   per-chunk allocation rounding and native metadata. Final admission must use
   actual conservative ledger bounds and available disk, not only logical bytes.
3. Protect replay headroom from fresh capture/codec reservations, or coordinate
   safe cache eviction/admission, so a later prefix download cannot be starved by
   already acknowledged local work. Reject a selected remote backing whose
   `A(ciphertext_bytes)` exceeds the frozen cache/disk envelope **before its
   journal capture acknowledgement**. Surface an actionable policy/admission
   failure, not a later unexplained replay failure or live-prefix recapture.
4. Preserve `PACK_TARGET = 512 MiB`, `PACK_MAX = 1 GiB`, existing source chunking,
   grouping and rolling upload policy. Do not cap source packs to 128 MiB to fit
   the adapter. Continue lowering concurrency/working admission only according
   to actual resource limits; changing a frozen retry must never silently
   re-encrypt/repack original sealed objects or widen its budget.
5. Update engine `RetryPolicy::new`, parent `retry_control::limits` /
   `native_retry_policy` and service/UI approval limits together. Freeze the new
   exact limits into each new job/header and retain explicit recognition of old
   approved policy documents. Existing jobs keep their old limits and artifacts;
   any necessary expansion needs an explicitly approved native policy migration,
   not mutation of the old header. Keep the cumulative network ceiling explicit:
   full-pack downloads/restarts of large packs can exhaust 16 GiB much sooner.
6. Add admission boundary tests around the current cache threshold, 512 MiB and
   1 GiB, mixed capture/replay pressure and old-policy reopen. Real large-pack
   integration tests need a parent-assigned roomy disk slot; do not allocate
   them on this nearly-full filesystem.

The earlier SQLite-only fix did not change limits. The later implementation above
now changes **new-policy** disk/cache defaults and protects headroom; it leaves
source batching and shared-core APIs intact.

## Periodic diagnostics and parent/UI key handoff

`detail_json.retry_storage` is emitted every **500 ms** while async recovery,
capture/codec/upload/replay or publication verification remains pending, plus an
initial and final sample. Sampling starts only after authenticated parent/native
checkpoint loading; no authoritative counters are invented during that loading.
Synchronous filesystem/journal barriers can delay a tick; there is no extra
background writer or detached diagnostics task. Existing progress fields are
preserved, `updated_at` is refreshed, and no success/publication state is inferred
from upload or replay completion.

Exact keys for the separately owned UI allowlist:

| Group | Keys |
| --- | --- |
| Version/status | `format`, `policy`, `capture_complete`, `waiting_on`, `resource_waiting`, `elapsed_ms`, `checkpoint_healthy` |
| Frozen limits | `disk_limit_bytes`, `cache_limit_bytes`, `cache_pack_limit`, `remote_limit_bytes`, `core_memory_limit_bytes`, `replay_worker_limit`, `replay_queue_limit`, `pack_target_requested` |
| Durable reservation/disk | `remote_reserved`, `retained_disk_bytes`, `retained_disk_allocated_bytes`, `reserved_unwritten_bytes`, `retained_disk_peak`, `retained_objects`, `retained_payload_objects`, `retained_pack_objects` |
| Cache | `cache_objects`, `cache_reservation_bytes`, `cache_hits` |
| Protected working/cache lanes | `replay_headroom_bytes`, `working_disk_limit_bytes`, `working_disk_reserved_bytes` |
| Capture | `selected_files`, `source_total_bytes`, `completed_files`, `durable_prefix_bytes`, `fresh_source_bytes`, `pending_payload_bytes`, `retained_payload_bytes` |
| Replay/download | `replay_remote_bytes`, `replay_local_bytes`, `downloads`, `download_bytes`, `download_reservations`, `active_downloads` |
| Workers/queue | `active_readers`, `reader_limit`, `peak_readers`, `active_codecs`, `codec_limit`, `queued_messages`, `capture_queue_limit` |
| Upload/scheduler | `inflight_uploads`, `active_upload_bytes`, `upload_limit`, `upload_byte_limit`, `peak_uploads`, `chunks_during_upload`, `pack_target_admitted` |

Semantics and privacy:

- `remote_reserved` is cumulative native-checkpoint state across reopen, **not**
  bytes successfully downloaded. It is null if checkpoint persistence is poisoned
  rather than presenting an ambiguous in-memory increment as durable.
- Disk charged/allocated/unwritten values come directly from the shared core
  ledger. Cache reservation bytes sum retained native inventory bounds, not
  plaintext or logical ciphertext lengths. Retained payload bytes are logical
  bytes of unique owned raw chunks, not filesystem allocation.
- Core replay counters (`downloads` included) are sampled after serviced replay
  requests. During a long transfer, `download_bytes` reports currently observed
  provider stream bytes including failed attempts; it is not verified plaintext,
  HTTP overhead or unobserved provider traffic. `download_reservations` counts
  current-execution initial/restart reservations, including conservative duplicate
  initial callbacks. Those live/core counters reset on reopen; `remote_reserved`
  does not. Cache/object and durable-prefix/file totals reconstruct from native
  inventory/checkpoint. `selected_files`/source totals cover frozen capture jobs.
- `resource_waiting` is true only when actual scheduler admission rejects ready
  uploads (`upload_capacity`), a received payload cannot fit with its seal
  (`retained_disk`), or a needed seal cannot enter the full sealed-plan capacity
  (`pack_capacity`). It means that work is waiting, not that every stage stopped.
- Other `waiting_on` values identify actual active/pending work, not resource
  blockage: `retry_recovery`, `capture`, `remote_replay`, `compression`,
  `provider_completion`, `publication_verification`, `manifest_commit`. It can be
  null while a received message is immediately accepted. There is no guessed
  cache-blocked, disk-full, network-starved or provider-revoked state.
- Only numbers, booleans, fixed enum strings and null are emitted. No source paths,
  filenames, pack IDs, hashes, operation/provider identities, keys, native proofs,
  inventory/checkpoint documents, payload content or provider error strings.

Added tests (all passed in the latest `retry_unix` run):

- `retry_unix_periodic_diagnostics_preserve_limits_reservations_and_privacy`
- `retry_unix_reader_admission_shrinks_without_rewriting_frozen_policy`
- `retry_unix_shared_held_queue_runs_two_readers_with_original_ordinals`
- `retry_unix_multi_reader_dispatch_retries_completed_files_without_sources`

The existing held-upload overlap test now requires a live pre-completion progress
sample before releasing its provider gate. The bridge failure test also covers a
provider omitting initial restart. The latest `retry_unix` run confirmed **16
passed, 0 failed** using the bounded offline command below.

## Authorized executable cleanup and current linker blocker

Inspected without deleting:

`target/diagnostics-ui-validation/debug/build/noland-state-agent/e1a460145a6327cc/out/noland_state_agent-e1a460145a6327cc`

The user explicitly authorized removing only this identified task-created test
executable if needed for relinking. Its inode **6431766**, regular-file type,
one hard link and logical size **87,393,176 bytes** were rechecked before removal.
Only that executable was deleted; the project file tool could not address the
ignored target directory, so a literal-path guarded unlink was used instead.
Free space rose from **108 MiB to 190 MiB**. Compilation then generated roughly
116 MiB of task-specific objects; the linker failed with **`LLVM ERROR: IO failure
on output stream: No space left on device`** and no executable remained. A second
attempt without short-message formatting confirmed the exact error. Free space
was **74 MiB** afterward. There were no reported Rust type errors, but linking
and tests did not complete. No shared/older outputs or broad target directories
were deleted. Parent needs to provide more space (about 100 MiB additional is a
safer margin) or authorize specific additional cleanup before rerunning.
Free disk at this follow-up's initial inspection was **85 MiB**, down from the
prior 271 MiB. A later read-only measurement showed **216 MiB** available; this
agent deleted nothing. Do not infer ownership of the intervening disk changes.

## Previously completed validation and native integration review

Production `backup.rs` now invokes the service agent's existing
`native_capture::bind_pending_capture(&StateAgent, Uuid, &mut BundleManifest)`
immediately after `capture.freeze_retry_storage()?`, inside the Unix native-host
branch and before `PreparedBackup` takes the manifest. Its error propagates;
existing runtime-scope verification and publication barriers remain unchanged.
The call compiles in the final run; these isolated engine tests do not themselves
exercise native service approval of `run_backup_inner`.

Read-only policy review of `quicksave-noland/src/retry_control.rs` confirmed:

- `native_retry_policy()` uses `reader_ceiling_limits()`, matching engine
  `RetryPolicy::for_readers(MAX_READERS)` and all base limits/512 MiB pack target.
- Both ceiling calculations start from the held-queue limit and shrink against
  the same 256 MiB core envelope: current maximum is **10 workers / 10 queued
  requests**. Actual jobs freeze the smaller admitted/job-count ceiling.
- `DeviceRetryAuthority::authorize_inner` accepts worker/request counts no larger
  than the original approval and requires equality for the other limits.
- New-job capture-policy digest tuples also match. The service's fixed current
  digest uses the 512 MiB target; service-side acceptance of the earliest v4
  missing-field/32 MiB target is not demonstrated by this review. Engine decoding
  still preserves that older target. Parent owns any needed service migration.

The final run fixed two focused issues: JSON macro recursion in the large
periodic snapshot (split into two objects using existing `extend_details`, with
all fields preserved), and a diagnostics test fixture using legacy/non-native
jobs (freeze direct native jobs as in the production v4 contract). Final result:
**16 passed, 0 failed, 341 filtered out**. Compile **39.99s**, tests **9.27s**.
Offline/locked, jobs 1, debug 0, incremental 0, test threads 1, timeout 180s,
reusing `target/diagnostics-ui-validation`. No additional scheduler redesign or
parallel-codec change was made. No build output was deleted.

## Synthetic tests and validation handoff

### Latest Linux grouped/recovery validation

- `retry_unix`: **26 passed**, 0 failed, 344 filtered; 39.90s build/link,
  14.02s tests. Used the absolute offline/locked Cargo toolchain and target below,
  jobs 1, test debug 0, incremental 0, test threads 1, timeout 180s.
- `native_boundaries::tests`: **3 passed**, 0 failed, 367 filtered, 1.62s,
  using the same test executable without rebuilding.
- `capture_pipeline --skip capture_pipeline::streaming::retry --test-threads=1`:
  **20 passed, 29 failed** in 15.66s on that binary. The run encountered the
  67,108,864-byte write-safety reserve in legacy fixtures as available space fell;
  the legacy filter is not accepted by this run. The failed synthetic fixtures
  were left untouched by the validation pass and removed separately below.

Before building, exactly six authorized, fingerprint-verified build outputs
from the prior service/bridge runs were removed (158,273,536 allocated bytes).
Available space rose from 135,581,696 to 293,855,232 bytes. After the tests,
only this run's test executable was removed:
`target/diagnostics-ui-validation/debug/build/noland-state-agent/8b9ca8ef6416e653/out/noland_state_agent-8b9ca8ef6416e653`.
Before unlink it was reverified as a single-link regular file on device 64512,
inode 6431771, logical size 89,042,680 bytes, modified
`2026-12-07 19:12:49.104905954 +0000`, SHA-256
`473b74ca172f8879b69226b590fb97d6f765c89635895e93f5e771bb46f3c920`.
Available space after unlink was 103,882,752 bytes. No source fixes or other
artifact deletions were needed or made in the validation pass.

### Legacy fixture cleanup and failure audit

A separate authorized cleanup removed just the immediately preceding legacy
run's 29 `partial-capture-<UUID>` fixture roots. Each exact pathname/inode was
matched to the run's single-threaded creation window; all matched device/owner,
`AgentConfig::isolated`'s `home` / `run` / `state` layout, the `Partial Capture`
fixture app in the fixture-local database, and no symlinks, foreign entries or
external hard links. The files accounted for 187,940,864 allocated bytes. Free
space was 103,821,312 bytes before cleanup and 292,618,240 immediately after.
No Cargo invocation or unrelated cleanup was done.

The retained command output proves **14 disk-reserve failures, 0 confirmed other
failures, and 15 without a retained panic body**. The final failure-name list
was retained, but the first 15 diagnostic bodies were not. This is not an exact
classification of the unretained failures. For the confirmed group, each error
was `Storage("insufficient storage … required plus 67108864 safety margin")` at
the initial prepared fixture write (`capture_pipeline.rs:852`):

- `ready_groups_refill_on_member_receipts_and_cancel_retry_keeps_frozen_ciphertext`
- `retained_compressed_pack_can_resume_below_its_original_plaintext_reservation`
- `admission_bounds_do_not_restat_legacy_sources_but_missing_inputs_still_fail_before_seal`
- `cancellation_joins_an_unpublished_tiny_batch_and_retry_recaptures_only_unreceipted_work`
- `empty_range_writes_one_authenticated_completion_without_a_second_cas_barrier`
- `exact_segment_eof_receipt_keeps_its_prior_cas_barrier_and_large_file_prefix`
- `short_range_reader_finishes_tiny_files_while_leading_large_ranges_are_held`
- `tiny_batch_rejects_a_source_replaced_after_read_before_any_completion_is_published`
- `tiny_range_batches_durable_turns_and_replays_without_reopening_completed_sources`
- `two_codecs_seal_and_upload_out_of_order_then_restore_exact_files_and_chunks`
- `upload_futures_continue_while_the_next_plan_is_not_yet_durable`
- `upload_starts_before_multi_gigabyte_eof_and_changed_partial_revision_is_rejected`
- `changed_uncaptured_sources_fail_closed_and_corrupt_batch_cannot_be_recaptured`
- `interrupted_partial_capture_overlaps_upload_and_resumes_without_recapturing_saved_files`

Failed tests whose exact panic body was not retained:

- `automatic_streaming_pools_use_admission_with_enough_actual_jobs`
- `cancellation_at_durable_handoff_replays_prefix_and_joins_every_writer`
- `cancellation_joins_the_pending_plan_writer_without_publishing_or_consuming_its_plan`
- `corrupt_frozen_plan_sealed_receipt_or_ciphertext_fails_before_remote_effects`
- `frozen_sealed_pack_one_byte_over_budget_is_retained_and_exact_boundary_keeps_identity`
- `frozen_sealed_tail_fills_spare_slots_without_waiting_for_the_first_upload`
- `frozen_unsealed_plan_one_byte_over_budget_is_retained_and_exact_boundary_can_resume`
- `incompressible_codec_progresses_while_all_upload_slots_are_held_at_exact_budget`
- `independent_slots_resume_frozen_ciphertext_and_restore_exact_files`
- `native_completed_capture_retry_counts_no_fresh_reads`
- `native_direct_bounded_reader_preserves_empty_and_small_file_representation`
- `native_direct_capture_rejects_growth_during_the_chunk_callback`
- `native_direct_large_capture_matches_fastcdc_without_a_snapshot_copy`
- `native_direct_repeated_growth_is_rejected_before_cas_or_inherited_reuse`
- `native_parallel_stream_bundles_deduplicates_and_checks_reused_pack_bounds`

Passed fixtures for the grouped/recovery change:

- `retry_unix_recovery_refills_group_window_before_held_peers_exit` reopens
  five sealed packs and an unplanned chunk, fills the provider window, and
  requires a refill and codec progress while two backend groups remain held.
- `retry_unix_failed_group_keeps_unconfirmed_plan_and_retries_exact_ciphertext`
  injects a failure after one member callback, checks exact receipt and release
  ordering, reopens, and retries only the unchanged unconfirmed ciphertext.
- `retry_unix_fresh_small_save_builder_is_separate_without_new_file_ids` checks
  both lanes and duplicate references under unchanged frozen file/ordinal IDs.

Earlier multi-codec additions:

- `retry_unix_parallel_codecs_backpressure_and_out_of_order_exact_release` gates
  two actual codec threads while capture advances; the third waits on the exact
  aggregate byte bound even though a codec slot is free. Releasing codec B first
  proves B's immutable upload/receipt and its late duplicate's journal transition
  while A's native inputs remain local. The fixture then drains all four plans.
- `retry_unix_cancelling_two_held_codecs_joins_and_retains_inputs` drops the actual
  consumer with both codec threads and a capture acknowledgement held. Both
  threads must exit on stop; no provider may be called and local data and both
  charged native intents remain. Reopen must reject the unresolved intents.

Earlier test names (filter `retry_unix`):

- `retry_unix_local_upload_durable_transition_restart_and_verified_remote_replay`
- `retry_unix_authenticated_parent_retains_zero_plaintext_and_rejects_wrong_entry`
- `retry_unix_real_capture_dispatch_completed_receipts_do_not_reopen_sources`
- `retry_unix_native_tip_failure_keeps_owned_payload_and_poisoned_journal`
- `retry_unix_held_handles_reject_hardlinks_symlinks_and_root_replacement`
- `retry_unix_remote_prefix_reconstructs_fastcdc_and_reads_only_live_suffix`
- `retry_unix_aggregate_disk_admission_rejects_payload_before_creation`
- `retry_unix_version_dispatch_does_not_upgrade_legacy_or_accept_unknown_formats`
- `retry_unix_capture_advances_and_refills_while_first_upload_is_held`
- `retry_unix_dropping_operation_joins_workers_and_retains_held_upload_inputs`
- `retry_unix_source_pack_target_is_frozen_without_reinterpreting_initial_v4`
- `retry_unix_bridge_rejects_underreported_extent_and_failure_after_finish`

These use isolated temporary source roots, actual held native files and fsync
barriers, authenticated synthetic native checkpoint generations, real pack
encoding and a filesystem-backed provider. The dispatch fixture also calls the
existing `finish_prepared_backup` path, reads committed manifest/index metadata,
and decrypts downloaded pack records to compare reconstructed hashes. Its agent
uses the isolated non-service fixture: this is engine-level source-to-commit-to-
download coverage, **not** native service approval or platform acceptance.

**Previously validated baseline (before the diagnostics/reader changes):**
Validation performed on Linux with the provided absolute toolchain, offline,
locked, jobs 1, test debug info 0, incremental 0, sequential test fixtures, and
180-second command timeouts. The final retry compilation took 44.45 seconds;
**12 passed, 0 failed** in 8.29 seconds. Remote parent/restart/prefix fixtures now
use the same decoder/transfer bridge as production, not a test-only core loop.
The held-upload fixture proves capture of a later file and completion/refill of
another upload while the first upload remains held (peak uploads exactly two).
This is a scheduling proof, not a throughput benchmark.

Executed from `Documents/QuickSave`:

```sh
env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo test --manifest-path shared-storage/Cargo.toml --offline --locked -p noland-state-agent --lib retry_unix --jobs 1 --message-format short -- --test-threads=1
```

The same command/environment with these filter replacements also passed:

- `capture_pipeline::automatic_ceilings`: **6 passed**, including current host
  shrink and frozen V2/V3 worker-count compatibility (0.34 seconds).
- `tiny_range_batches_durable_turns_and_replays_without_reopening_completed_sources`:
  **1 passed**, existing legacy streaming durable replay/restore coverage
  (1.69 seconds on final rerun).

Compiler/test errors found and fixed during this implementation:

- Eight non-Send future errors at operation-manager task boundaries: keep core
  verification on the joined decoder executor; no unsafe Send assertion.
- Missing `install_native_rclone_for_local_tests` test helper: enable the existing
  storage `native-test-runtime` feature only for dev dependencies.
- Three tests reporting `invalid capture slice bounds`: new operation payloads
  are raw whole files, not framed CAS slices; pack using exact whole-object
  `ChunkSource::File` inputs.
- New synthetic provider initially reversed `put_small_versioned` arguments;
  corrected to the actual `(bytes, key)` API.

No compiler errors or test failures remain in these bounded runs. Existing
workspace metadata, state-db deprecated `fetch_update`, rclone assignment,
restore dead-code and native-capture unused-import warnings remain unrelated.
New modules were formatted with supplied `rustfmt`; scoped `git diff --check`
was also run. Full V2/V3/native/service suites were not run in the tight disk
budget. Parent must coordinate further build-slot use and run service fixtures
after installing its native retry authority.

## Remaining acceptance gaps / limitations


- Native-authority installation and ordinary restart are exercised in separate
  service fixtures; this report's engine tests alone do not establish service
  or live-provider acceptance.
- The core cache-service executor is still single-lane, and pre-replay drain is
  still a phase barrier before replay readers begin. Recovered unplanned inputs
  use a bounded recovery builder rather than reconstructing a lost small-save
  lane. Snapshot creation and receipt acceptance perform synchronous native I/O;
  a live group keeps its snapshot allocations through child exit, so real disk
  pressure can constrain refill independently of free network credits. Full
  optimized-storage throughput and real provider acceptance remain unmeasured.
- Parent packs exceeding the frozen cache/disk limits fail exact replay rather
  than silently copying plaintext, raising limits or changing the operation.
- Authenticated append and release intents now recover the exact complete next
  frame or a qualified unlink before retirement. Unknown artifacts, unidentified
  unsealed objects, torn writes and ambiguous device CAS still fail closed; there
  is no automatic salvage/truncation or recovery UI.
- Per-frame checkpoint persistence and bounded full-parent indexing need measured
  scale/latency evidence. The metadata/reference ceilings can block very large
  operations; they are explicit fail-closed limits, not unlimited scalability.
- Periodic v4 diagnostics and their new tests pass; the separately owned UI
  allowlist integration is not validated here. Complete crash fault-matrix,
  source-mutation/cancellation stress, new-version source-to-service-commit-to-
  restore fixtures and provider permission/revocation coverage remain acceptance
  work. No timing/speed/disk benchmark claims are made.
- Linux code-path review/fixtures are not macOS/APFS runtime, power-loss, signing,
  packaging or filesystem-permission acceptance. No Windows acceptance is claimed.
