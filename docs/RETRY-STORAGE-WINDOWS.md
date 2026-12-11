<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Windows retry-storage V4/V5 — implementation and acceptance state

## Status / scope

**Production dispatch is wired. The final offline Windows GNU `cargo check --tests`
passed for `quicksave-noland`, `quicksave-service`, and `quicksave-control`.
The engine test target covers all 21 Windows retry-storage fixtures (17 adapter,
two replay bridge, two production pipeline). No Windows tests were linked or run.**
New Windows upload headers select
`retry_storage_v5`. Already-frozen `retry_storage_v4` retains its original limits,
policy digest and one-reader/one-codec/one-wave profile. V5 explicitly freezes the
parallel profile rather than changing V4 admission in place.
Existing `legacy_fixed_v1`, `byte_bounded_v2`, `direct_v3`
(including frozen `max_files`) and missing-layout legacy headers continue through
the original pipeline. There is no migration, fallback, or in-place reinterpretation.
The shared journal format remains `quicksave-retry-storage-v1`, independent of the
Windows layout discriminator.

Changed implementation is confined to:

- `crates/quicksave-noland/src/windows/pipeline.rs`: new-layout production dispatch,
  quota-admitted prepared receipt, parent checks at manifest/catalog publication;
- `windows/retry_storage.rs`: capture, original-prefix replay, immutable pack plans,
  upload receipts, transitions, source checks and publication guard;
- `windows/retry_pipeline.rs`: bounded held-source readers, codec pool, rolling
  upload scheduling, durable finalizers, backpressure and cancellation ownership;
- `windows/retry_bridge.rs`: joined local replay executor and bounded acknowledged
  transport, adapted from the active Unix retry bridge without editing it;
- `windows/retry_native.rs`: native inventory/tip, journal frame I/O, exact ownership,
  Windows allocated-byte observation, local replay and encrypted cache;
- `windows/retry_storage_tests.rs`: synthetic adapter fixtures described below;
- `windows/retry_completion_tests.rs` and `windows/completion_tests.rs`: reuse the
  isolated Tracker/WorkspaceStore/MemoryVault setup for production-pipeline tests;
  `windows/provider.rs`, `windows/pipeline.rs`, `windows/retry_storage.rs` and
  `windows/restore.rs` expose internal test seams while production still uses the
  same checked Rclone transport and frozen plan/receipt formats.

Existing dirty Windows work was retained. No core, Unix, UI, provenance, No Land or
upstream files were edited. The initial crosscheck exposed a `Send` integration
mismatch; the Windows joined executor resolves it without changing the core's
intentional `!Send` API. The earlier request for a core API extension is withdrawn.

Read-only oracle HEAD was verified as
`6054cdf4d6223488f19a9a07ad10557b0b102b9f` in `Documents/no_land`:

- `state-agent/crates/noland-state-agent/src/docker_upload/filesystem.rs:461–525`:
  hash opened source; omit retained payload for authenticated remote/current chunks;
- `state-agent/crates/noland-state-agent/src/docker_upload.rs:749–778,805–843`:
  complete record extent checks and parent-selection/deletion revalidation;
- `state-agent/crates/noland-state-agent/src/docker_upload.rs:1242–1270` and
  `state-agent/crates/noland-state-agent/src/restore.rs:319–338`: manifest/index
  commit before catalog publication; actual restore passes the authenticated pack
  index into `restore_pipelined`. These were read-only references, not invoked.

This is new native protocol code, reusing the active fork's FastCDC/BLAKE3 reader,
zstd/encrypted NLPK writer, immutable upload session and shared retry verifier.
There is no Docker lifecycle, cloud deletion, credential acquisition, network test,
live application data or account access in this work.

## Actual integration

`upload_exact` calls the V4/V5 retry capture and receives the same manifest-file/index/packed-byte
result used by the existing manifest builder. The original full-scope/root-layout
materialization, `validate_prepared`, retired-pack check, referenced-pack bounds,
`capture::accept`, manifest COMMITTED publication, catalog confirmation,
`completion::record_committed` and terminal progress remain in place.

The frozen retry header binds the serialized original `FrozenPlan` (operation,
instance, source/root identities, file order, selected scope and original proofs),
provider/storage/key, parent manifest commit and manifest/index digests, source
chunk/pack policy, explicit remote-prefix policy and limits. Revision is zero: the
existing Windows protocol represents a newly frozen revision with a new operation
UUID, not a mutable revision counter. File journal IDs are domain-separated hashes
of the operation UUID and original file ordinal. Native inventory also binds the
operation directory's volume/full file ID. Parent selection cannot silently redirect
references; own already-published bundle/commit is recognized for idempotent completion.

Fresh chunks choose:

1. `ParentPack` only after exact hash/length/full-entry lookup in the authenticated
   frozen index and bounded pack availability observation. **No plaintext CAS write.**
2. A previously captured current journal reference for deduplication, including
   operation-uploaded backing. The current reference is consulted, rather than
   retaining a stale local slice after release.
3. Otherwise an exclusively created, private operation-local file, charged before
   writing, synced/sealed and native-identity bound before `Journal::capture`.

The native reader reconstructs an incomplete file from the core's lazy ordered
`ReplayWorker::reader`, followed by a held-source suffix seek. Every reconstructed
chunk's ordinal, offset, length and hash is compared with the original journal.
The live source retains before/after native payload/stamp checks; changed source
identity/length/stamp blocks the old plan. Hash-qualified plans still require their
original complete hash. Completed same-operation file receipts compare with the
frozen source proof and journal chunk sequence and perform zero source payload reads.

Small files share a pending pack wave (up to 1,024 completed-file receipts), rather
than uploading a pack for every small file. Pack construction calls the native
`pack_chunk_files` default: **512 MiB `PACK_TARGET` / 1 GiB `PACK_MAX`**. The shared
scheduler's adaptive admission target does not change the native pack target.
Local sources are read by the active fork's native verified chunk reader. Pack
plans retain exact UUIDs, entries, ciphertext checksums, native identities and
original `(file, ordinal)` membership.

V5 uses the existing shared `HeldProducer`/`CaptureQueue`, two reusable FastCDC
reader workspaces, two native `CodecPool` workers and the shared
`enqueue_ready_group`/`RollingUploadWindow` upload scheduler. Three wave credits
bound the combined capturing, queued, sealing, uploading and acknowledging waves.
A reader hands off pinned references and can capture the next wave while codecs
seal and the authorized provider task uploads earlier ciphertext. Credits return
only after durable upload acknowledgement (or a duplicate-only wave is discarded).
Provider slots/bytes remain bounded by normalized provider tuning and shared
scheduler admission. No per-file synchronous upload wait remains in V5.

Chunk lookup/capture and alias promotion share the journal-owner lock: a later
reader cannot resurrect already-released local backing. Codec-stage admission
assigns one upload owner per unique hash; acknowledgement promotes **all current
local aliases**, including aliases captured during that upload. Selection and
whole-wave promotion wait for journal ownership on codec workers, not the provider
polling task. File receipts are published only after every original reference is
remotely backed; returned files are sorted by the frozen ordinal, not completion
order. Transient journal-lock contention defers checkpoints rather than being
misreported as corrupt completed-file backing. Each durable upload receipt is
validated/digested once and indexed by exact chunk entry plus ciphertext identity;
authority checks and alias promotion do not reserialize/scan an entire pack plan
for each chunk. No persistent wire fields change for this in-memory index.

### Transfer / release ordering

1. Reserve and seal ciphertext; publish the authenticated immutable pack plan.
2. Pin ciphertext via `ReOpenFile` derived from an already confined native handle,
   denying writes/deletion during verification, upload and receipt publication.
3. Complete the existing immutable upload session. V4/V5 deliberately do **not**
   accept a plaintext SQLite completion bit as backing authority: it uses the
   session without its SQLite skip shortcut. Its own authenticated receipt skips
   already acknowledged uploads after restart.
4. Publish/sync the native authenticated upload receipt, covering the full plan and
   ciphertext identity. Only then populate upload backing authority.
5. Append each core `LocalSlice -> UploadedPack` generation and durably advance the
   separately authenticated native tip.
6. Drop old replay tokens. Obtain a core release permit only when no current local
   references or replay pins remain. Persist release intent, verify exact native
   ownership, remove only that object, close allocation-holding handles and finish
   the volume barrier before freeing its budget charge.
7. Release exact ciphertext files only after all plan transitions are durable and
   the immutable transfer has returned. Empty owned pack directories remain and
   are conservatively charged as metadata; there is no recursive sweep.

A provider success, listing, stat, queued pack or file-completion receipt alone is
never treated as a committed application backup.

## Native persistence, admission and crash behavior

Receipt access uses `ReceiptDirectory`/`SafeRoot`. The supplemental mutation adapters
are the existing audited `noland_cas::native::PrivateRoot` and platform
`PrivateDirectory`: both operate under native no-follow directory handles. No
production `std::fs::open/write/remove` pathname fallback was introduced. Inventory
names must equal the operation artifact kind plus its UUID; pack paths must equal
the exact operation/plan/pack UUID path. Windows allocation observations use
`GetFileInformationByHandleEx(FileStandardInfo)` on held handles and reject linked
or deleting files. Resident NTFS files may legitimately have zero data allocation;
existence is tracked separately, and reservations/metadata floors still charge them.

`retry-frame-<generation>` files form one logical append-only core frame stream.
Each frame is bounded and written no-replace with file and native directory barriers.
`retry-native-tip.enc` is an encrypted, device-authenticated anchor containing the
exact journal tip, byte count, per-file tails, native artifact inventory and persistent
remote-attempt reservation counter. It is replaced using compare-before-replace
native configuration handles under `retry-native.lock`. The journal key comes from
a domain-separated operation-native authority invocation, not the repository master.
Before a frame name is published, the anchor also commits its exact generation,
length, BLAKE3 digest and optional file tail as an append intent. This adds one
native anchor replacement per frame, with no quota or pack-target increase. The
optional in-flight field is absent in settled anchors; the approval, frozen layouts,
core frame format, and remote wire format do not change. Older binaries must not
be used to recover an in-flight append created by this implementation.

The header-only phase reserves its metadata envelope before writing and refuses
unknown pre-header artifacts. At its handoff, startup reconstructs the same
operation's complete live charges before admitting payload/cache/pack work. It
scans the bounded operation inventory, recharges reservations and actual data
allocations, authenticates the
external tip, streams the frames through `recover_from_reader`, and checks every
anchored tail against recovered references. An interrupted intent with a natively
absent frame resumes the previous authenticated tip (or creates the initial frame).
A present candidate is recoverable **only** if the committed intent matches its
exact bytes, the complete core chain and native tails validate, and the native
barrier and tip replacement succeed. Unknown artifacts, unaccounted extra frames,
missing committed frames, changed candidates and wrong native owner/key/binding
fail closed. Nothing is truncated or deleted to make the journal validate.

Static rollback audit: with the latest authenticated anchor intact, the only
eligible candidate is its next generation. The intended digest is over the exact
encrypted frame, whose authenticated `previous` digest links to the previously
anchored frame; the core verifies every predecessor, generation, binding and event.
Windows also checks the exact combined byte count and all file tails. A capture
intent must extend its old anchored tail by exactly one reference at the old byte
offset; an uploaded-backing transition does not extend any file tail. A capture
rejected before append clears its staged tail so a later transition cannot inherit
it. After checking the chain and tails, recovery repeats the volume barrier and
candidate digest check before replacing the anchor. A missing candidate can discard
only an uncommitted intent, never an anchored frame. This does not detect a coherent
rollback of the authenticated anchor together with its matching on-disk state;
there is no external monotonic counter or physical power-loss proof.

An unsealed reservation with a natively proven absent name is retired without
issuing a delete. Extant unsealed objects and sealed-but-unreferenced payloads
remain charged and are not promoted or swept. Interrupted packing without a
durable plan can be retried from original journal backing; its extant unclaimed
ciphertext remains charged. Recovery reestablishes the native volume barrier
before using an authenticated existing receipt, covering rename success with an
ambiguous durability result. Release intent is published only after exact target
validation; an already absent target requires durable intent and a fresh volume
barrier before its charge can be released. Cache objects are released only under
exact saved native identity and release intent.

Frozen ceilings (V4 remains compatible; V5 is explicit):

| Resource | Ceiling / policy |
| --- | --- |
| Aggregate retained disk | V4: 4 GiB; V5: 8 GiB. One shared core ledger during capture/replay; whole inventory reconstructed for prepared-receipt staging |
| Metadata + tip/staging reserve | 128 MiB, with additional conservative admission below that ceiling; frames/file receipts may exhaust this before the reference ceiling |
| Core + host memory admission | V4: 512 MiB; V5: 768 MiB. Core computed bound plus `(readers + codecs) × (BACKUP_MEMORY_PER_WORKER + held-producer overhead) + 128 MiB + 2 MiB executor stack + 128 KiB bridge frames`; available Windows memory must cover the aggregate |
| Source/parent index and journal references | 32,768; canonical bound documents limited to 32 MiB |
| Native artifact identities | 8,192 inventory entries, including retired IDs; journal has its separate reserved ID |
| Encrypted replay cache | Two packs, up to twice source `PACK_MAX` plus native allocation overhead; shared aggregate disk ceiling still applies |
| Readers / replay workers / outstanding requests | V4: one / one / one; V5: two / two / two |
| Codecs / live wave credits | V4: one / one; V5: two / three; credits include queued/active codec and upload ownership |
| Remote replay | 128 GiB conservative full-attempt reservations, persisted before transfer/restart; no silent reset on process restart |

Allocation/reservation exhaustion is an explicit error; no unbounded queue or hidden
quota increase. Ciphertext replay is streamed to the core's shared bounded cache,
then verified by the core decoder (complete object extent, supplied ciphertext hash,
authenticated full entry, AEAD, bounded decompression, plaintext length/BLAKE3).
The provider-owning service future stays pinned across upload/progress events.
On exit the coordinator is closed and queued wave pins dropped before the
producer is joined; cache release happens after that join. A native drive guard
also closes replay replies/queues before joining on async-future cancellation.
Only the reader leader retains a strong capture sender, preventing coordinator
ownership from keeping EOF open. Reader panics signal stop before scoped joins.

### Joined replay executor / borrowed provider bridge

`retry_bridge.rs` adapts the active Unix implementation at
`shared-storage/crates/noland-state-agent/src/backup/capture_pipeline/streaming/retry/bridge.rs`.
A single joined thread with an explicitly charged 2 MiB stack owns a current-thread
Tokio executor, `ReplayCache`, native local replay and cache factory. Its `!Send`
service future never leaves that executor. The original authorized provider stays
borrowed by the main operation task, alongside rolling uploads; no new session,
credential access, unsafe Send assertion or copied verifier is introduced.

Request and frame channels each have capacity one. Ciphertext is split into at
most 64 KiB frames; each restart/write/finish waits for the decoder's acknowledgement.
A final distinct `Done` result carries actual provider completion: a successful
consumer `finish()` does not hide a later provider error. The main bridge service
future remains pinned across the upload coordinator's existing selects/progress.
Its authenticated pack-extent lookup uses the live durable authority, including
packs acknowledged while capture is in flight.

The initial full download attempt is persistently reserved **before invoking the
provider's download**, even when that provider omits `restart()`. Every explicit
restart is additionally and conservatively charged, including an eager initial
restart callback, matching the Unix/core attempt accounting policy.

Shutdown closes capture admission/queued wave pins, signals and joins the decoder
(which cancels its in-flight reply and closes queued core requests), then joins
readers. The decoder returns the cache owner; exact cache release occurs only
after reader pins are gone. Async-future Drop also closes/joins both worker owners;
interrupted cache artifacts remain charged for exact recovery rather than being
implicitly deleted.

Recovery indexes every authenticated durable upload receipt before replaying any
plan transitions, so an already-remote alias can refer to another plan regardless
of UUID inventory ordering. The sealed-plan drain admits bounded batches: one
plan for V4, up to three for V5, with exact pinned ciphertext and the same rolling
provider slot and byte admission as fresh uploads. The joined finalizer advances
native receipts/transitions in inventory order, while other admitted transfers can
progress. Existing durable receipts skip transfer. All recovery batches and owned
releases drain before any fresh capture allocation; no readers compete for those
credits. Cancelling the drain drops transfer futures before releasing their pins
and joins any running native finalizer.

Progress records `local_capture` logical fresh-source/retained/inherited/completed
receipt bytes and `retry_storage` remote/local replay bytes, downloads/cache hits,
charged/peak/reserved disk and persistent conservative remote reservations.
The bounded capture coordinator now reports at admission, approximately every
500 ms while active (including stalled uploads), and at drain; it does not write
progress once per small-file receipt. `retry_storage.fresh_source_bytes` uses the
actual source-read counter. Replay counters are sampled after each completed
`serve_once` call, not fabricated as live per-byte download measurements. Inventory
contention skips that retry snapshot rather than blocking provider polling behind
a native durability barrier. A final snapshot follows cache release.

`retry_storage.limits` is the **exact serialized frozen `rs::Limits`** object:
`disk_bytes`, `memory_bytes`, `cache_bytes`, `cache_packs`, `workers`,
`queued_requests`, `max_references`, `max_artifacts`, `remote_bytes`. It is emitted
before recovered-plan draining and in periodic/final capture snapshots. These are
ceilings, not current usage. Existing diagnostic keys and format/policy literals
are unchanged. Parent coordination: the current parent-owned `operation_control.rs`
now allowlists these exact nested limit fields and rejects unknown/private fields;
this Windows task did not edit it. Broader service/UI presentation remains
parent-owned. No UI inference of omitted limits is authorized.

These counters are not physical-device throughput measurements. Remote recovery
is not network-free. The sealed-plan drain reports the same retry-storage snapshot
periodically while awaiting uploads/finalization and again at drain completion.

## Tests and validation actually performed

The original thirteen Windows synthetic tests cover the following (none executed):

- explicit V4/V5 layout dispatch, missing-layout legacy default, unknown-version
  rejection, legacy ranges, unchanged V4 frozen limits/policy, aggregate memory
  bounds, source `PACK_TARGET` and operation/file ID separation;
- production `overlap::drive` path under **both V4 and V5**: shared-file
  deduplication, coalesced pack, durable uploaded transitions, exact local release,
  native restart and zero-source-read completed receipts;
- delayed synthetic immutable provider: three tiny native waves captured while
  upload is blocked, fourth-credit backpressure, no premature uploaded authority,
  then durable transitions and exact release through the production coordinator;
- two gated codec jobs both enter before either completes; no serial codec fallback;
- authenticated parent capture with zero plaintext retention, native restart,
  decoder cancellation with an unserved provider request, and verified original
  remote-prefix replay through the joined bridge;
- transport frames bounded to 64 KiB, per-frame acknowledgement backpressure and
  dropped-ack cancellation;
- successful consumer finish followed by provider failure must still fail;
- initial attempt reservation observed before a provider that omits restart,
  additional eager-restart charging, and reservation persistence after native reopen;
- wrong native journal key and extra-frame crash-tail rejection;
- unacknowledged upload and changed full index-entry rejection;
- aggregate disk reservation refusal before creation, persistent remote ceilings,
  exact frozen-limit/usage progress snapshots and nonblocking inventory contention;
- changed source rejection before journaling content under the old frozen plan.

Fixtures use generated private native directories, injected device authority and
`LocalStorage` (including a deliberately delayed wrapper), not live
vaults/providers/accounts. The scheduling fixture injects four tiny wave boundaries
into the real native retain/journal/codec/upload/finalizer path; it does not shrink
production pack targets or claim a 512 MiB throughput benchmark. They require actual Windows
NTFS/ReFS/private-ACL/volume-flush semantics, like existing Windows fixtures.
These earlier fixtures do **not** exercise full service/controller source-to-COMMITTED/catalog
completion, all syscall crash points, hardlink/reparse replacement, ENOSPC or
cancellation at every native barrier.

### Additional recovery fault fixtures

Six additional synthetic Windows tests cover:

- Partial native frame staging followed by injected `ERROR_DISK_FULL`, failure
  after final frame publication, directory-barrier failure, and failures on both
  sides of the tip replacement. With a nonempty anchored prefix, restart either
  keeps its exact chunk hash/tail or advances it by one authorized chunk. A
  separate generation-zero fixture covers both outcomes.
- A candidate whose ciphertext byte changed (same wire header and length) fails
  the intent digest check and is retained; the earlier extra-frame and wrong-key
  test still applies.
- Remote immutable completion followed by injected receipt-write ENOSPC, a
  reported failure after receipt publication, an ambiguous transition append, and
  an interrupted post-unlink release barrier. The tests distinguish immutable
  revalidation without a receipt from no provider upload with a durable receipt,
  and check that charge survives the release failure. A rejected capture before
  this transition must not change the anchored file tail.
- A never-created reservation is retired, but an extant unsealed artifact and
  its charge survive restart.
- A gated local provider starts one V4 or three V5 sealed plans, never the next
  batch, before the drain future is cancelled. Restart uses the exact same sealed
  plans, uploads and releases them, without admitting fresh source work.

Injection is at Windows adapter call boundaries; only the partial frame fixture
writes a partial native stage before returning synthetic ENOSPC. These are not
physical disk exhaustion, power loss, or a claim about real-provider cancellation.
The six additional tests are included in the final Windows GNU engine test-target
check below. There is no Windows, macOS, or QEMU runtime here.

Performed in this task: read-only oracle HEAD verification, API/signature/fixture
inspection, absolute-toolchain formatting, and scoped whitespace validation:

```sh
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/rustfmt \
  --edition 2021 --config skip_children=true \
  crates/quicksave-noland/src/windows/pipeline.rs \
  crates/quicksave-noland/src/windows/retry_storage.rs \
  crates/quicksave-noland/src/windows/retry_native.rs \
  crates/quicksave-noland/src/windows/retry_pipeline.rs \
  crates/quicksave-noland/src/windows/retry_bridge.rs \
  crates/quicksave-noland/src/windows/retry_storage_tests.rs
git --no-pager diff --check -- crates/quicksave-noland/src/windows docs/RETRY-STORAGE-WINDOWS.md
```

Formatting and whitespace validation passed. Rustfmt is available at the absolute
path above; the earlier statement that the tools directory was empty was incorrect.
Rustfmt parses syntax but **does not type-check** these Windows modules or tests.
Scoped status preserves staged/dirty Windows work; this task changes existing
`windows/pipeline.rs`, adds five retry implementation/test files and this document.
No new production pathname `std::fs` open/write/remove fallback was introduced;
the new `std::fs::write` remains confined to the synthetic source-mutation test.

### Parent-authorized offline Windows GNU crosscheck

The build slot was subsequently released. At 85 MiB free, compilation was withheld
until the parent/service agent's targeted cleanup increased free space to 258 MiB.
This Windows task performed **no cleanup**. Both checks reused the existing target
cache with one job. The bridge-fix turn began with 216 MiB and finished with about
212 MiB free. No test executable was
run, no fixture data was generated, and no network/Docker/tool installation occurred.

Exact environment and first command (absolute cached toolchain/MinGW paths):

```sh
env CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache \
  RUSTC=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/rustc \
  CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/windows-capture-parity \
  CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 \
  CC_x86_64_pc_windows_gnu=/home/macm/Documents/QuickSave/target/host-validation-tools/mingw/usr/bin/x86_64-w64-mingw32-gcc-win32 \
  AR_x86_64_pc_windows_gnu=/home/macm/Documents/QuickSave/target/host-validation-tools/mingw/usr/bin/x86_64-w64-mingw32-ar \
  PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/mingw/usr/bin:/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin \
  /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check \
  --offline --locked -p quicksave-noland --tests --target x86_64-pc-windows-gnu
```

The initial pre-bridge checks failed with four E0277 errors at the existing
`windows.rs:2214:30` `JoinSet::spawn`: non-Sync replay provider/local replay,
non-Send cache factory, and non-Send provider future. These were integration errors,
not a defect in the core's intentional `!Send` support.

After adapting the joined executor bridge, the engine check passed on the first
fix pass (7.97 s). After adding bridge/reservation/cancellation test coverage, both
commands below passed sequentially under the **same environment above**:

```sh
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked -p quicksave-noland --tests --target x86_64-pc-windows-gnu --message-format short
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked -p quicksave-service --tests --target x86_64-pc-windows-gnu --message-format short
```

The service check completed in 13.46 s and reached `quicksave-service`'s test cfg,
not merely its dependency. **No compiler errors remain in these checks.** Existing
unused/deprecation/private-interface warnings in shared/core/Windows/service code
were reported and were not broadly cleaned up. The core API and its `!Send` tests
remain unchanged. Crosschecking is not executing the native tests.

### Earlier stable-code recheck — 2026-12-07

After the latest shared headroom diagnostics and Unix policy cfg changes, both
commands shown above were rerun separately and sequentially with the same absolute
cached Rust/MinGW environment, `CARGO_BUILD_JOBS=1`, offline/locked mode, and
`target/windows-capture-parity`. Each invocation had a 180-second timeout.

| Final check | Result | Cargo elapsed time |
| --- | --- | --- |
| `quicksave-noland --tests --target x86_64-pc-windows-gnu` | Passed; no compiler errors | 9.56 s |
| `quicksave-service --tests --target x86_64-pc-windows-gnu` | Passed; no compiler errors | 15.13 s |

The engine test target reported five warnings; the service test target reported
24 warnings, with dependency warnings also present. These were not changed.
The separate engine `--tests` check covers its test cfg, which is not checked merely
by compiling service tests. Precheck free space was approximately 292 MiB. No
cleanup, source-code changes, new features, network, Docker, or tool installation
were performed during this final recheck; only this validation record was updated.

### Final recovery regression crosscheck — 2026-12-07

Ran these commands sequentially using the exact cached Rust/MinGW environment
above, reusing `target/windows-capture-parity`, with a 180-second timeout each:

```sh
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked -j 1 -p quicksave-noland --tests --target x86_64-pc-windows-gnu --message-format short
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked -j 1 -p quicksave-service --tests --target x86_64-pc-windows-gnu --message-format short
```

| Windows GNU check | Result | Recovery audit run | Final integrated rerun |
| --- | --- | --- | --- |
| `quicksave-noland --tests` | Passed; 5 package warnings, no errors | 7.28 s | 0.22 s (cached) |
| `quicksave-service --tests` | Passed; 24 package warnings, no errors | 12.02 s | 8.84 s |

The final integrated rerun used the same commands and timeouts after the Unix,
source, and service work landed in the workspace. Approximately 4.2 GiB was
available before the rerun. No compiler fixes were needed; only this report was
updated. These were type checks, not Windows test linking or execution.

The engine test target includes **19 Windows retry-storage regression fixtures**:
17 in `retry_storage_tests.rs` and two in `retry_bridge.rs`; six were added for
this recovery work. Multiple fault/layout cases in one test do not inflate that
count. The initial checks also passed before the audit fix. Free space after the
earlier recovery audit run was approximately 139 MiB. Neither run cleaned the cache,
linked or executed tests, used the network or Docker, or installed tools.
`rustfmt --check` passed for the recovery changes; scoped whitespace checks passed
for both report updates.

### Production V5 source → verified completion → restore fixtures

`windows/retry_completion_tests.rs` adds two Windows-only fixtures using generated
private directories, a real Tracker and device authority backed by `MemoryVault`,
and isolated `LocalStorage` behind the production `CheckedProvider`. They enter
`pipeline::upload` → `upload_exact` with an original Tracker-frozen native source
plan, not an injected manifest, pack, or receipt. They validate the authenticated
`retry_storage_v5` header, original manifest/bundle/commit and pack index, and exact
catalog revision. Production writes the accepted and post-COMMITTED receipts;
after the local drain/finalize step, `verify_capture_completion` verifies the
original binding. Both fixtures pass the actual committed revision into native
`pipeline::download`, require a fetch of the committed pack during restore, and
compare bytes read from the restored native destination against the original source.

- `production_v5_source_to_verified_commit_and_native_restore`: fresh one-file
  selected capture; one immutable pack transfer; no injected failure.
- `production_v5_reopens_exact_pack_and_prepared_plan_without_saving_newer_source`:
  fail the first pack transfer before the local-provider write; authenticate and
  reopen the same encrypted/device-MAC-bound plan with fresh synthetic access;
  retry the same pack key and byte-identical sealed ciphertext; then fail before
  writing the bundle `COMMITTED` marker. Neither failure may publish a marker,
  catalog revision or completion receipt. After the real preparation is durable,
  mutate and rescan the source, reopen the original plan, and finish without a
  third pack transfer or a different prepared manifest/binding. Historical
  completion verifies the original generation, but Tracker reconciliation must
  leave the newer generation dirty and unconfirmed. Restore must decrypt the old
  bytes, leaving the newer local file untouched.

This is the worker pipeline boundary: the fixture supplies the enqueue journal
setup, retains the real Tracker controller across attempts, and calls the native
completion drain helpers after the injected transport returns. It does not
exercise service/bridge reattachment, a process restart, Rclone/helper startup or
teardown, real repository-claim handling, or the public Windows restore consent
UI. Native restore preview/control are prepared from the actual committed
manifest and a new isolated destination. No old layout, wire format, or frozen
admission policy changed. Validation for this addition is compile-only.

### Integrated V5 and ordinary retry crosscheck before the signer fix — 2026-12-07

Ran both commands sequentially in the parent-authorized slot, with the absolute
cached Rust/MinGW paths, `CARGO_HOME` and `CARGO_PROFILE_DEV_DEBUG=0` shown above,
reusing `target/windows-capture-parity`. Each invocation had a 180-second timeout.

```sh
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked --jobs 1 --target x86_64-pc-windows-gnu --tests -p quicksave-noland --message-format short
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked --jobs 1 --target x86_64-pc-windows-gnu --tests -p quicksave-service --message-format short
```

| Windows GNU test target | Result |
| --- | --- |
| `quicksave-noland` | Passed in 9.35 s; 5 package warnings, no errors. Covers 21 retry-storage fixtures: 17 adapter, 2 replay bridge, 2 production pipeline. |
| `quicksave-service` | Reached `lib test`; exit 101, 3 service warnings and 1 service error. The `quicksave-noland` library dependency compiled with 8 warnings, no errors. |

Exact service blocker:

```text
crates/quicksave-service/src/ordinary_retry.rs:81:37: error[E0599]: no method named `seal_existing` found for struct `WorkspaceOperationSigner` in the current scope: method not found in `WorkspaceOperationSigner`
```

At the time of this check, `crates/quicksave-service/src/native_plans.rs:67`
gated `seal_existing` with `#[cfg(unix)]`, making it unavailable to the Windows
ordinary retry locator.
There were no `windows.rs` compiler errors. No source fixes were made in this
pass. No Windows runtime, test linking/execution, network, Docker, or live data
was used.

### Final integrated engine, service, and control crosscheck — 2026-12-07

After the service signer fix and Activity `completionOnly` changes landed,
reran the two exact commands above and the control command below, sequentially.
All three used the same cached absolute Rust/MinGW environment and
`target/windows-capture-parity`, offline/locked with one job and a 180-second
per-command timeout.

```sh
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked --jobs 1 --target x86_64-pc-windows-gnu --tests -p quicksave-control --message-format short
```

| Windows GNU test target | Result | Cargo elapsed | Package warnings |
| --- | --- | ---: | ---: |
| `quicksave-noland` | Passed (cached) | 0.17 s | 5 |
| `quicksave-service` | Passed; prior `seal_existing` error resolved | 7.23 s | 24 |
| `quicksave-control` | Passed | 29.11 s | 0 |

Relevant coverage: 21 engine retry-storage fixtures (17 adapter, 2 replay bridge,
2 production pipeline); 5 Windows service restart/completion fixtures in
`native/windows_retry_tests.rs` (ignored for ordinary execution because they
require native privileges), plus 1 service Activity `completionOnly` projection
fixture; and 1 control completion-only native confirmation fixture. These are
scoped fixture counts, not crate-wide totals or numbers of tests executed.
There were no compiler errors, including in `windows.rs`. No source fixes were
needed in this pass, and no tests were linked or executed. No runtime host,
network, Docker, or live data was used.

## Remaining acceptance / optimization gaps (do not hide these)

- All 21 engine retry-storage fixtures type-check and remain unexecuted. The
  service and control test targets now also type-check. No core API change is
  needed for this adapter.
- V5 implements bounded reader/codec/upload overlap and sealed-recovery transfer
  overlap; V4 deliberately keeps its single-wave resource profile. Throughput,
  slow-provider behavior and the cost of the append-intent barrier require Windows
  runtime measurements.
- V4/V5 do not use the old cross-operation unchanged-file shortcut. No native
  write/mmap proof spanning operations is available here: an expected hash from
  a frozen tracker plan, matching timestamps/file ID, or an observer epoch cannot
  prove current live bytes unchanged. Fresh files therefore read/hash the held
  source and reuse exact parent chunks; same-operation authenticated completed-file
  receipts still bypass source payload reads. The legacy layouts are unchanged.
- The synthetic fault fixtures, source same-stamp/mmap mutation, cache
  replacement, actual slow-provider/ENOSPC, full cancellation/crash matrices, parent
  races, and complete service-to-COMMITTED fixtures still need Windows runtime
  evidence. The new worker-boundary fixtures do not replace those checks. The
  existing publication APIs are not a repository-wide parent-selection transaction;
  the explicit checks do not claim to create one.
- Reclaimed payloads/ciphertext reduce retained data, but receipts, empty owned pack
  directories, retired inventory IDs and unknown/unclaimed crash artifacts are not
  garbage-collected. Exhausting metadata/artifact ceilings requires a new frozen
  operation or separately authorized exact recovery, not automatic sweeping.
- Frozen limits and remote replay policy are currently native implementation
  defaults, not newly exposed configurable UI controls. Parent owns UI policy/cost
  presentation, shared-core/provenance updates and broader acceptance coordination.
