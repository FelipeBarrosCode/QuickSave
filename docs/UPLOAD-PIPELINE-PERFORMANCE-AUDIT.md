# Upload pipeline performance audit — 2026-12-13

## Conclusion

The sampled Chrome upload is bottlenecked by local capture/checkpoint processing.
It is not evidence that Drive bandwidth is the primary limit. An unoptimized
desktop build amplifies expensive cryptography and hashing, while the recovery
protocol rewrites growing checkpoint state repeatedly on the serial capture path.
Network work and progress reporting share that task's polling budget.

This is an audit, not a completed optimization or an end-to-end benchmark.
No running operation was restarted or modified for this audit. No cloud or
credential changes were made. The runtime evidence is from the user-designated
QuickSave Local development run; future tests must use isolated synthetic roots,
injected secrets and local provider fixtures.

## Evidence and limits

- Operation: `0b6cdd08-b4c6-459d-90a9-e5abb055c004`.
- Selected input: 704 files, 1,569,783,119 bytes. This is not a tiny upload.
- Admission: 68.36 seconds from source-scope validation to native transfer start.
- Last progress record examined: 170 completed files, 346,520,050 fresh source
  bytes, 341,403,503 durable prefix bytes, 815.85 seconds of pipeline time.
  That record was already about seven minutes old when inspected; it is not a
  current throughput measurement.
- That snapshot reported five active readers, four queued messages, zero active
  codecs and zero uploads in flight. Peak upload concurrency was one despite a
  configured limit of seven. There was no reported disk-capacity wait.
- Eight completed daemon groups in the inspected log, each containing one pack,
  totaling 221,635,453 bytes. Group logging lacks timestamps/durations, so those
  lines cannot separate transfer time from time waiting for the next pack.
- A three-second macOS process sample showed the capture consumer in
  `capture_in_lane -> create_owned -> Owner::intent -> Owner::save ->
  DeviceRetryAuthority::store_inner`, with checkpoint encryption and readback
  hashing beneath it. Other samples showed payload hashing. This establishes a
  sampled hot path, not a percentage allocation of the whole upload.
- Desktop ran `target/aarch64-apple-darwin/debug/quicksave-desktop`.
  Its Cargo dev profile sets `debug = 0` but no `opt-level`; removing debug symbols
  does not enable compiler optimization.

## Findings, in priority order

### 1. Unoptimized build executes the data plane

**Confirmed configuration; sampled CPU cost.**

`apps/desktop/src-tauri/Cargo.toml:11` leaves development optimization at zero.
The sample includes substantial portable ChaCha20 and BLAKE3 execution, including
debug checks. Earlier development-run timings are not release-performance results.

**Action:** benchmark an optimized desktop/engine build against the same synthetic
input and local provider. Keep symbols sufficient for profiling. Record profile,
target, selected bytes and compression ratio with every result. This is the first
change to measure, not a substitute for fixing the algorithms below.

### 2. Full-state checkpoint write amplification

**Confirmed code path and sampled hot path.**

For a new unique local chunk:

1. Artifact intent saves the checkpoint (`retry/files.rs`, `Owner::intent`).
2. Artifact identity saves it again (`create_intended`).
3. Journal append intent saves it again (`JournalFile::append_and_sync`).
4. Journal settlement saves it again (`Owner::settle_frame`).

This excludes later pack creation, upload acknowledgment, retirement, and the
additional checkpoint save for every completed file in `retry/pipeline.rs`.

`Owner::save` serializes the entire checkpoint. `retry_control.rs::store_inner`
hashes and encrypts it, creates and syncs the new checkpoint and anchor, atomically
replaces the anchor, syncs directories and retires the previous checkpoint.
`Held::create` also reads the new ciphertext back and hashes both it and the
expected ciphertext. `Owner::save` hashes the serialized checkpoint again.

**Action:** design bounded authenticated delta transactions/group commit over the
existing journal, with periodic compact checkpoints. Preserve write-ahead intent,
independent anchor/CAS binding, exact ownership, bounded disk accounting and
acknowledgment only after durability. Do not simply delete syncs or skip saves:
these transitions currently define crash recovery.

### 3. Checkpoint size grows with already completed work

**Confirmed representation; scaling consequence, not measured total bytes.**

`retry.rs::Checkpoint` retains completed-file results, upload receipts, inventory
and tails. File results are already JSON serialized into `Vec<u8>` and then
serialized inside checkpoint JSON as numeric arrays. This expands their encoding.
`finish_release` marks inventory entries retired instead of removing them.

Rewriting a growing prefix for every event can approach quadratic cumulative
serialization/write work as the number of records grows. This also competes with
the 16 MiB checkpoint ceiling.

**Action:** use compact typed/binary records or separately authenticated immutable
records referenced by digest, plus bounded checkpoint compaction. Version the
format and preserve old-operation read compatibility.

### 4. Synchronous persistence blocks async orchestration

**Confirmed scheduling structure; consistent with stale progress.**

`retry/pipeline.rs::consume` performs capture, checkpoint persistence, transfer
staging and completion acceptance synchronously. Upload futures are polled by
`uploads.next` in this same consumer. `diagnostics::Reporter::during` polls both
that work future and its progress timer using `select!`; the timer cannot interrupt
a long synchronous poll. A ready queue also permits repeated work before yielding.

Thus five readers, four codec slots and seven upload slots do not guarantee useful
parallelism. The serialized persistence path can starve them and delay cancellation
and status updates.

**Action:** give durable journal ownership a dedicated bounded blocking worker,
with explicit ordered requests/acknowledgments. Poll network work independently.
Expose progress through cheap snapshots/counters rather than waiting on a busy
checkpoint owner. Preserve joined shutdown and cancellation fences.

### 5. Multiple payload and ciphertext passes

**Confirmed code path; aggregate I/O volume not yet instrumented.**

The current path is:

`source read/chunk -> local payload write+sync -> payload reread by codec ->
compressed encrypted pack write -> ciphertext verification ->
transfer snapshot copy+hash+sync -> rclone read -> completion hash ->
retirement verification`.

The capture consumer hashes the payload for its chunk comparison and separately
computes its local seal. The codec verifies inputs and rehashes its output.
`retry/upload.rs::stage_transfer` explicitly copies the sealed pack.
`Observer::acknowledge` hashes it again; transfer retirement verifies its seal.

Rclone staging normally hard-links that snapshot; `StagingTree::link_or_copy`
falls back to another copy when linking fails. A second backend copy is possible,
not proven to have occurred in this run.

**Action:** instrument bytes read/written/hashed per layer. Compute digests while
writing where equivalent, carry typed verified seals between trusted stages, and
design a held immutable transfer source that avoids the snapshot copy without
violating the original file's single-link/native-generation invariants. Explore
direct bounded pack construction only with an explicit durable replay design.

### 6. Upload slots are starved; groups are mostly single-pack

**Observed result, not proof of a concurrency limiter defect.**

The snapshot had peak concurrency one; all eight logged groups had one object.
The requested pack target was 512 MiB but the admitted target was about 61 MiB
under current resource limits. Compressed pack sizes were smaller still.

The queue-draining change helps partial flushing, but cannot fix slow chunk
admission or checkpoint CPU cost. A daemon removes process startup, not per-job
Drive requests.

**Action:** fix producer/persistence throughput first. Then measure pack readiness,
group size, actual concurrent jobs and provider latency before tuning group
coalescing, partial-flush age or bounded memory budgets.

### 7. Admission has a large fixed cost

**Measured stage intervals.**

Approximately:

| Stage | Time |
| --- | ---: |
| Provider verification, including catalog probe | 18.4 s |
| Capture preparation | 10.8 s |
| Submission-guard interval | 5.6 s |
| Retry authority preparation | 10.2 s |
| Retry-locator write interval | 4.7 s |
| Native admission after service submission | 16.1 s |

Intervals include the associated local checks/I/O and are not pure CPU times.
Retry-authority preparation itself logged 4.96 s opening the just-issued frame
and 3.46 s constructing the publication guard. Native admission logged 7.51 s
installing capture and another 3.63 s checking publication authority.

**Action:** profile repeated serialization/frame reads and authority construction.
Reuse operation-scoped immutable evidence with explicit invalidation and live
revocation checks. Separate connection health from redundant full catalog probes
where repository admission already supplies equivalent evidence. Never substitute
cached health for required commit/publication authorization.

### 8. Repeated scans of growing in-memory structures

**Confirmed code; contribution not yet timed.**

`Runtime::uploaded` searches every uploaded pack and its entries by chunk hash.
`needs_payload` calls it repeatedly during admission. `local_tokens` walks all
file tails and ordinals to find remaining local references. Full checkpoint
serialization and resource accounting also traverse growing collections.

**Action:** maintain bounded hash-to-upload and live-local-reference indexes
derived from authenticated state. Validate reconstruction after restart. Measure
large file-count and high-deduplication cases, not just total payload size.

### 9. Many durability and filesystem metadata operations

**Confirmed; not the dominant sampled stack.**

Payload creation, journal append, checkpoint replacement and artifact retirement
perform file/directory syncs and repeated native identity checks. Checkpoint saves
also reconcile allocation via filesystem accounting. These are additional costs,
but the sample does not support attributing the whole slowdown to disk sync.

**Action:** time sync, allocation reconciliation and native validation separately.
Batch durable transitions through the redesigned protocol rather than disabling
checks. Retain bounded allocation and replacement detection.

### 10. Publication is a separate serial tail

**Confirmed code; current run had not reached it in inspected evidence.**

`backup.rs` publishes/verifies the manifest, then updates the catalog, then updates
local caches/index/completion evidence. Repository claim release is another
finalization stage. The rclone daemon is stopped before visibility writes to
`COMMITTED`/`catalog/LATEST`; subsequent operations use short-lived helpers.
This preserves the existing access-token-only publication boundary but loses
connection/process reuse for the tail.

**Action:** use finalization stage metrics to count and time reads, writes,
verification and helper startup. Batch independent immutable metadata and reuse
verified reads where valid. A reusable publication transport needs its own bounded
access-token-only lifecycle; do not let a refresh-capable worker cross the barrier.
This tail cannot explain the current pre-finalization capture delay.

### 11. Transient transfer failures waste elapsed work

**Confirmed implementation and earlier failure history; not this sample's cause.**

`rclone/daemon.rs::copy` retries observation failures for the same job, but a
terminal failed job returns `job_rejected`. It does not implement bounded replay
of that same sealed group. Starting fresh after failure may recapture/retransfer
data; it is not proof that anything was committed.

**Action:** add bounded, classified retry of identical immutable ciphertext with
verified completion and cancellation/resource accounting. Preserve fresh manual
operation semantics; transfer-level retry need not resurrect an old manual upload.

### 12. Diagnostics conceal the bottleneck

**Observed and confirmed code.**

The operation row still said `HASHING`; detailed progress said capture/upload;
top-level byte/duration metrics remained zero while daemon logs showed completed
uploads. The detailed progress snapshot was stale. `waiting_on = capture` does not
distinguish source reads from checkpoint serialization/encryption/sync.

**Action:** publish live monotonic counters for:

- source and local bytes read/written;
- payload/ciphertext/checkpoint bytes hashed and encrypted;
- checkpoint count, size, cumulative bytes and duration;
- sync count/duration and authority-validation duration;
- queue occupancy, oldest-message age, consumer poll duration;
- codec and provider active time, pack-ready wait and group transfer duration;
- progress age and each finalization stage.

Keep diagnostics aggregate-only: no source paths, content, credentials or keys.

## Implementation/verification order

1. Establish isolated optimized-build baseline and add missing aggregate timing.
2. Separate blocking persistence from network/progress polling.
3. Replace per-event full checkpoint rewriting with a crash-tested compact
   journal/checkpoint protocol.
4. Remove duplicate passes/copies using equivalent verified-source guarantees.
5. Index growing lookup structures and reduce repeated admission work.
6. Tune pack/group concurrency and optimize the measured publication tail.
7. Add bounded immutable transfer replay.

Use synthetic 704-file / roughly 1.57 GB datasets plus many-small-file,
compressible/incompressible, duplicate-content, cancellation and crash-boundary
cases. Compare wall time, CPU, write amplification, checkpoint bytes and transfer
overlap. Run restart/tamper/disk-budget regressions for protocol changes.

The evidence supports these specific bottlenecks and candidates. It does not
establish that every bottleneck has been measured, or that 1.57 GB can finish in
a few seconds: network bandwidth, compression and required publication latency
still impose real lower bounds.

## Implemented optimization pass

The subsequent implementation makes the following changes:

- Desktop dev builds use optimization level 2, with dependencies at level 3.
- Durable chunk capture runs on one persistent, joined worker per operation. The consumer polls
  provider futures while it waits, and settles their receipts after the capture
  transaction finishes. Dropping the operation joins its worker before releasing
  native ownership. Its stack is included in memory admission.
- Progress snapshots use a nonblocking checkpoint-owner lock. During a checkpoint
  write they report live source counters and explicitly mark cached metadata
  `metadata_snapshot_stale`, rather than blocking the network/progress task.
- File receipts are stored as JSON strings rather than arrays of byte numbers.
  The new reader accepts historical array encoding and preserves exact bytes.
- Large checkpoint plaintext is compressed with zstd level 1 *inside* the existing
  authenticated envelope, only when smaller. Decode memory/output remain bounded.
  The independent anchor still binds the original uncompressed bytes. Existing
  uncompressed checkpoints remain readable by the new build. Older binaries
  cannot read the newly compacted representation.
- The validated payload digest is reused for its local seal, eliminating one
  full payload hash. Uploaded-chunk lookup uses a derived index rebuilt from
  authenticated receipts on restart, with budgeted memory.
- Progress includes checkpoint counts, serialized bytes and serialization/store
  time. Development diagnostics report sampled plain/sealed checkpoint sizes and
  group completion duration without content or credentials.

This pass preserves all four write-ahead/durable checkpoint transitions.
Compression reduces bytes encrypted, written and read back; it does **not**
replace the protocol with delta transactions or remove the transfer snapshot copy.
Admission/catalog round trips and publication-tail optimization remain separate
work. Their contribution must be measured again after removing capture starvation.

### Isolated checkpoint CPU benchmark

Fixture: 4,096 synthetic file receipts with distinct paths and BLAKE3 strings;
681,813 bytes of serialized metadata. Twelve encrypt/decrypt round trips, identical
keys/AAD and byte-for-byte decoded-output assertions, using the unoptimized test
profile for both variants:

| Variant | Total ciphertext bytes | Elapsed |
| --- | ---: | ---: |
| Original envelope | 8,182,284 | 7,767 ms |
| Compressed envelope | 1,819,176 | 2,660 ms |

That is approximately 78% less ciphertext and 2.9× faster for this checkpoint CPU
fixture. It excludes disk sync, network, capture, and compiler-optimization gains;
it is not an end-to-end upload speedup.

### Verification

All commands used offline dependencies and isolated synthetic test roots, with
canonical `TMPDIR` under the approved OpenCode temporary directory:

- `cargo test --locked --offline --target aarch64-apple-darwin -p noland-state-agent --lib backup::capture_pipeline::streaming::retry -- --test-threads=1`
  from `shared-storage/`: **47 passed**, including crash boundaries, replay,
  cancellation/worker joining, progress during checkpoint writes and overlap.
- `cargo test --locked --offline --target aarch64-apple-darwin -p quicksave-noland --lib retry_control -- --test-threads=1`:
  **19 passed**, one opt-in benchmark ignored.
- Service tests
  `actual_tracker_source_capture_confirms_original_work_and_additive_empty_history`
  and `newly_approved_index_does_not_admit_unregistered_live_entries`: **both passed**.
- `checkpoint_envelope_benchmark --ignored --nocapture --test-threads=1`:
  passed with the measurements above.
- Native desktop `cargo build --locked --offline --target aarch64-apple-darwin`:
  successful **optimized** development build.

The live development watcher began a rebuild when the Cargo profile changed.
It was stopped; subsequent launches use `--no-watch` so source edits cannot
silently restart the native app during an upload.

## First optimized Chrome run: journal allocation failure

Operation `6d85400b-d3cc-4330-b9c1-aa9f502f15f7` failed after approximately
215 seconds wall time, with 410,447,370 uploaded bytes and 341/704 files completed.
No manifest was published; the repository claim was released.

The terminal error was `integrity: retry storage: native allocation exceeded
reservation`. Read-only inspection identified the exact overallocated object
as the retry journal (matching its `QSRJ` header):

| Journal logical length | Allocated bytes | Old reservation |
| ---: | ---: | ---: |
| 1,053,384 | 2,101,248 | 1,179,648 |

The earlier APFS correction covered transfer snapshots only. Journal appends still
used the one-shot-file allocation bound and settlement recomputed that small bound.
The follow-up correction pre-admits macOS journal growth headroom (at least 1 MiB,
or the logical length for larger journals) in addition to the existing rounded
allocation, within the unchanged operation disk budget. Settlement retains the
already admitted bound. Historical complete append intents still recover under
their original reservation; their next new append uses the growth-aware bound.
The public diagnostic now identifies local allocation failure rather than
returning `unknown`.

The latest pre-failure progress snapshot also measured 3,091 checkpoint saves,
1.58 GB of cumulative serialized checkpoint bytes, 2.01 seconds serialization
time, and 124.92 seconds inside checkpoint storage over 177 seconds of pipeline
time. Peak upload concurrency reached two. The optimized build removed the
dominant debug-CPU penalty, but repeated durable checkpoint I/O is still a major
bottleneck; compression has not removed the need for transactional batching.

Journal-growth follow-up verification: **49 retry-pipeline tests passed** and
**2 diagnostic tests passed**, using the same offline commands above (diagnostic
filter: `upload_failure`). This includes the exact observed APFS allocation,
hard-budget rejection beyond the enlarged reservation, reservation retention
through crash settlement, and historical complete-intent recovery. The optimized
desktop build passed. No live backup was initiated by the agent.

## Completed capture rejected at receipt handoff

Chrome operation `5cc1896f-2881-4f61-ac23-cda955e46ed5` captured all 704
files and uploaded 723,338,154 bytes, but Tracker rejected its receipt before
publication. The journal-growth correction held. The original diagnostic hid
the underlying rejection, so this run alone cannot identify the exact check.

An isolated regression reproduced rejection when the live metadata index changed
before an authenticated immutable receipt arrived. Publication already allowed
that same change after acceptance. Acceptance now follows that immutable-capture
rule while retaining scope, selected-node and authentication validation. It
preserves the newer live index and dirty state instead of replacing them with
the captured generation. Mutable receipts retain their observation checks.
Opt-in diagnostics report fixed rejection categories without receipt contents.

Verification: eight receipt tests, one immutable-generation test, and two native
service integration tests passed. The new regression failed before the fix and
passes with both rescanned and not-yet-rescanned changes. A successful live Chrome
publication remains unverified.

## Fresh-start capture and follow-up optimizations

New service-approved Unix captures now opt into an authenticated `restart-only`
marker in the device-owned authority. Historical owners retain their original
policy. The streaming checkpoint also records the mode, and reopening a fresh-start
capture is rejected even if a caller requests legacy behavior. No receipt or
publication authority is inferred from an abandoned capture.

Intermediate capture updates remain in the bounded in-memory owner. Durable
checkpoints still precede object creation and deletion, provider side effects,
and publication, and record verified upload receipts. Payload retirement groups
all exact native release intents for an acknowledged pack into one durable
checkpoint before any member is unlinked. The existing journal/file syncs and
ownership checks remain; this is not a blanket removal of durability.

An isolated 12-payload capture/upload/replay comparison measured **204 durable
checkpoint saves in resumable mode versus 44 in fresh-start mode (78% fewer)**.
This is a write-count comparison, not a live Drive throughput benchmark. Deferred
updates still perform bounded size validation through a counting serializer;
metadata encryption and disk writes are skipped, not all serialization CPU.
The 16 MiB checkpoint ceiling, disk limits and poisoned-owner behavior remain.
Crashes can retain local artifacts for explicit ownership-verified cleanup;
this change does not introduce an automatic directory sweep or cloud deletion.

Additional changes:

- macOS transfer snapshots use descriptor-relative `fclonefileat` when supported.
  Snapshots have independent identities and copy-on-write contents, not hardlinks
  to authoritative ciphertext. Unsupported/cross-volume filesystems retain the
  bounded copy fallback. Length, checksum and allocated-block checks remain.
- Persistent rclone permits up to three total attempts of the same staged
  immutable bytes, only after a definitively finished transient/rate-limited job.
  Lost submission/status confirmation, immutable conflicts, authentication errors
  and mutable publication writes are not replayed. A finished rejection no longer
  kills unrelated groups. Tests run the packaged helper solely against temporary
  local roots and an explicit isolated config.
- Original-operation and original-batch retry buttons are removed. Existing-backup
  verification and explicit restore recovery remain separate actions.
- Native and UI diagnostics expose restart-only mode, durable writes, avoided
  writes, encoding/size-validation time and storage time. Captured progress is
  not labeled a resumable durable prefix.

Focused verification: 54 retry-pipeline tests; 5 local rclone daemon tests
(including explicit opt-in helper tests); 20 device persistence tests (one
opt-in CPU benchmark remains ignored). Additional UI, diagnostics and native
publication integration checks accompany the desktop build.

Reproduction commands (offline, isolated fixtures):

```sh
# From shared-storage, with the canonical private TMPDIR:
cargo test --locked --offline --target aarch64-apple-darwin -p noland-state-agent --lib backup::capture_pipeline::streaming::retry -- --test-threads=1
# Put the packaged resources/rclone directory on PATH for this local-only suite:
cargo test --locked --offline --target aarch64-apple-darwin -p noland-storage --lib rclone::daemon::tests -- --include-ignored --test-threads=1
# From the repository root:
cargo test --locked --offline --target aarch64-apple-darwin -p quicksave-noland --lib retry_control -- --test-threads=1
cargo test --locked --offline --target aarch64-apple-darwin -p quicksave-noland --lib operation_control -- --test-threads=1
# From apps/desktop:
npm run typecheck
npm test
```

## Remaining hot-path costs: follow-up implementation

The next pass removes the remaining repeated work identified above:

- **Metadata bounds:** progress updates use a conservative incremental byte bound
  instead of traversing the entire checkpoint. Fixed-size scalar/tail headroom
  and bounded receipt growth cover hot mutations. Near 16 MiB, exact bounded
  encoding decides admission; ordinary durable saves also reset the estimate.
  `checkpoint_size_walks` reports full encodings/checks. An isolated regression
  captures 99 additional references without another full-state traversal and
  independently checks each resulting encoding against the bound.
- **Journal/payload syncs:** the core journal now has an explicit process-local
  append API, distinct from its durable append API. Only authenticated fresh-start
  owners select it. Temporary payloads and per-frame journal writes no longer
  fsync on every chunk; the final journal is synced before the final durable
  capture receipt and publication. Legacy resumable journals retain their barriers.
- **Retirement syncs:** one directory flush settles a fresh-start pack's payload
  retirement batch; the redundant flush inside each low-level unlink is removed.
  Exact durable deletion intents still precede every batch, and errors poison
  the owner.
- **Repeated hashing:** successful local readback hashes are cached only under
  exact native identity/ctime/mtime/length proofs, reused for later references
  and retirement, and removed when the artifact is released. A same-length
  mutation is rejected rather than trusting a cached hash.
- **Remote inventory:** in-process verified upload receipts exempt newly uploaded
  streaming packs from the redundant inherited-pack listing. These receipts
  are never serialized or accepted from checkpoint JSON. Inherited packs and
  restarted captures still require fresh availability checks.
- **Publication latency:** independent deletion/retirement reads, catalog reads
  and marker observations, and resumed manifest/index reads are overlapped.
  Fresh deletion checks, authenticated catalog recovery, ordered `COMMITTED` /
  `LATEST` writes and repository-release proof remain required.

These changes supersede the preceding section's initial per-update counting
serializer and per-frame fsync behavior. They do not establish an end-to-end
Drive speedup; no live account or app state is used by the tests.

Follow-up verification completed: **130 focused tests passed** (55 pipeline,
19 storage-core, 21 catalog, 16 UI diagnostics, 14 native diagnostics, two
production-path publication integrations, and three pack-receipt/inherited-pack
regressions). TypeScript checking and the optimized macOS desktop build passed.
The older inherited-pack fixture now installs the required isolated native owner
and verifies reuse through identical committed pack indexes rather than an older
non-streaming counter.

The optimized executable is
`apps/desktop/src-tauri/target/aarch64-apple-darwin/debug/quicksave-desktop`.
Rebuilding does not replace the running process; restart when live work is idle.

## Checkpoint-write audit (December 13 follow-up)

This is a source-path audit of the current implementation, not a measurement
of the running desktop or a claim that all checkpoint writes are gone.

| Stage / code | Fresh-start behavior | Remaining durable work |
| --- | --- | --- |
| Selection / `backup.rs::write_prepared_backup` | Initial approved capture scope | Authenticated original selection and ownership |
| Payload creation / `retry/files.rs::Owner::intent` | **Still one full checkpoint per new artifact** | Intent precedes native file creation; this remains a scaling cost |
| Chunk journal / `JournalFile::append_process_local` | Buffered append; progress in memory | Final journal sync, not a checkpoint per chunk |
| File completion / `save_progress` | In-memory bounded receipt updates | Included in the next required transaction |
| Pack creation / `Runtime::freeze_builder` | One creation intent per pack | Disk admission and exact owned filename before codec starts |
| Pack sealing / `Runtime::accept_seal` | Deferred checkpoint | Metadata ceiling still checked |
| Transfer snapshot / `create_transfer` | One creation intent per copy | Independent native object ownership |
| Network admission / `Uploads` | One checkpoint per admitted group | Exact sealed objects before provider side effects |
| Verified upload / `accept_upload` | **Receipt-only write removed** | Receipt now commits with payload deletion intents |
| Payload retirement / `transition_and_release` | One transaction per acknowledged pack | Receipt + exact deletion intents before unlink; no flush for an empty release batch |
| Ciphertext / transfer retirement | Separate exact deletion intent | Retained because each object's lifetime differs from payload lifetime |
| Final capture / prepared publication | Final journal sync and sealed capture checkpoint | Complete manifest, source receipt, ownership handoff |
| Repository publication / local completion | Ordered metadata publication, catalog, tracker and local checkpoint | Visibility and completion boundaries; not per-chunk resume progress |
| Historical resumable capture paths | Existing durable journal/checkpoints | Frozen old policy retained |

The device checkpoint writer previously also flushed the directory for the
temporary `anchor.next` name, then flushed it again after renaming to `anchor`.
The temporary-name flush is removed. File fsync/readback, durable checkpoint
creation, atomic anchor replacement, final directory flush and old-slot cleanup
remain. This eliminates one directory flush per checkpoint transaction.

The residual per-artifact ownership write cannot simply become `save_progress`:
that would allow a crash to leave files outside the persisted inventory. Removing
that scaling cost requires a batched ownership-allocation protocol (with exact
pre-authorized names, bounded reservations and crash handling), rather than
deleting the call. This pass does **not** implement that protocol or claim that
the pipeline is checkpoint-free.

Audit changes passed 55 pipeline tests and 20 native persistence tests (the
opt-in CPU benchmark was ignored). The isolated 12-payload comparison now records
204 durable saves for historical resumable mode versus 43 for fresh-start mode.
That is one fewer fresh-start save than the preceding 44-save measurement,
plus the directory-flush savings, which do not change the save counter.
These audit changes have not been rebuilt into the desktop executable.

## Measured remaining overhead: native stack profile

The optimized 264-file / 68,222,101-byte isolated service benchmark was repeated
with a 25-second macOS `sample` capture (5 ms sampling interval). The benchmark
now freezes the existing progress snapshot at the pre-publication marker boundary,
before completion clears the transient progress row. No live provider was used.

| Measurement | Profiled run |
| --- | --- |
| Upload/commit/tracker completion wall time | 33.368 s |
| Retry pipeline elapsed at final progress | 32.009 s |
| Durable checkpoint saves | 290 |
| Deferred progress updates | 1,863 |
| Full checkpoint encodings/size walks | 302 |
| Checkpoint store time | 12.649 s |
| Checkpoint serialization/size-walk time | 0.156 s |
| Cumulative plain checkpoint bytes encoded for saves | 103,330,012 |
| Provider upload timer (local filesystem backend) | 0.085 s |
| Native restore | 6.341 s |
| Full explicit deletion | 0.327 s |

The capture worker had 3,512 sampled stacks: 2,319 inside `Work::run`, 1,192
waiting for work, and one other sample. Within that worker:

- 1,398 samples were inside device checkpoint `store`.
- 628 of those were inside old-checkpoint `Held::remove`.
- 619 samples were in device authority validation outside `store`.
- 995 samples included `SourcePath::new_scoped` (path reopening).
- 1,010 samples included `File::sync_all`.

These are inclusive, overlapping **thread-stack samples**, not additive CPU
percentages or whole-operation seconds. The profile covers part of the run.
The 12.649-second store counter includes its validation, crypto, readback,
publication and cleanup—not just disk-write latency.

### Exact remaining expensive paths

1. **Per-artifact ownership persistence.**
   `retry/capture_work.rs::Work::run` → `files::create_owned` →
   `Owner::intent` → `Owner::persist` →
   `quicksave-noland/src/retry_control.rs::store_inner`.
   Most new chunks still force a whole-checkpoint transaction.
2. **Repeated full validation even for deferred progress.**
   `Owner::save_progress` → `Owner::check` →
   `DeviceRetryAuthority::authorize_inner` → `DeviceRetryAuthority::check`.
   This includes owner/receipt directory inventories, anchor/header/checkpoint
   identity checks and source-root lease revalidation.
   `noland-cas/src/native.rs::PrivateRoot::check` additionally reconstructs
   `SourcePath::new(self.path())`, reopening ancestor paths. Nested helpers repeat
   these checks during the same transaction.
3. **Hidden per-object deletion syncs.**
   `retry_control.rs::Held::remove` and retry payload retirement ultimately call
   `noland-snapshot/src/source.rs::SourcePath::delete_leaf`. That routine creates
   a private quarantine, renames the leaf into it, verifies identity, unlinks it,
   and removes the quarantine. It calls `sync_all` four times. Therefore the
   earlier outer directory-flush batching did **not** eliminate the underlying
   per-payload syncs. The prior description of retirement batching was incomplete.
4. **Limited overlap for this corpus.**
   Diagnostics showed one peak upload and zero captured chunks during upload.
   This is a small-pack-workload observation, not proof that larger uploads cannot
   overlap. It does not explain away the measured local transaction costs.

Priorities: batch exact ownership allocation; validate once per appropriately
scoped native transaction using held handles while preserving revocation and
replacement detection; batch quarantine retirement with correct durable intent
and allocation-release ordering. Serialization is not the leading measured cost.
Keep the durable publication and verified-upload boundaries.

The generic `checkpoint_duration_ms` was only 24 ms in this run; it does not
include the retry owner's 12.649 seconds of store work. Preserve final detailed
retry diagnostics in completed-operation reporting before using that generic
counter to judge checkpoint overhead.

### Bounded native rework

Restart-only captures now admit up to sixteen exact payload names in one
authenticated checkpoint. Future slots carry maximum-chunk disk reservations;
claiming a slot shrinks its reservation. Batch size is constrained by available
working space and inventory capacity. Unused slots are cancelled only after
checking that their exact names remain absent, before pack sealing. Historical
resumable owners retain single-object admission.

Process-local progress uses a separate authority check which retains live lease
revocation and frozen-header validation. Held-root and touched-object identity
checks remain; complete receipt/anchor inventories remain at durable boundaries.
There is no time-based authorization cache.

Payload retirement now uses a bounded, at-most-64-file native quarantine
transaction, with four filesystem barriers per group. All moved objects are
validated before the first unlink. Disk charges are released only after durable
cleanup and closure of held file descriptors. Interrupted or mismatched groups
fail closed and retain quarantined objects. Individual old-checkpoint cleanup
still uses the existing durable transaction, but ownership batching reduces its
frequency.

This extends the active GPL-3.0-only native fork; the upstream No Land snapshot
is unchanged.

Validation: 56 retry-pipeline tests, 11 snapshot tests, 20 retry-storage tests,
and 21 device-owner tests passed (one additional owner test ignored). The full
state-agent run was 397 passed / 8 failed / 2 ignored. Two failures passed when
rerun serially with private fixture permissions. Six remain unresolved outside
the focused suite: a chunk-reuse metric assertion, three legacy capture/RPC
fixtures lacking the original authenticated retry owner, and two fake-rclone
credential-handoff failures. This is not a clean full-suite result.

Repeat optimized service benchmark, same 264 regular files / 68,222,101 bytes:

| Measurement | Before | After |
| --- | --- | --- |
| Upload/commit/tracker completion | 33.368 s | 8.065 s |
| Durable checkpoint saves | 290 | 48 |
| Checkpoint store time | 12.649 s | 2.325 s |
| Checkpoint serialization | 0.156 s | 0.038 s |
| Native restore | 6.341 s | 6.313 s |
| Full deletion | 0.327 s | 0.402 s |

The upload phase is about 4.1× faster (76% less elapsed time). These are individual
local-backend runs, not cloud throughput or a statistical estimate; the earlier
run also had a stack sampler attached. Restored bytes were independently verified,
remote mock payloads were removed, and local originals were preserved. Post-change
peak retained retry disk accounting was 223,223,896 bytes, within the frozen
4 GiB policy. The benchmark used no rclone invocations.
