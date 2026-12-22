<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Source/API provenance: No Land e81238a7536aae201540956ce76981364fd36595. -->
# Whole Shared Storage: optimization parity and executable gates

**Whole optimized Shared Storage is the requirement. Passing a folder-copy or
QuickSave-local-format test is not evidence of that requirement. Optimization
parity is not claimed by this document.** The binding scope is
[FULL-SHARED-STORAGE-CONTRACT.md](FULL-SHARED-STORAGE-CONTRACT.md).

Reference: the read-only pinned source
[`upstream/no-land/docs/shared-storage-dev-optimizations.md`](../upstream/no-land/docs/shared-storage-dev-optimizations.md),
including its unchanged/one-save capture, streaming restore, finalization,
query-only browsing, observation-gap and resource-admission sections. Its
historical cloud/debug timings are **not QuickSave measurements** and are not
copied into this benchmark.

The current Unix capture behavior follows the incremental live No Land
`6054cdf4` port documented in [NATIVE-CAPTURE-PARITY.md](NATIVE-CAPTURE-PARITY.md).
**Fresh native operations reread/hash every selected regular file.** A complete
stamp plus notify/controller epoch cannot exclude shared mmap writes. Authenticated
chunk deduplication and exact same-operation replay remain; neither is fresh
zero-read content reuse. New manifests declare `BestEffort` and
`capture_consistency = "validated_stable_files_not_application_atomic"`, not an
application-atomic `Snapshot`. Original e81238a fixture/source notices remain;
provenance manifests and the overall port summary are parent-owned.

## Windows engine cutover checkpoint

The Unix StateAgent and Windows host both execute No Land's extracted
[`streaming_upload`](../shared-storage/crates/noland-storage/src/streaming_upload.rs)
stage. This includes the same cost-based ordering of frozen capture ranges,
ready-pack admission, bounded grouping and refill on durable member receipts.
Windows uses the same CPU/memory worker split and independent provider upload
slots. New operations use the shared byte-bounded range builder within each
legacy file-receipt batch; existing authenticated headers retain their original
range layout and ciphertext. Windows uses a joined codec pool and checkpoints
complete file batches without rescanning them for each file event. Pack
completion alone still cannot publish a backup.

This is not a full Windows StateAgent port. Windows still owns approved root
capture, pack-plan creation, source-index/receipt binding and finalization.
Windows still seals large files in per-file waves and does not use StateAgent's
independently replayable capture segments, operation-wide pack plans, or durable
prefix replay. Full parity requires those interfaces and restart validation.

## Google Drive upload chunk policy

The pinned No Land profile and QuickSave both used 64 MiB Drive chunks, an
8 MiB resumable cutoff, and a 60-second byte-progress watchdog. A Windows
Rainbow Six Siege upload exhausted four attempts at exactly 64 MiB of
rclone-reported progress. That counter is not evidence that Drive received or
committed the entire pack. Rclone buffers each configured Drive chunk per
transfer; its Drive backend requires a power of two of at least 256 KiB.

The active fork now starts immutable Drive pack transfers at 8 MiB. If a retry
follows a byte-progress timeout after some progress, later attempts/groups in
the same storage session use a halved chunk size and lower the resumable cutoff
accordingly, down to 1 MiB. Other errors do not train this cap. This changes
HTTP request cadence, not ciphertext packs or their on-cloud layout. Worker
admission, retry limits, deadlines, immutable receipts, and other providers
are unchanged. The smaller chunks use less buffer memory but can cost more
requests on a fast link; no live throughput improvement is assumed.

## What the new gate actually runs

[`native_optimized_pipeline.rs`](../shared-storage/crates/noland-testkit/tests/native_optimized_pipeline.rs)
uses the active source fork, not a reimplementation:

```text
fresh private temporary root
  -> explicit AgentConfig(native_host=true, converge_complete_backups=false)
  -> StateAgent::native_register(pinned, approved synthetic roots)
  -> frozen metadata-only NativeSelection + installed native capture sink
  -> native_set_publication_guard (separate from source receipt/root revalidation)
  -> backup::run_backup(Custom selected nodes / authorized full scope, Automatic)
  -> source FastCDC/BLAKE3/CAS/pack/upload/commit/checkpoint/claim-release
  -> source read_committed_manifest + read_pack_index
  -> prepare_restore + native_restore_roots
  -> NativeRestorePreview + NativeRestoreControl
  -> restore_pipelined + independent byte/hash verification
```

`NativeLocalStorage` is an explicit **test alias of
`noland_storage::LocalStorage`**, not a new transport or file format.
`NoLandNativeConfig` is a **test-local config builder** around the actual
`AgentConfig`; it never searches for a production data directory. The counting
provider delegates actual reads, writes, fsyncs, immutable checks, exact
repository-claim cleanup, streaming and targeted-upload capabilities to that
source provider. It does not invoke rclone or install a fake executable.

All app, HOME, source-native data-root, CAS, provider and restore paths are
synthetic, disjoint children of one newly created private directory. No account,
No Land state, system credential vault, remote machine, process launch, Linux
observer/BPF start, provisioning code or production rclone configuration is used.
Consent and recovery authority are fixture-owned native objects; they are never
decoded from incoming JSON. Recovery uses an independently generated test key.
Publication, expected-content, no-follow, root-identity, admission and durability
checks remain enabled. Only exact authenticated activity claims may be cleaned;
there is no payload/history retirement.

### Workload and ceilings

- Ignored benchmark default (not run in this integration validation): **64 MiB / 1,000 files**. Three quarter-payload assets include an
  independently generated duplicate and compressible content; remaining saves
  mix distinct and compressible small files.
- Normal regressions use **1 MiB / 8 files**, except the legacy guard test at
  **4 MiB / 32 files**; the exact-name fixture adds four 97-byte files. The Linux
  mmap regression maps only a 4 KiB prefix of one generated file. The 250,000-row
  status probe is metadata-only, not a 250,000-file payload capture.
- Explicit benchmark upper limits: **256 MiB / 4,096 files**. Generation streams through one
  **64 KiB** buffer. No existing game/app tree is copied and no 34 GB workload is
  inferred from a file count.
- Conservative scratch admission: `8 × payload + 256 MiB` available space. This is
  an admission estimate, **not** a measured process disk peak or a general storage
  quota. Owned temporary trees are removed only if their original identity holds.
- First, unchanged, bounded-prefix-changed and one-file-subset captures; original
   all-selected-file restore, identical restore, and selective restore from a multi-pack
  revision. Old revisions remain authenticated/readable.
- The first ordered restore requests one stream so zero extra readback is a
  deterministic algorithmic gate, not a scheduling lottery. Native CPU/memory and
  provider admission can reduce, never raise, requested worker/queue bounds.
- A separate simulation exercises the **real** `AdaptiveConcurrency::for_streams`
  controller: four concurrent admitted jobs, rate-limit feedback reducing new
  admissions to two, retained in-flight permits, and complete drain. It is labeled
  `simulation: true`; it measures no provider/network throughput.
- A DB-only stress test stores **250,000** server-only plan entries once, then
  runs 100 actual `operation_monitoring_snapshot` reads. Replies remain at most
  4 KiB, acquire no writer lock, and cause zero source reconciliations. This is
  not a claim that QuickSave's entire JS IPC plan boundary has passed acceptance.

## Execute without concurrent Cargo builds

Use one build lane and isolated synthetic fixtures. The parent explicitly released
`shared-storage/target` for this scoped integration validation; the normal tests
were run offline with the existing host toolchain (exact command/results below).
The following benchmark build/runner commands are acceptance instructions, **not**
a record of a new benchmark run:

```sh
cargo test --locked --manifest-path shared-storage/Cargo.toml \
  -p noland-testkit --features noland-state-agent/native-host \
  --test native_optimized_pipeline --no-run --message-format=json
```

Take `executable` from that test's compiler-artifact record. The runner deliberately
requires an **already-built integration-test binary**, so it cannot start another
Cargo build or accidentally select `quicksave-cli`'s local format:

```sh
python3 scripts/bench_native_shared_storage.py \
  --binary /absolute/path/to/native_optimized_pipeline-<build-hash>
```

The runner clears the inherited environment, sets synthetic HOME/XDG/app-data/run
paths, bounds both subprocess pipes to 2 MiB, accepts exactly one bounded JSON
sentinel, and measures elapsed time with a monotonic clock. Its 30-minute runaway
guard is not a speed/performance pass threshold. Output from failing subprocesses
is withheld instead of copying possible private diagnostics.

To record the correctness-required fresh full-rehash baseline, make that
performance limitation explicit (receipt wiring alone cannot remove these reads):

```sh
python3 scripts/bench_native_shared_storage.py \
  --binary /absolute/path/to/native_optimized_pipeline-<build-hash> \
  --allow-revalidation-baseline
```

This reports `optimizedParity: false` with a specific gap. **Without that flag,
full rehashing on unchanged/one-file-change capture fails the existing optimization
gate.** That gate is not evidence that stamp/epoch reuse is safe. The runner and
its policy are outside this integration task's edit scope and were not rerun.
The flag cannot waive incorrect bytes, missing durability, marker-order failure,
unbounded resources, lost chunk reuse, repeated/unrelated pack downloads, or
no-event-clean safety regressions. An explicit larger run uses `--mib 256`;
larger requests are rejected.

Small normal regressions, and the expensive opt-in workload, are separate tests:

```sh
cargo test --locked --manifest-path shared-storage/Cargo.toml \
  -p noland-testkit --features noland-state-agent/native-host \
  --test native_optimized_pipeline -- --test-threads=1

python3 -m unittest discover -s tests -p test_native_bench_helpers.py -v
```

## Metrics: observed, estimated, unavailable

### Historical isolated run — superseded capture expectations

**This predates the 6054cdf4 correctness correction. Its zero-read capture results
are not valid expectations or performance evidence for the current port.** No
ignored benchmark was rerun during this validation, and no new speedup is claimed.
The historical receipt/table is retained rather than silently rewriting measurements.

At that earlier checkpoint, the parent reran the default 64 MiB / 1,000-file ignored workload using the freshly
built actual source integration-test binary through the bounded isolated runner.
It passed in **46.57 s** of measured fixture work (**46.85 s** runner time). The
raw receipt is
[`artifacts/native-shared-storage-benchmark-latest.json`](../artifacts/native-shared-storage-benchmark-latest.json).
The earlier 42.13 s checkpoint is retained separately, not overwritten or averaged.

| Phase | Seconds | Files rehashed/reused | New/downloaded packs |
| --- | ---: | --- | --- |
| First capture | 6.31 | 1,000 / 0 | 2 new |
| Unchanged capture | 2.36 | 0 / 1,000 | 0 new |
| One changed file | 3.57 | 1 / 999 | 1 new |
| First ordered restore | 18.58 | 1,000 published | 2 downloaded |
| Identical restore | 5.38 | 1,000 reused | 0 downloaded |
| Selective restore | 0.25 | 1 published | 1 of 3 downloaded |

Ordered restore reported zero post-assembly readback. Query-only monitoring
returned at most 451 bytes across 100 polls over 250,000 stored entries, with zero
reconciliations. This does **not** establish whole-service IPC performance, physical
read volume, RSS, live-provider throughput, power-loss recovery or native Windows/
Linux acceptance. The limiter rate-limit test is explicitly a simulation.

### Current metrics and fresh-capture expectations

The report is structured JSON with source provenance and per-phase metrics.
There is no fabricated throughput or assumed zero for missing instrumentation.

| Field | Meaning / limitation |
| --- | --- |
| `bytesRead` on capture | Source `OperationMetrics.bytes_hashed`: operation-wide logical hash accounting. In the fresh-operation regressions it equals all selected regular-file bytes, including unchanged content. It is not a physical-read or retry-source-I/O measurement. |
| `sourceFilesReused`, `filesRehashed` | Actual native operation fast-identity reuse/hash counters. Fresh native captures expect 0 reused files and every selected regular file rehashed, including legacy expected-hash selections. Zero new packs does not establish source-read reuse. |
| `captureMetadataCounters` | Actual source-coordinator page fetches, metadata-only file opens, directory-pin validations, full-scope inventory nodes, recorded/reused proofs, proof-checkpoint bytes read and accepted receipts. It is an O(1) status snapshot, not a physical syscall counter or an inventory/revalidation poll. |
| `chunksReused` | Authenticated manifest chunk references whose pack mapping points to packs actually uploaded before this capture. `hashWorkerChunksReused` separately retains the engine's hash-worker counter. |
| `newPacks` | Actual payload pack upload completions through the source provider. Metadata writes are excluded, not hidden. |
| `remoteBytes` | Actual uploaded/downloaded filesystem-provider object payload bytes, including separate pack and stream buckets. Not internet bytes or protocol overhead. |
| `bytesRead` / `readback` on restore | Actual post-assembly verifier reads. Preview/preflight destination hashing is **not instrumented** and is explicitly null. |
| `fixtureHashReadBytes`, `fixtureVerificationBytes` | Extra fixture expected-content/post-restore verification work, reported separately rather than silently charged to or omitted from the engine's readback count. |
| `peakBuffers` | Measured capture codec/upload/reservation peaks and restore assembly-handle/hasher/unpublished-file/worker peaks, alongside their actual admission ceilings. Queue/reader capacity and estimated working set are explicitly limits/estimates; unexported queue/reader peaks and RSS peak are null. |
| `fullScans`, `filesScanned` | Actual reconciliation counter delta and engine scan count. Namespace reconciliation and content hashing are separate work; observer loss still forces reconciliation, and fresh capture hashes all selected regular files regardless of epoch. |
| `durableCompletion` | Capture returned successfully **and** its operation is `COMPLETED`, repository claim is `RELEASED`, and committed metadata authenticates. Restore returned with `verify_native_completion()?.is_clean_committed()` and all expected entries published/reused. Authenticated metadata-only recovery receipts may intentionally remain in staging; unknown/plaintext artifacts cannot pass. Upload EOF/100% pack bytes are insufficient. |
| `elapsedSeconds` | Real monotonic elapsed time; worker/stage durations can overlap and must not be added. Restore post-run independent verification is outside its engine elapsed time. |

Streaming pipeline counters have narrower meanings than operation-wide
`bytes_hashed`: `read_bytes` counts current source (or legacy snapshot input)
bytes actually read, `replay_read_bytes` counts verified CAS-prefix input rehashed,
and `completed_receipt_bytes` counts completed content recovered without a fresh
read. This fixture's `bytesRead` does not replace those counters or assert that
same-operation replay performs a fresh full source read.

Current fresh-operation expectations, enforced by the normal integration tests:

| Case | Logical hash bytes / regular files rehashed | Fast-identity reuse / new payload packs |
| --- | --- | --- |
| Unchanged metadata-scoped capture, matching epoch | 1,048,576 / 8 | 0 / 0 |
| Same scope after epoch change or observer loss | 1,048,576 / 8 | 0 / 0 |
| One file changed, all eight selected | 1,048,576 / 8, not just the changed file | 0 / positive; unchanged chunks deduplicate |
| Unchanged one-file subset | Selected file's 52,428 bytes / 1 | 0 / 0 |
| Legacy native selection without a metadata receipt | 4,194,304 / 32 | 0 / 0 for the unchanged capture |
| Full scope after deleting one file | 996,148 / 7 | 0 / 0 |
| Unchanged full scope with Unix exact names | 1,048,964 / 12 | 0 / 0 |
| Same-stamp mmap write to one selected file | 262,144 / 1 | 0 / changed content committed and restored |

Thus unchanged and broad one-file-change captures cost a full selected content
pass. Chunk dedup still avoids unchanged payload packing/upload, but it does not
save those source reads or hash CPU. The ignored benchmark now asserts the same
rules (64 MiB / 1,000 rehashed for both broad repeat phases by default); those
larger assertions were compiled, **not executed** here.

Stable pass/fail criteria are counts, integrity and read-amplification/resource
ratios: zero unchanged payload uploads; retained FastCDC chunks after a prefix
edit; ciphertext payload minus the actual 16-byte AEAD tag never larger than
plaintext; actual zstd use for compressible records; no unrelated/repeated pack
downloads; zero new pack downloads for an identical destination; no more than one
post-assembly readback pass; and source ceilings of 32 assembly handles, 128 active
hashers, 256 unpublished files / 64 MiB unpublished bytes, and admitted worker
limits. The controlled ordered case additionally requires zero readback.

The admission/capture fault path performs a same-inode, same-size,
restored-mtime write **without any watcher event** after freezing expected bytes
but before stable capture. Publication must be refused.
A change **after completed stable capture**, during upload/finalization, may
publish the old verified generation: it is not app-wide atomic consistency.
Exact newer mutations must stay pending, and tracking completion must compare
current metadata/epochs instead of marking the changed bytes saved. Replacing an
approved native root still revokes publication authority.
A separate failure before the actual bundle `COMMITTED` write leaves ordinary
metadata present but the bundle invisible and its operation non-completed.
Successful bundle/index/catalog marker order and post-claim-release completion
are independently checked.

## Exact source/API parity matrix and adapter loss points

Paths below are relative to `shared-storage/crates/` unless prefixed otherwise.
“Source retained” means the algorithm exists in the active fork, **not** that its
optimized QuickSave service path has passed acceptance.

| Required source optimization | Actual source entry points / implementation | Where a QuickSave adapter can lose it; required acceptance |
| --- | --- | --- |
| FastCDC + BLAKE3, bounded source reads | `noland-cas/src/lib.rs`: `ChunkFileReader::{chunk_open_file,capture_small_file}`, `chunk_reader_with`, `fastcdc_offsets`; `noland-state-agent/src/backup.rs`: `hash_one_file` | Never prehash the entire tree once per layer, then hash it again for every upload. Account tracker/bridge/source content reads separately. |
| Fresh native hashing versus unchanged chunk dedup | `backup.rs`: `fresh_preflight`, native fast-identity exclusion, `finish_backup_evidence`; `native_capture::prove_reuse` (returns false); DB `FileStateRecord`/capture generations | Prior receipts, complete stamps, parent hashes and matching epochs cannot exclude mmap writes. Every fresh native operation hashes selected regular files; authenticated chunk mappings still avoid unchanged pack uploads. Any future zero-read path needs independent current-content or real writer-exclusion/write-audit authority. |
| Dirty/gap/restart/concurrent-write preservation | `StateAgent::recover`, `process_events`; `StateDb::{mark_dirty,capture_generation,finish_backup_mutations}`; versioned app mutations | Propagate monotonic dirty/uncertainty epochs through tracking, frozen selection, upload and completion. Writes during upload must remain pending. Never acknowledge “whatever is current” instead of the captured generation. |
| One authoritative prepared native revision | `backup.rs`: `PreparedBackup`, `write_prepared_backup`, `read_prepared_backup`, `finish_prepared_backup`; `native_host.rs`: `NativeSelection`, `native_check_publication` | Prepared backup helpers are private source implementation, not an existing public split-capture API. Parent must expose/wire the actual pipeline rather than fabricate a receipt from tracker hashes. Keep source handles, authenticated metadata, selection/provider/key binding and publication guard alive. |
| Bounded metadata-to-receipt bridge | `crates/quicksave-tracking/src/receipt.rs`: `NativeCaptureReceipt::{evidence,revalidate}`, `Tracker::{prepared_node_listing,accept_capture_receipt,verify_capture_receipt}` | These are native Rust capabilities, not incoming JS authority. Page native metadata once, accept actual source evidence once, and retain its owner. Do not serialize 250k expected-file records at every poll or instantiate a fake successful receipt. |
| Scoped authenticated chunk index / dedup | `backup/{cache,scoped_index}.rs`, `ScopedIndex`, 4,096-entry cache / 256-hash prefetch; `LocalCas` / `CasLease` | Reuse repository-and-vault-key-bound authenticated mappings. Recreating adapters per file/chunk loses the cache, leases and common transfer budget. Same content in another repository is not authority. |
| zstd no-expansion packs and locality | `noland-pack/src/lib.rs`: `PackWriter`, `ChunkCompressor`, `PackIndexEntry`; `backup/packing.rs`: `plans`, `group_sources` | Preserve compression flags, chunk offsets, plaintext/ciphertext lengths and launch/path/offset ordering. Do not repack each selected file independently. The benchmark opens the actual source authenticated index and checks stored lengths. |
| Capture/pack/upload overlap, bounded staging | `backup/capture_pipeline.rs`, `capture_pipeline/streaming{,/scheduler,/durability}.rs`, `backup/{preparation,packing}.rs`; `PackUploadSession`, `RollingUploadWindow` | Keep one operation and shared resource/transfer admission. Serial per-file provider calls, whole-tree staging copies, repeated session/vault acquisition, or independent nested pools defeat it. Active/retry leases are not a hard CAS-cache size guarantee. |
| Adaptive provider-aware concurrency | `noland-storage/src/adaptive.rs`: `AdaptiveConcurrency::{for_uploads,for_downloads,for_streams,acquire_slots,record_error}`; `TransferTuning`, `WorkerResources` | Preserve raw connection ceilings; `cat` is one stream, not divided by `copyto` multistream width. Group transfers must reserve all internal slots. Local fixture limiter simulation is not an actual provider benchmark. |
| Immutable staged/batch metadata, marker last | `SharedStorageProvider::put_metadata_batch`, `MetadataBatch`; `commit_bundle_with_pack_index_for_operation`, `CatalogStore`, `RcloneStorage` metadata implementation | Do not equate payload completion with saved state. Retain index/manifest-before-marker, catalog commit-before-pointer, checkpoint/index persistence and exact claim-release barriers. This fixture tests the real LocalStorage/default batch path, not rclone's provider-specific staging implementation. |
| Selective streaming pack retrieval | `noland-restore::{prepare_restore,restore_pipelined}`, pipeline `pack_jobs`, `ranges.rs`; `SharedStorageProvider::{prepare_download,download_stream_observed}` | Forward the byte range through authorization wrappers. One pack receipt covers every authenticated part. Unsupported providers use the existing whole-object stream. Compare delivered ciphertext with `io.pack_fetch.selected_ciphertext_bytes`. |
| Out-of-order file verification | `pipeline/reorder/tree.rs`, `pipeline/assembly.rs` | Large multi-record files use position-aware BLAKE3 with partial 1 KiB leaves, shared memory admission and readback fallback. Single-record digest reuse, destination identity and publication checks remain mandatory. |
| Directional bandwidth selection | `noland-storage/src/link.rs`, `rclone.rs` | At 16 MiB and above the transferring host may probe speed.cloudflare.com over HTTPS using system curl and synthetic bytes. Each direction has a two-second deadline and at most 53.0625 MiB of probe payload. Provider history and probe hints live in memory for 15 minutes; a missing probe keeps existing defaults. The macOS staging-only managed R2 adapter remains read-only. |
| Ordered assembly, inline hashes, bounded verification | `noland-restore/src/pipeline.rs`, `pipeline/{decode,scheduler,verification}.rs`; `PipelineOptions`, `PipelineIoMetrics` | Keep record authentication before assembly and whole-file verification before publication. Out-of-order/hash-evicted files must retain mandatory readback. Do not drop verification for zero-readback numbers or create an unbounded hasher/file-handle map. |
| Shared plans + overlapped verified flush/publication | `RestorePlan::into_shared`, `SharedRestorePlan::with_native_control`, `NativeRestorePreview`, `NativeRestoreControl`, `restore_pipelined` | Passing legacy `&RestorePlan` clones large metadata; use shared ownership. Native preview/conflict/identity authority must remain intact. Preview/preflight duplicate destination reads need separate measurement; this fixture does not claim their elimination. |
| Authenticated journal/retry/recovery | Prepared captures/pack receipts; `NativeRestoreControl`, `NativeRecoveryAuthority`, `recover_native_restore` | Preserve frozen app/file/child operation IDs, ciphertext, authenticated ownership and exactly approved recovery mappings. A checkpoint-file existence test or replayed JSON plan is not recovery authority. This fixture is not process-kill/power-loss acceptance. |
| Query-only browsing and status | `StateDb::operation_monitoring_snapshot`, `noland-state-db/src/monitoring.rs`; RPC `GetOperationStatus` with `projection:"progress"` | `NativeEngine::status` uses the source progress projection. Audit the service/JS response too. Never call full `get_operation`, parse result/retry JSON, unlock a vault or rescan roots just to display progress. |
| Indexed/revision-bound inventory pagination | Source index + committed query-only connection; QuickSave `NativeEngine::{software_files,local_files}` and `page` | **Loss point at review:** `local_files` reconciles and builds the full `Vec<Value>` before paging; `software_files` calls it. A small returned page does not bound work. Browse the validated native index by revision/cursor; do not revalidate/capture on every UI poll. |
| Full application graph and exact roots | Source discovery/attribution/classification/runtime binding plus `native_register`, pinned approved roots and actual bounded index | Optimizing only a manually chosen folder does not fulfill whole-app capability parity. Do not replace evidence-backed software with placeholder bundles, duplicate superseded runtime payloads, or suppress necessary saves/config/control records. Platform/application reconstruction needs its own acceptance. |

### Native capture coordinator handoff

New source integration is in
`shared-storage/crates/noland-state-agent/src/native_capture.rs`, with the
in-process bridge in `crates/quicksave-noland/src/capture_control.rs`.

- Parent declares the modules and adds
  `pub(crate) captures: crate::native_capture::NativeCaptures` to `NativeBindings`.
- `install(agent, operation, app, scope, sink)` reads frozen native metadata in
  500-node pages once and returns exact logical keys. `NativeCaptureScope` carries
  `version`, `workId`, `metadataIdentity`, `nodeCount`, and optional `fullScope`.
  `fullScope` is a compact `NativeFullScopeBinding` with `version`,
  `evidenceHash`, `rootCount`, `deletedCount`. It does not accept predicted content
  hashes. `validate_selection` binds that scope, those keys and the native roots
  fingerprint to the installed operation-owned Rust sink. Scoped selections also
  require `software_instance_id`; captured evidence remains bound to canonical
  source AppId, root fingerprint and software instance. Serialized epoch fields
  support legacy proof compatibility, not fresh reuse authority.
- Native root fingerprints use v3 and explicitly bind actual source kind and
  basename in addition to canonical app, role, path, native IDs and allowlists.
  `Installer` is an approved capture-only `ReconstructableApp/AppContent` role;
  nothing in this path executes an installer or launches/signs an application.
- The actual partial/streaming pipelines persist complete **pre-read** stamps in
  their authenticated capture state and record them only after the real stable
  before/after checks pass. Missing legacy stamps cannot become native provenance.
  A bounded encrypted native-proof checkpoint is durably published before local
  stream receipts are cleaned; replay never invents captured stamps from a later
  filesystem observation.
- Parent calls `accept_prepared(agent, operation, manifest, master)` after
  capture/pack/upload and before first `COMMITTED`/`LATEST`. The callback receives
  a source-owned receipt: actual file hashes/chunk-list digests, exact frozen
  stamps and a real source-crypto encrypted/authenticated manifest binding.
  `verify_prepared` belongs at each subsequent publication barrier.
- `NativeCaptureReceipt::revalidate` has no service/publication callback. It checks
  source authentication, immutable captured-proof binding, cancellation and
  pinned root/workspace identities, avoiding both a tracker → source receipt →
  service guard → tracker recursion/deadlock and a repeated live-leaf stat walk.
  It does **not** require app data to remain unchanged throughout a long upload.
  Actual before/after capture checks and existing pack/immutable-upload receipts
  remain mandatory; later writes belong to a dirty/pending next generation.
- `prove_reuse` now unconditionally returns false; the cross-operation proof cache
  was removed. Matching stamps/epochs do not exclude mmap writes, even with a
  prior authenticated receipt. Legacy native size/mtime skipping is disabled too.
  Observer loss still forces reconciliation even with a stale controller epoch.
  Exact same-operation checkpoint/segment replay and original receipt recovery
  remain separate authenticated paths, not fresh capture reuse.
- New manifests declare `BestEffort`, top-level `capture_consistency =
  "validated_stable_files_not_application_atomic"`, and nested
  `quicksave_native.consistency = "validated_stable_files"`.
  `has_stable_file_consistency` checks declaration compatibility only; it does not
  authenticate anything. Frozen scopes, file proofs, root authority, receipt MACs,
  manifests and publication checks remain mandatory. Legacy authenticated
  `Snapshot` declarations without the new top-level field remain compatible;
  relabeling a new authenticated manifest does not preserve its receipt.
- `record_metadata` supports anchored directory and confined-relative-link
  observations, retaining full native entry stamps while logical size stays
  zero. Directory evidence has no invented content hash; link evidence binds
  actual target-text hashes and never follows the target. Source selection and
  actual directory/link capture call these hooks; full service/platform acceptance
  remains a separate gate.
- Proof documents reuse the source's existing 512 MiB authenticated metadata
  ceiling; it is not raised. Relative paths have a separate aggregate bound,
  selected nodes/registrations/root handles remain independently bounded.
- The measured workload now installs the metadata-only source coordinator and
  supplies an explicitly fixture-owned restart/gap epoch. Separate small tests
  retain the legacy expected-hash/no-clean-proof guard, verify source crypto,
  publish old verified bytes while retaining a later mutation, and refuse a
  replaced approved root after capture.
  Normal fixture execution is recorded below; full service/IPC acceptance remains
  parent-owned. The Linux mmap regression proves identical stamps/epoch across a
  content change, then checks fresh hash accounting, authenticated commit and
  independent restoration of both old and new revisions. Additional assertions
  reject relabeled manifests and receipt acceptance under a different operation,
  while allowing original-operation acceptance after a later source mutation.

### Additive full-scope and empty/deleted generations

`NativeCaptureSink::full_scope_authority(scope)` defaults to `None`, not successful
omission authority. A full scope requires a retained native
`Arc<dyn NativeFullScopeAuthority>` with required `evidence() -> Result<Value>` and
`revalidate() -> Result<()>`. The service adapter must use
`Tracker::full_scope_evidence(work_id)` and verify the **original** full-capture,
tracking/provider and baseline grants. No IPC document implements this trait.
`NativeFullScopeBinding::from_evidence` computes a compact binding; a hash or a
nonempty grant-shaped JSON object is not authority.
The bridge exports its own platform-neutral `NativeFullScopeAuthority` trait,
`NativeCaptureController::full_scope_authority`, and both associated
`CaptureScope::full_scope_from_evidence` and free `full_scope_from_evidence`
helpers. It retains the original native owner and forwards evidence/revalidation
to the source, rather than turning the compact header into authority. The
Windows facade still needs its owner's matching forwarding implementation.

The source independently:

- Opens every approved root with real no-follow native identities, including
  roots with no indexed children and direct-file approvals.
- Verifies all whole-root frozen metadata and performs one bounded,
  descriptor-anchored inventory, including actual directories and confined links.
  Unknown/special entries, unreadable directories, omitted nodes, root replacement
  and unexpected extra nodes fail explicitly. Manual allowlists never enumerate
  unrelated parent files.
- Binds exact signed live/deleted ID hashes, canonical source AppId, software
  instance and all approved root IDs. Zero nodes are accepted **only** for this
  whole-scope Rust capability. `Some(empty)` in legacy/selected upload requests
  remains invalid.
- Before inheritance filtering, checks every authenticated source-parent key's
  fate: present in the new frozen inventory or in its exact authenticated deleted
  set. Each deletion must match the actual source parent's kind, content/link
  identity and captured Unix metadata. Watcher deletes cannot authorize omissions.
  An incompatible/missing parent is an explicit failure, not an empty bundle.
- Emits ordinary native `ManifestTombstone` entries **exactly** for that frozen
  deletion set, without cloud payload/history deletion or generation retirement.
  A later unchanged empty generation has zero payload packs and no fabricated
  tombstones. Older source manifests/packs remain authenticated and restorable.
  A native config that accidentally enables automatic history convergence is
  rejected before provider I/O; it cannot silently retire older generations.
- Authenticates the complete captured-proof/history digest as well as the actual
  source manifest and regular-file proofs. Actual root metadata is recorded in
  `environment.quicksave_native.full_scope.rootCaptures`, not synthetic file
  entries. Existing NLNE/NLPK formats and metadata mode fields are retained.

Optional `sourceBaseline: {sourceSnapshotId, manifestHash}` in the native evidence
must match the actual authenticated source parent. `manifestHash` is the source
receipt's manifest digest, not a differently reordered JSON reserialization.
Non-latest or incompatible tracker/source baselines currently fail explicitly;
they are not silently merged into deletion authority.

The separate small source-native tests cover one-file deletion, all files and
structural directories deleted, an initially empty real root, unchanged-history
payload reuse, no-Rust-authority/legacy empty rejection, revoked grants, mismatched
source baselines, unreadable/changed directories and selected-file disappearance.
The measured benchmark still selects regular-file fixture nodes in **Custom**
mode; it does not certify full `.app` reconstruction or empty-root restore.
Tombstone application requires a separate native acknowledgement; ordinary
fixture `approve()` explicitly refuses tombstone-bearing manifests. Pure empty
root reconstruction and zero-byte complete-head presentation remain restore/
parent catalog integration gates.

### Authenticated reconstruction layout

Source-native manifests with a software-instance binding contain
`environment.quicksave_native_root_layouts`:

```text
{version:1, platform, app_id, software_instance_id,
 roots:[{logical_root, root_id, role, source_kind, leaf_name}]}
```

`StateAgent::native_root_layouts(app, instance)` derives descriptors from actual
held `NativeRootBindings`. Captures project them to selected logical roots for
Custom coverage; full captures retain every approved root, including genuinely
empty roots with actual root metadata. The descriptor contains no absolute source
path, HOME guess, relative-parent guess or UI-supplied mapping. Basenames use the
shared portable single-component validator and layout root/metadata limits; an
unsupported name/count fails explicitly. Native publication and source receipt
acceptance compare the frame against those held roots, and the real source AEAD
binds its digest plus the entire prepared manifest/proof.

`native_restore_roots` uses the shared
`noland_state_core::native_layout::{native_restore_layout,logical_root_map}`.
Installation-directory roots map to the explicitly chosen destination plus their
actual basename (for example `destination/Isolated Layout.app`), not an opaque
hash folder or host `Applications`. Other roles remain in confined role/root
namespaces. A present malformed descriptor fails; only descriptor-absent legacy
manifests use the files/tombstones-only opaque fallback. Native exact-key restore
selection validates the original descriptor before projecting it.

The synthetic `.app` regression checks actual named-root reconstruction, canonical
AppId versus software-instance binding, forged-frame rejection and preservation
of Custom coverage/no new complete head. It is not discovery, real application
launch/liveness, code-signing or packaging acceptance. Empty-root token validation
and metadata reconstruction still require the coordinated core/restore changes;
neither an empty file list nor a layout descriptor is app-ready authority.

`native_capture_tests.rs` additionally exercises actual
`AgentRpc.handle(StartBackup {mode:"custom", ...})`, managed worker completion,
authenticated committed metadata and absence of a complete head. It runs a child
test harness with a pinned sandbox-local fake helper, synthetic guarded local
session and an in-memory test master key. This is **RPC-mode admission coverage**,
not a provider durability/performance benchmark. Source unit tests require
`noland-storage = { workspace = true, features = ["native-test-runtime"] }` as a
test-only dependency. Child environment, output, object sizes and deadlines are
bounded; no real helper/account/configuration fallback is allowed.

### Actionable integration priorities

1. Preserve source receipt and service publication integration without claiming
   it proves fresh zero-read reuse. Broad captures must reread all selected files;
   a genuine one-file selection reads that file. Any future unchanged-file read
   avoidance requires independent current-content or writer-exclusion/write-audit
   proof, including mmap coverage. Keep same-stamp/no-event regressions.
2. Remove duplicate content hashing across tracker/service/bridge **by consuming
   actual source receipts**, not by relaxing evidence requirements. Add counters
   for the tracker/bridge and staging physical reads; current source logical hash
   counters cannot prove total read amplification.
3. Make browse/status/frozen-plan handles opaque and revision-bound end to end.
   Extend the 250k DB-only test through the real service/IPC adapter; the source
   projection passing does not certify that adapter.
4. Run the parent-owned Rust tests and benchmark after wiring, plus source
   resource/cancellation/retry/fault suites. Measure provider-specific metadata
   batching/streaming only in a separately authorized isolated provider fixture.
5. Preserve the pinned upstream snapshot and original notices. New files here
   are GPL-3.0-only pending the existing GPL/MIT owner/license review. Update
   active-fork provenance accounting through the coordinator, not the reference.

## Recorded validation status

- Python benchmark-helper unit tests exercise containment, bounded output,
  provenance/schema checks and counter gates. Their synthetic report dictionaries
  are explicitly test data, **not native performance results**.
- Scoped Linux host integration validation used the existing Rust/Cargo 1.100.1
  toolchain/cache, offline/locked, one test thread and the shared
  `shared-storage/target`. Each invocation had a **180-second** external timeout.
  Sizes were inspected before execution; about 3.9 GiB of scratch space was
  available. The ignored 64–256 MiB benchmark was never executed.
- Before changes: **16 passed, 5 failed, 1 ignored** (26.29 s test execution;
  26.62 s build). All five failures were stale zero-read expectations: unchanged
  same-epoch capture, observer-loss precondition, exact-name history,
  installation-identity history and single-deletion history.
- After changes: **22 passed, 0 failed, 1 ignored** (32.54 s test execution;
  2.60 s build). Exact reread/file-count assertions replaced the stale expectations;
  existing dedup, content/authentication, tombstone/history, root replacement,
  mutation-pending, marker-order and publication-refusal checks remain. The added
  mmap test uses the actual source/provider/restore fixture, not fabricated metrics.
- No remaining failures in this integration target. Existing dependency/workspace
  warnings remain outside scope. This does not clear the separately documented
  all-app/cache-policy failure in [NATIVE-CAPTURE-PARITY.md](NATIVE-CAPTURE-PARITY.md),
  whose suite was not rerun here. The benchmark runner's strict zero-read parity
  gate remains incompatible with correctness-required fresh full hashing; neither
  that runner nor provenance artifacts were modified.
- Scoped host `rustfmt --edition 2021 --check` and `git diff --check` passed.
  No Docker, network, live state, real credentials, or no_land/upstream edits.

Exact command from `QuickSave` (same command before and after edits):

```sh
umask 077
CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache \
RUSTC=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/rustc \
CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/shared-storage/target \
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo test \
  --locked --offline --manifest-path shared-storage/Cargo.toml \
  -p noland-testkit --features noland-state-agent/native-host \
  --test native_optimized_pipeline -- --test-threads=1
```
- No live-provider speedup, total physical-read reduction, peak RSS, source-native
  Windows/Linux acceptance, native packaging, code-signing, launch reconstruction
  or full optimized product completion is claimed.
