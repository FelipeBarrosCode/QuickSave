# Unix native capture parity — implementation and validation

## Source and write boundary

Reference: No Land commit `6054cdf4d6223488f19a9a07ad10557b0b102b9f`,
read directly from `Documents/no_land/state-agent/crates/noland-state-agent/src/`:

- `docker_upload.rs`: authenticated parent/index reuse, chunk-length checks,
  reused-pack existence/extent verification, sorted manifest assembly.
- `docker_upload/filesystem.rs`: bounded parallel readers, direct anchored
  FastCDC/BLAKE3 capture into leases, before/after identity and size checks.
- `docker_upload/tracking.rs`: dirty paths (including previous rename paths),
  launch-lock/write-audit coverage, uncertainty/baseline gates, and captured
  identity requirements for reuse. A notify epoch alone is NOT that proof.

The source checkout HEAD matched that commit and the three reference files had
no diff against it. No source/upstream files, Docker facilities, live application
state, real credentials, or remote providers were modified or used.

New adaptations/tests are GPL-3.0-only. Existing notices are retained. The active
fork still includes its earlier e81238a-derived implementation; this is an
incremental port against actual 6054cdf4 code, not a claim that the whole fork was
rebased to that revision.

Edits are limited to `shared-storage/crates/noland-state-agent/**` and this
file. Existing dirty session-storage, RPC test, and session-upload diagnostic
changes were retained. No changes to Windows capture, restore/watchers, shared
library APIs, `SOURCE.json`, or `FORK-CHANGES.sha256.json` were made.

## What changed

### Capture/hash/bundle/upload

The fork already had bounded reader/codec pools, streaming pre-EOF segment
receipts, zstd encrypted packs, rolling provider upload admission, immutable
pack receipts and authenticated resumable journals. Those paths are retained.

- `backup.rs` freezes `native_direct` on new Unix native hash jobs. Missing fields
  in old journals default to the legacy behavior. Direct jobs consume the held
  no-follow file descriptor through `ChunkFileReader` and retain chunks in the
  streaming CAS lease; the non-journal path no longer copies an entire large file
  before hashing. `hash_one_file` now supplies its original pre-read size through
  an explicit checked size-plus-one `Read::take` ceiling, independently of any
  later metadata observation. Its chunk callback checks cumulative bytes before
  cancellation callbacks, inherited/remote reuse, or CAS retention. Existing
  pre/post stamp, native receipt, and publication gates still apply.
- `backup/capture_pipeline.rs` partitions new native jobs into worker-sized ranges
  even for apps below the 1,024-file batch ceiling. Previously a small app could
  be entirely serialized in one range. The ranges are frozen once; restart and
  reduced resource admission do not repartition retry identities.
- `backup/capture_pipeline/streaming.rs` uses the same direct descriptor policy
  instead of attempting per-file CoW snapshots for these native jobs. Large
  input/replay streams are capped at the frozen size plus one byte; the chunk
  callback rejects excess bytes before retaining them. File completion still
  requires unchanged descriptor/path identity and exact size.
- FastCDC parameters, BLAKE3 file/chunk hashes, small-file behavior, small
  save/secret pack grouping, compression/encryption and upload concurrency limits
  are not replaced. The regressions compare exact chunk sequences and restore
  the resulting encrypted packs, including cross-range duplicate content.

### Unchanged reuse and publication

- **Correctness correction after integration review:** the earlier stamp/epoch
  cross-operation reuse gate was insufficient. A shared mmap store can change
  content without changing the full stamp or notify epoch. The cross-operation
  `ReuseProof` cache and its receipt-acceptance seeding have been removed.
- `native_capture::prove_reuse` now returns false: its API carries no independently
  captured current content hash or real writer-exclusion/write-audit capability.
  Matching old hashes, timestamps, ctime, epochs and absence of dirty events are
  not substitutes. No fake audit or capability is added.
- The legacy size/mtime fast path is also disabled for **all native captures**,
  including native selections without a metadata-frozen receipt. Every fresh
  native operation reads/hashes its selected regular files. Unchanged chunks are
  still deduplicated against authenticated locations after that read; the regression
  observes a full source read with zero new packed bytes for unchanged content.
- Same-operation authenticated segment/checkpoint replay, original source receipt
  recovery and frozen ciphertext retries retain their separate exact-proof paths.
  Epoch fields remain serialized for legacy proof compatibility, not reuse authority.
- `backup/native_parity.rs` checks authenticated remote chunk identity/length and
  checked pack record extents. Before native receipt acceptance/publication, it
  verifies that reused packs still exist and cover all referenced records. The
  check batches through the existing repository inventory API, not per-file
  remote requests. The legacy native no-op path checks reused packs too.
- Newly uploaded packs retain their existing immutable upload receipt checks.
  Root authority, selected-node completeness, receipt MACs, frozen retry identity,
  publication guard, COMMITTED marker and catalog ordering are unchanged.

### Native wire consistency

New native manifests use `ConsistencyKind::BestEffort`, as the live Docker path
already does, plus `environment.capture_consistency =
"validated_stable_files_not_application_atomic"`. The existing nested
`quicksave_native.consistency = "validated_stable_files"` remains descriptive.
The per-file internal `HashResult` stability flag is not an app snapshot claim.

`native_capture::accept_prepared` and `resume::reattach_original_capture` accept
this declaration only within their existing exact source proof, frozen scope,
selected-node, root layout, stamp/content and manifest-authentication checks.
Unstable or missing per-file proofs still fail. A label alone is never authority.
The new public `native_capture::has_stable_file_consistency` helper checks only
wire declaration compatibility; consumers must retain all authentication checks.

Already authenticated legacy `Snapshot` manifests without the new top-level
non-atomic declaration remain readable/replayable, without rewriting their hashes
or MACs. Relabeling an existing authenticated manifest fails receipt verification.

**Bridge integration completed by the parent:** both Unix completion gates now
use `has_stable_file_consistency` alongside their authentication checks. This was
confirmed by read-only inspection. The parent reports `quicksave-noland`: **81
passed, 2 ignored**, and service capture integrations: **8 passed**. Those external
suites were not rerun in this scoped pass; see “Parent compatibility integration”
below. These results do not claim live-provider or packaging acceptance.

### Counters

Streaming `read_bytes` now counts bytes actually read from the current source
(or the legacy snapshot input), not completed-file receipt sizes. The added
`replay_read_bytes` counts verified CAS prefix bytes fed back through hashing;
`completed_receipt_bytes` counts completed content recovered without fresh reads.
These are logical I/O counters, not physical device reads or speed benchmarks.
Existing operation-wide logical `bytes_hashed` metrics are not redefined here.

## Host validation (Linux)

Cargo was absent from PATH, but existing host tools were located at
`target/host-validation-tools/rust/bin/` (Cargo/Rust 1.100.1), with an offline
registry cache at `target/host-validation-tools/cargo-cache`. System Rust 1.97.1
was also found; the tests below used the former. No tool download was needed.

From `Documents/QuickSave`, the command form used was:

```sh
umask 077
CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache RUSTC=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/rustc /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo test --manifest-path shared-storage/Cargo.toml -p noland-state-agent --features noland-storage/native-test-runtime --lib --offline native_parity -- --test-threads=2
```

The same command was run with these test filters:

| Filter | Result |
| --- | --- |
| `native_parity` | 12 passed in the final growth-bound pass: previous correctness regressions plus never-ending input/overflow ceiling, repeated-growth rejection before CAS or inherited reuse, and empty/small-file representation parity |
| `backup::capture_pipeline` | 49 passed in the final growth-bound pass, including pre-EOF uploads, cancellation, corrupt receipts, bounded admission, resume and encrypted restore round-trips |
| `native_capture` | 9 passed after correctness revision; includes original receipt restart/recovery and isolated native custom RPC |
| `native_capture` with `--features native-host,noland-storage/native-test-runtime` | 9 passed again in the final growth-bound pass, including the mmap regression under the actual native-host feature |
| `backup::` (earlier port, before correctness revision) | 138 passed, 1 failed, 1 ignored (opt-in scale measurement); not rerun wholesale in the correction pass |
| `backup::tests::cache_policy_include_exclude_include_roundtrip_preserves_sources_and_state -- --exact --test-threads=1` | Same failure reproduced in isolation: `Invalid("complete backup contains no application files")` in the all-app stage |

The all-app/cache-policy failure is unresolved. A read-only source comparison to
committed HEAD `fc6262429384c22c35192109efdee335dad19a19` found exact matches for:

- `run_backup_all` in `backup.rs`.
- `cache_policy_include_exclude_include_roundtrip_preserves_sources_and_state`.
- `validate_empty_complete` in `native_capture.rs`, including the reported error.

These method/test bodies predate this work, but surrounding capture behavior and
the already-dirty starting tree also matter. No isolated execution of that exact
starting tree was performed. **Pre-task failure status therefore remains unknown**;
source equality alone does not prove the failure already occurred. No user files
were overwritten/reset and no baseline worktree was created. The failing behavior
was not changed to make validation pass. Do not describe the broader suite as green.

The mmap regression uses a temporary Linux 64-bit shared mapping. It dirties the
page before the baseline, stores new bytes through the still-writable mapping,
asserts identical complete stamps and matching epoch tags, then verifies that the
next operation reads/hashes and commits the new content as BestEffort. It adds no
production dependency or writer-audit claim. A test-only compile attempt initially
used unavailable `libc` imports; the final fixture uses the narrow Linux mmap ABI.

An initial test build without `noland-storage/native-test-runtime` failed because
the existing native RPC test calls a feature-gated test helper. Enabling that
existing feature is required for these crate tests. An initial new fixture failed
the native SQLite 0700-directory check; only the isolated fixture permissions
were corrected. The production permission check was not relaxed.

New tests were formatted with the host `rustfmt --edition 2021`; scoped
`git diff --check` passed. All three new state-agent Rust files were checked to
start with the exact `// SPDX-License-Identifier: GPL-3.0-only` line. Tests use
temporary application roots, generated keys
and local providers. No Windows/macOS packaging or live-provider acceptance is
claimed.

## Remaining parity limits / parent handoff

1. **Journal disk retention is not Docker retention parity.** Docker can discard
   authenticated remote chunks before CAS retention because it recaptures a
   disposable snapshot. QuickSave's durable streaming journal still retains
   chunks needed for exact prefix replay, then deduplicates before packing/upload.
   The non-journal native direct path already skips inherited/remote chunks before
   retention. Removing streaming retained bytes requires an authenticated remote
   reference/replay protocol across CAS/storage, outside this write scope; this
   port does not weaken retry guarantees to simulate that optimization.
2. **Stable-file checks are not app-wide atomicity or writer exclusion.** New
   wire manifests now report BestEffort. Metadata checks cannot rule out every
   concurrent mmap mutation during a read. No app freeze/launch lock or Docker
   runtime ownership system was transplanted. The parent has integrated the
   required external completion compatibility checks and reports passing bridge
   and service capture tests.
3. **Tracking integration remains native.** No Docker inotify/launch-write-audit
   subsystem was installed. Matching native stamp/epoch tags never authorize
   fresh zero-read content reuse. Native watcher coverage/dirty-during-upload
   behavior remains owned by the tracking workstream. Any future zero-read
   optimization needs a real independent content or writer/audit capability.
4. **Cross-library helper integrated:** the source's `PackIndexEntry::record_end`
   is now shared by Unix and Windows callers through `noland-pack`. Callers retain
   the fork's stricter chunk/pack ceilings. The pack library suite passes 13 tests.
5. **Audit metadata integrated:** `shared-storage/SOURCE.json` records the live
   source commit and hashes. Task-owned fork digests were updated without blessing
   unrelated stale records. See [LIVE-PIPELINE-PORT.md](LIVE-PIPELINE-PORT.md) for
   the repository-guard limitations.
6. No benchmark improvement, constant-memory whole inventory, zero filesystem
   walks, full Docker feature parity, or cross-platform acceptance is asserted.
   Selected metadata remains bounded by the existing native scope/document limits;
   payload buffers, active handles and queues remain resource-admitted.

## Parent compatibility integration

The parent replaced the blanket BestEffort rejection in both
`NativeEngine::verify_capture_completion` and
`NativeEngine::authenticate_batch_completion` in
`crates/quicksave-noland/src/batch_control.rs` with
`native_capture::has_stable_file_consistency(&manifest)`. Read-only inspection
confirms both call sites preserve their surrounding exact identity, selection,
manifest-authentication and receipt checks. The helper is not an authentication
API. Parent-reported validation: `quicksave-noland` **81 passed, 2 ignored**;
service capture integrations **8 passed**. This agent did not rerun those suites
or edit those out-of-scope consumers. No Windows changes were made here.

Final integration replaced the duplicated format arithmetic with the shared
source `PackIndexEntry::record_end`; native resource ceilings remain in the callers.
