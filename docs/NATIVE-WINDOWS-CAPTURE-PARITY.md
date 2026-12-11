# Windows native capture parity — source-derived changes and validation

## Source and ownership

Reference: No Land `6054cdf4d6223488f19a9a07ad10557b0b102b9f`, read directly from
`Documents/no_land/state-agent/crates/noland-state-agent/src/`:

- `docker_upload.rs`: authenticated inherited chunk lengths, referenced pack
  record extents and missing/truncated pack rejection.
- `docker_upload/filesystem.rs`: bounded parallel readers, direct anchored
  FastCDC/BLAKE3 capture, small-file hashing, growth rejection before retaining
  chunks, read/retained-byte diagnostics and before/after identity checks.
- `docker_upload/tracking.rs`: launch-lock and write-audit reconciliation, dirty
  paths (including previous rename paths), coverage/loss gates, and restrictions
  on metadata-based reuse. Native notify epochs do **not** establish these proofs.

The source checkout HEAD matched the reference; the three files had no diff
against it before and after the work. Its worktree remained clean. No source,
upstream, Docker facility, live state, credential vault or remote provider was
modified or exercised.

Owned source changes are limited to
`crates/quicksave-noland/src/windows/{pipeline.rs,pipeline_tests.rs,plan.rs,capture.rs}`
and this document. Existing dirty changes were retained. Validation artifacts
are under the distinct `target/windows-capture-parity*` directories. The parent
owns provenance/digest manifests; this is an incremental adaptation, not a claim
that the entire fork was rebased. Existing notices are retained; additions are
GPL-3.0-only.

## Changes

### Direct capture and scheduling

The existing streaming CAS waves, FastCDC parameters, encrypted zstd NLPK packs,
bounded codec/provider queues, durable pack receipts and publication gates remain
in place. No replacement upload architecture was introduced.

- New operation headers freeze `DirectV3 { max_files }` reader-sized ranges.
  Small apps no longer necessarily put all their files in a single reader range.
  Ranges still obey byte limits and never cross a 1,024-file receipt batch.
  Retry reads the frozen layout instead of repartitioning for a new worker budget.
  Missing layout fields and existing V1/V2 headers retain their original ranges.
- `DirectReader` caps reads at the frozen file size plus one byte. Small files
  retain the bounded, reusable small buffer and single BLAKE3 digest used as both
  file and sole chunk hash. Larger files use the existing streaming chunker.
- Chunk callbacks reject cumulative growth **before** retaining excess bytes.
  Truncation, cancellation/callback errors and size overflow fail closed. The
  held-handle/root/path pre/post verification, hard-link rejection and exact
  manifest-size/hash checks are retained. A partial immutable wave is not a
  committed file or application snapshot.

### Reuse and retry safety

- Metadata-only plans no longer reuse cross-operation content from matching
  native stamps and notify epochs. They reread/hash their selected files; valid
  inherited chunks can still avoid CAS retention, packing and upload.
- Legacy hash-qualified plans retain their existing full stamp/hash/root and
  software-instance checks. Same-operation authenticated complete receipts still
  replay without a source read; this is separate from cross-operation reuse.
- Old metadata-only operations with **nonempty `unchanged.enc` hints** now stop
  before loading prepared output. Those operations may already contain receipts
  produced from insufficient reuse evidence, and the old format cannot reliably
  distinguish them from zero-wave small-file batch members. Start a new frozen
  revision; the old ciphertext/journal is neither silently rewritten nor deleted.
  Old operations without those hints remain eligible for exact receipt replay.
- `reuse_epoch` remains in the authenticated plan/controller API for compatibility,
  explicitly documented as uncertainty metadata rather than content proof.

### Inherited pack integrity

Windows already checked every referenced pack's existence and highest referenced
extent before accepting capture/publishing metadata. This remains bounded by the
provider's download concurrency (at most eight stats), not one request per file.

The final integration uses the pinned source's shared `PackIndexEntry::record_end`
for minimum offsets, nonce/tag lengths and checked arithmetic. Native callers
additionally validate canonical pack UUIDs and the active fork's chunk/pack ceilings. Fresh capture
rejects a reused chunk's mismatched authenticated plaintext length before skipping
CAS retention. Missing or truncated packs stop publication; this does not silently
repair a broken parent or widen the frozen operation.

### Diagnostics

`OperationProgress.detail_json.local_capture` records attempt-local logical I/O:

- `read_bytes`: successful source reads, including a growth sentinel and reads
  preceding an eventual capture failure; not completed-file sizes.
- `retained_bytes`: newly retained CAS payload bytes reported by the lease, not
  device writes, ciphertext bytes or total retained-disk usage.
- `inherited_chunk_bytes`: captured chunk occurrences already covered by the
  inherited/resumed index; repeated occurrences are counted.
- `completed_receipt_bytes`: file bytes recovered from completed operation-local
  receipts without fresh reads.
- `hash_reuse_bytes`: bytes reused by the legacy hash-qualified file path.

Counters update at throttled file/wave progress points and after the capture
producer drains. A retry using `prepared.enc` retains the earlier capture record
rather than pretending it performed a fresh capture. Existing progress identity
fields are preserved. These are diagnostics, not a claimed speed benchmark.

Windows download now forwards the actual `PipelineReport.io` to the existing
`OperationProgress.detail_json.pipeline.io` location. Independent native completion,
destination identity and credential checks still run; telemetry is not completion
authority. The status/UI projection lives outside this ownership scope and does
not yet expose these added details.

## Validation

All commands ran from `Documents/QuickSave`, offline, with two Cargo jobs and
bounded tool timeouts (180 seconds for Cargo, 10 seconds for formatting/diff).
No dependency/tool download or Docker fallback was used.

### Windows compilation

Final command, passed (test targets compiled/type-checked; **not executed**):

```sh
env CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache RUSTC=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/rustc CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/windows-capture-parity CARGO_BUILD_JOBS=2 CARGO_PROFILE_DEV_DEBUG=0 CC_x86_64_pc_windows_gnu=/home/macm/Documents/QuickSave/target/host-validation-tools/mingw/usr/bin/x86_64-w64-mingw32-gcc-win32 AR_x86_64_pc_windows_gnu=/home/macm/Documents/QuickSave/target/host-validation-tools/mingw/usr/bin/x86_64-w64-mingw32-ar PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/mingw/usr/bin:/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked -p quicksave-noland --tests --target x86_64-pc-windows-gnu
```

Warnings remain in existing workspace/dependency code, including unused imports,
private interfaces, deprecated atomics and legacy restore dead code. They were
not changed outside this task's ownership.

New/extended Windows fixtures cover epoch-only reuse rejection, refusal of
ambiguous old retry hints, authenticated zero-read receipt replay, exact capture
counters, pre-retention inherited-length rejection, absent/one-byte-truncated/
second-missing packs, malformed record bounds, and durable progress-detail
preservation. Windows handle/CAS/pack fixtures are compile-checked only here.

### Portable helper execution on Linux

An isolated, generated validation harness at
`target/windows-capture-parity/host-harness` contains **verbatim excerpts** from
the final owned sources: header/layout definitions, `CaptureIo`, `CountedReader`,
`DirectReader`, `referenced_record_end`, the existing sanitized `source_error`,
and six adjacent portable tests from `pipeline_tests.rs`. It links the real
shared-storage crates; it does not emulate Windows filesystem authority.

Final command, **6 passed, 0 failed**:

```sh
env CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache RUSTC=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/rustc CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/windows-capture-parity-host CARGO_BUILD_JOBS=2 CARGO_PROFILE_TEST_DEBUG=0 /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo test --offline --locked --manifest-path target/windows-capture-parity/host-harness/Cargo.toml --lib -- --test-threads=2
```

Executed tests: legacy layout compatibility, direct range/retry boundaries, exact
FastCDC/chunk/file hashes versus `ChunkFileReader::chunk_open_file`, perpetually
growing input admission, truncation/callback failure, and malformed pack bounds.

The first harness invocation lacked a lockfile and failed offline resolution on
yanked `pin-project-lite 0.2.17`. Seeding its temporary lockfile from the existing
workspace `Cargo.lock` resolved this; the workspace lockfile was not edited.
The final locked invocation used refreshed source excerpts and passed.

Formatting and whitespace validation:

```sh
target/host-validation-tools/rust/bin/rustfmt --edition 2021 --config skip_children=true crates/quicksave-noland/src/windows/pipeline.rs crates/quicksave-noland/src/windows/pipeline_tests.rs crates/quicksave-noland/src/windows/plan.rs crates/quicksave-noland/src/windows/capture.rs
git --no-pager diff --check -- crates/quicksave-noland/src/windows/pipeline.rs crates/quicksave-noland/src/windows/pipeline_tests.rs crates/quicksave-noland/src/windows/plan.rs crates/quicksave-noland/src/windows/capture.rs docs/NATIVE-WINDOWS-CAPTURE-PARITY.md
```

## Remaining gates and parity limits

- There is no Windows runtime/Wine available here. Native Windows execution,
  real filesystem race coverage, full upload/download integration, packaging
  and provider acceptance remain unverified. Linux excerpt tests do not satisfy
  those gates.
- No native equivalent of Docker's launch-lock/write-audit/mmap coverage was
  invented. Metadata-only unchanged-file zero-read optimization is deliberately
  unavailable until a real proof protocol exists. Chunk-level dedup is retained.
- Existing metadata/document limits and bounded payload queues remain; no
  constant-memory whole-inventory or bounded aggregate retained retry-disk claim
  is made. Durable retained artifacts are not automatically garbage-collected.
- Capture is validated stable-file capture, not an app-wide atomic snapshot.
- UI diagnostic projection remains outside this change. Final integration records
  source provenance and task-owned fork digests; see [LIVE-PIPELINE-PORT.md](LIVE-PIPELINE-PORT.md).
- After helper centralization, Windows test-target cross-check passed again for
  `quicksave-noland`, `quicksave-tracking`, and `quicksave-observation`. The earlier
  six-test excerpt harness predates that small helper deduplication; it is not a
  final Windows runtime result.
