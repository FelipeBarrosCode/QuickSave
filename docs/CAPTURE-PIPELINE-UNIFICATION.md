<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Native operation capture-pool unification — 2026-12-07

## Reference and scope

Read-only source: `no_land` HEAD
`6054cdf4d6223488f19a9a07ad10557b0b102b9f`, specifically
`docker_upload.rs` and `docker_upload/{filesystem,tracking}.rs`.
The source's bounded producer of opened files, parallel direct FastCDC/BLAKE3
readers and downstream chunk collection inform this adaptation, rather than
merely the older StateAgent snapshot-copy algorithm. Reference files were not
modified.

Only CAS, StateAgent, the Windows pipeline/tests, and this report were edited.
Existing dirty work was preserved. Provenance manifests, watchers, service/API
contracts and the parent's retry-storage design remain outside this change.
No Docker, network, credentials, live application data, upstream edits or commits.

## Final production architecture

The earlier **per-range producer implementation has been removed**. Both streaming
native production paths now instantiate one operation-owned `HeldProducer` from
`shared-storage/crates/noland-cas/src/held.rs`:

```text
frozen range workers identify their next unreceipted file ID
                |
        bounded shared request queue
                |
       ONE native held-file producer
                |
       bounded shared tagged held-work queue
                |
        parallel range-affine readers
                |
    shared CAS DirectReader: FastCDC/BLAKE3
                |
 existing chunk collection / packing / upload / authenticated publication
```

This is a demand-driven adaptation of Docker's file producer. It does not
re-enumerate selection or let worker scheduling alter authenticated identities.
Each active reader has at most one outstanding request, and **all** requests and
held jobs share operation-level queues. There are no per-range queues, producer
threads or per-request threads. The shared held queue routes by immutable file
index; range workers consume their original file order. Producer open order may
interleave across ranges without changing small-file wave ownership or receipts.

`HeldProducer` owns and joins the producer thread. `HeldQueue::cancel` discards
queued descriptors and wakes all waiters. Producer errors propagate to workers;
producer panic, worker error/unwind, external cancellation and poisoned-lock
shutdown fail closed. Cancellation is checked during bounded waits. An OS open
already in progress cannot be forcibly interrupted; shutdown joins it rather
than detaching filesystem work.

`shared-storage/crates/noland-cas/src/direct.rs::DirectReader` remains the common
fresh reader: frozen-size-plus-one ceiling, small-file single BLAKE3 hash,
FastCDC/BLAKE3 streaming, growth rejection before retention, chunk-count limit,
exact size completion, callback errors, reusable workspace and actual logical
read accounting. Native identity checks remain the adapters' responsibility.

### Unix production

`backup/capture_pipeline/streaming.rs::capture_workers` constructs exactly one
shared producer for all admitted reader threads. The producer opens through
`open_regular_nofollow` and checks the frozen identity. Workers dequeue the held
file, recheck its identity, read it through the shared reader, and retain existing
post-read descriptor/path-generation checks before a file receipt. Chunk
callbacks still feed durable segment collection, pack preparation and upload.

Completed authenticated receipts are processed before any source request. The
strengthened regression uses four files, two original ranges and two readers:
first capture reads exactly four MiB, with one producer open plus the required
post-read path check per file; retry after replacing all source contents performs
**zero source opens, zero fresh reads and zero prefix reads**.

The macOS native path uses this Unix implementation, but macOS compilation and
execution were not available here.

### Windows production

`windows/pipeline.rs` constructs one `Capture::source_pool` per operation and
passes clones of its shared queue to every reader. The producer uses
`capture::read_source_payload` under approved `SafeRoot` authority. Readers retain
held-handle/path validation before and after capture. `batch_from` preserves the
original range order, `SmallBatch` owner, file indices and wave numbers. The
former independent direct-reader algorithm remains replaced by the CAS helper.

Windows small-file capture and authenticated-receipt replay fixtures now invoke
the **same `source_pool` constructor** as production, not a private per-range
producer or synchronous-open substitute. Receipt replay uses an empty source-root
map and checks zero reads. These fixtures were cross-compiled, not run on Windows.

### Non-streaming compatibility path

Unix `backup.rs::hash_one_file` shares `DirectReader`, transferring its reusable
workspace in and back out. The non-streaming legacy outer job scheduler is not
converted to the operation queue. Test-only direct journal fixtures also retain
a synchronous opener; production streaming always supplies the shared queue.

## Resource admission (implemented, not merely documented)

- One producer stack is explicitly fixed at **256 KiB per operation**.
- A conservative **4 KiB per outstanding slot** charge covers bounded queue/control
  storage. Oversized inline job representations are rejected before spawning.
- Both native budget paths charge
  `BACKUP_MEMORY_PER_WORKER + MEMORY_OVERHEAD_PER_WORKER` before calling
  `WorkerResources::cpu_workers`; overhead is 256 KiB + 4 KiB. Charging the one
  producer stack per preparation worker is deliberately conservative.
- `held::Admission::new` independently checks, before pool allocation:
  `readers * (original reader workspace + 4 KiB) + 256 KiB <= admitted memory`.
  Overflow, zero/excessive reader counts and insufficient memory are errors.
- Queue capacity is **readers**, tighter than Docker's `readers * 8`. Outstanding
  requests, in-progress open and ready jobs jointly obey this queue limit.
- The held-source descriptor reservation is **2 * readers + 1**, capped at 256;
  reader admission is capped accordingly. This bounds queued/producer/active
  source payload handles, not every process descriptor. Approved roots/ancestor
  traversals, legacy CoW views, CAS, database and provider handles remain separate.
- Existing memory-pressure/progress-floor policy is retained. These are explicit
  admission reservations, not a claim of a measured RSS bound or speedup.

Unix's saved `Budget` still serializes only existing worker counts; replay is
readmitted against current resource limits without repartitioning frozen ranges.
Windows similarly applies current pool admission without rewriting old headers.

## Compatibility and separation from #4

No remote format or journal schema changed. Existing readers remain for Windows
V1/V2/DirectV3 layouts and wave receipts, Unix frozen ranges/native-direct policy
and authenticated segment prefixes, and CAS legacy paths/versioned slice seals.
No authenticated header, range identity, file/wave identity or existing receipt
is relabeled/repartitioned. Small-file grouping stays deterministic within the
original range. Existing rejection of ambiguous Windows `unchanged.enc` hints is
unchanged.

Fresh native capture still reads/hashes content. No notify/stamp-only reuse proof
was introduced. Native root authority, original frozen selections, receipt MACs,
manifest authentication, publication guards and additive history remain intact.
This is validated stable-file capture, not application-wide atomicity.

Unix partial-prefix replay deliberately retains `PrefixReader` and the legacy
chunk-reader compatibility path. Fresh shared-reader output still enters the
existing durable retry records. **There is no structural dependency on #4 for
the shared operation queue implemented here.** Removing retained CAS prefix
bytes, changing replay references, or making capture disposable *does* require
the separate retry-storage design. None of that redesign or artifact/history
deletion was implemented here.

## Remaining differences and acceptance gates

- One operation producer/shared held queue now exists in both production native
  streaming paths. Native selection is still a frozen authenticated index rather
  than Docker's fused traversal. Tagged jobs retain range affinity rather than
  assigning every next file to an arbitrary worker. This is intentional identity
  compatibility, not a remaining per-range producer topology.
- Windows waves and Unix segment receipts remain distinct downstream adapters.
  The non-streaming legacy scheduler is unchanged. This is not a wholesale
  replacement of the outer upload coordinators.
- Docker writer-exclusion/write/mmap audit, zero-read fresh metadata-only reuse,
  disposable retry retention and aggregate retained-disk parity remain absent.
- Windows runtime, macOS build/runtime, power-loss, packaging, real providers and
  throughput acceptance remain unverified. No performance claim is made.

## Final validation

All commands used cached host tools, offline, two Cargo jobs and bounded tool
runtime (180 seconds per Cargo invocation). Common environment:

```sh
umask 077
export CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache
export RUSTC=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/rustc
export CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/capture-unification-validation
export CARGO_BUILD_JOBS=2
export CARGO_PROFILE_TEST_DEBUG=0
export CARGO_INCREMENTAL=0
```

Using `target/host-validation-tools/rust/bin/cargo`:

```sh
cargo test --manifest-path shared-storage/Cargo.toml -p noland-cas --offline --locked --lib -- --test-threads=2
TMPDIR=/dev/shm cargo test --manifest-path shared-storage/Cargo.toml -p noland-state-agent --features native-host,noland-storage/native-test-runtime --offline --locked --lib backup::preparation -- --test-threads=2
TMPDIR=/dev/shm cargo test --manifest-path shared-storage/Cargo.toml -p noland-state-agent --features native-host,noland-storage/native-test-runtime --offline --locked --lib backup::capture_pipeline -- --test-threads=2
TMPDIR=/dev/shm cargo test --manifest-path shared-storage/Cargo.toml -p noland-state-agent --features native-host,noland-storage/native-test-runtime --offline --locked --lib native_capture -- --test-threads=2
cargo check --offline --locked -p quicksave-noland --tests --target x86_64-pc-windows-gnu
```

Windows additionally uses `CARGO_PROFILE_DEV_DEBUG=0`, cached MinGW
`CC_x86_64_pc_windows_gnu=.../host-validation-tools/mingw/usr/bin/x86_64-w64-mingw32-gcc-win32`,
`AR_x86_64_pc_windows_gnu=.../host-validation-tools/mingw/usr/bin/x86_64-w64-mingw32-ar`,
and cached MinGW/Rust binaries prepended to PATH. No tool installation occurred.

Results:

- CAS: **41 passed** on the regular host temporary filesystem. Nine shared
  reader/pool tests cover exact chunk parity, growth/truncation, callback/chunk
  limits, explicit resource admission, multiworker original-ID order and exactly
  one opening thread, no duplicate opens, bounded live work, producer error/panic,
  full-queue cancellation, consumer error/unwind joining, and poisoned-lock shutdown.
- Native preparation budget: **7 passed**.
- Capture pipeline: **49 passed**, including multi-range zero-read/open receipt
  replay, pre-EOF upload, corruption rejection, joined cancellation, frozen replay,
  dedup/restore, growth checks and deterministic small-file grouping.
- Native capture: **9 passed**, including original receipt recovery, mmap/stamp
  reuse rejection and publication proof checks.
- Final Windows GNU test-target cross-check passed. **Not Windows execution.**
- Scoped whitespace/conflict checks passed.

### Validation environment failures retained in this report

The first operation-pool capture run hit host disk exhaustion: **28 passed,
21 failed**, with disk-budget errors (about 28 MiB free versus the existing
64 MiB safety margin). A later incremental rebuild failed with `ENOSPC`.
Safety checks were not relaxed. `cargo clean --offline --manifest-path
shared-storage/Cargo.toml --target-dir
/home/macm/Documents/QuickSave/target/capture-unification-validation` removed only
this task's disposable validation target (1.4 GiB), followed by a successful
non-incremental rebuild. Larger synthetic StateAgent fixtures use `TMPDIR=/dev/shm`;
these tests do not establish physical-disk crash durability.

A full CAS run on tmpfs was **40 passed, 1 failed** in the unchanged
`prefetched_bytes_cannot_hide_a_changed_or_truncated_container` fixture. Its cause
was not established; do not claim tmpfs-wide CAS acceptance. The complete final
CAS suite passed all 41 tests on the regular host temporary filesystem. No CAS
container verification or fixture was weakened to obtain that result.

Earlier per-range-prototype compile/diagnostic issues are superseded by the final
shared-pool builds above. No current `direct.rs` compilation failure remains.
