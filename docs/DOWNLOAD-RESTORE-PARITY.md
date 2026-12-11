<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Download/restore parity — pinned live No Land source

## Provenance and scope

Read-only source: `Documents/no_land`, HEAD verified as
`6054cdf4d6223488f19a9a07ad10557b0b102b9f`. This is a focused update of the
active native fork, not a replacement of QuickSave's existing safety work.
The original notices/manifests remain unchanged; the inherited license conflict
still requires owner review. New QuickSave additions are GPL-3.0-only.

Compared actual source/target diffs and the source delta from the original
`e81238a7536aae201540956ce76981364fd36595` snapshot. Source paths below are
relative to `Documents/no_land`:

| Source | Disposition |
| --- | --- |
| `state-agent/crates/noland-restore/src/pipeline.rs` | Ported separate durability admission, aggregate memory accounting, pool diagnostics, assembly-input/commit-ack timing, publication timing and legacy early sync-gate release. |
| `state-agent/crates/noland-restore/src/pipeline/verification.rs` | Ported bounded prepare-to-sync handoff, dedicated sync workers, joined cancellation/panic handling, queue/prepare/hash/sync/identity timing and sync latency histogram. Retained native metadata and full handle identity checks. |
| `state-agent/crates/noland-restore/src/pipeline/decode.rs` | Ported decoder input-wait timing. |
| `state-agent/crates/noland-restore/src/pipeline/durability_tests.rs` | Ported concurrency, no-premature-publication, cancellation, tamper, I/O failure and panic regressions. Added native authenticated overwrite/completion/rollback coverage. |
| `state-agent/crates/noland-restore/src/pipeline/resource_tests.rs` | Ported durability reservation/eligible-file pool checks; added explicit non-overlap zero-reservation coverage. |
| `state-agent/crates/noland-restore/src/pipeline/rolling_publication_tests.rs` | Ported timing/histogram invariants and deterministic same-size tamper timestamp. Did not copy or run the ignored filesystem benchmark. |
| `state-agent/crates/noland-restore/src/pipeline/publication_tests.rs` | Adapted the factory hook for separate verification/durability widths. |
| `state-agent/crates/noland-restore/src/lib.rs::resolve_destination` | Source adds no-follow handling for custom roots. QuickSave already rejects linked roots/ancestors for all root types using `SourcePath`; retained that stronger implementation and added a regression in `src/safety_tests.rs`. |
| `state-agent/crates/noland-restore/src/planner.rs`, `src/pipeline/scheduler.rs` | Already byte-identical to the pinned source; unchanged. |
| `state-agent/crates/noland-restore/src/download.rs` | Remaining differences are native platform restrictions on unsigned cache download/pruning, not a missing download optimization. |
| `state-agent/crates/noland-state-agent/src/restore.rs` | Verified shared pipeline entry, native control/mapping and progress integration. New source hosted/Docker mapping and readiness behavior is not native authority and was not imported. |
| `state-agent/crates/noland-pack/src/lib.rs` | Existing streaming/selective decoder retained. The new `PackIndexEntry::record_end` API is absent in the target, but its source caller is `noland-state-agent/src/docker_upload.rs::verify_reused_packs`, not restore. No restore dependency on that API was introduced. |
| `state-agent/crates/noland-storage/src/fetch.rs`, `src/rclone/fetch.rs`, `src/rclone.rs`, `src/lib.rs` | Inspected relevant diffs. Metadata/streaming retrieval already exists with native adaptations. New pinned-source storage changes concern deletion telemetry/retention; no deletion/convergence behavior was ported. |

All implementation changes are within
`shared-storage/crates/noland-restore/**`; this document is the only addition
outside that crate. Neither the source checkout nor `upstream/` was modified.
Preexisting uncommitted changes in other components were not changed.

## Behavior and native safety

- On overlap-enabled paths, verification workers prepare/hash completed files
  and hand held file descriptors plus verified identities to a separate bounded
  durability pool. Blocking `sync_all` does not consume hashing worker slots.
- Durability width is `min(verifiers + verifiers / 2, 128)`, with an eligible-file
  cap and no separate pool when there are no eligible files. Thread stacks and
  bounded handoff metadata join the existing aggregate memory reservation;
  neither download concurrency nor CPU-heavy worker budgets are multiplied.
- All queues, running tasks, held descriptors and completed results remain
  subject to the existing unpublished-file/byte admission bounds. Handoffs are
  nonblocking. Cancellation joins both worker pools before rollback.
- A prepared file is not publishable. It must complete file sync and unchanged
  handle/path identity verification first. Full native IDs, native metadata,
  no-replace publication, original captures, MAC journals, namespace barriers,
  receipt authentication, completion checks and checked unfinished-file counters
  remain in place. No plaintext chunk cache or per-file pack copy is added.
- Legacy publication resumes unrelated syncs after its namespace barrier, as in
  the pinned source. Native publication deliberately retains its pause through
  post-barrier identity checks and authenticated receipt flushing. Its
  `publication_pause_us` therefore includes receipt accounting; these counters
  overlap and are not additive elapsed-time components.
- Input-wait counters distinguish assembler/provider/decoder gaps from decode
  and queue work, but are not pure network timers. Sync histogram entries count
  successful sync syscalls; a later identity failure still fails the restore.
  No throughput improvement or durability benchmark result is claimed.

## Windows execution path verified by source inspection

`crates/quicksave-noland/src/windows/restore.rs` freezes/spends the original
native preview. Execution is in
`crates/quicksave-noland/src/windows/pipeline.rs::download`, which projects the
selection, checks `NativeRestoreControl`, uses its logical roots, constructs
`RestorePlan::into_shared().with_native_control(...)`, resolves
`PipelineOptions::for_transfer_tuning(...)`, calls
`noland_restore::restore_pipelined`, then verifies clean native completion.
There is no separate Windows folder-copy assembly loop to patch.

The new common code retains `VerifiedIdentity::from_file`, not Unix-only
metadata identity extraction. The source's default overlap policy remains
Linux-only. Windows/macOS retain non-overlapping cohorts and the combined pool
unless explicitly configured otherwise; this change does not assert that extra
concurrent Windows volume/file flushes are safe or faster. The staged
implementation is shared, but the new filesystem regression fixtures are
Unix-gated. The parent reports that the Windows adapter agent completed its
`quicksave-noland` cross-check including this shared restore update. That is
separate validation, not a Windows runtime test run by this agent; Windows native
execution/acceptance remains untested here.

## Validation performed and outstanding

Passed:

- `git --no-pager diff --check -- shared-storage/crates/noland-restore`
- A bounded, read-only Python source check verified: target I/O metrics are a
  superset of source metrics; staged worker/handoff and pool-drop implementations
  match the pinned source exactly; scheduler and planner are byte-identical;
  native handle identity/metadata calls remain; source HEAD matches the pin.
  This is structural validation, **not Rust compilation or a runtime test**.

### Host test follow-up — 2026-12-07

The initial 120-second-bounded attempt exited 127 immediately with
`/bin/sh: cargo: not found`; this was a PATH discovery blocker, not a Rust test
failure. After the parent supplied the existing host toolchain/cache, all four
commands below completed successfully from `Documents/QuickSave`. They ran
sequentially, without Cargo target-lock contention, using the existing
`shared-storage/target`. No source fixes were needed.

Tool versions (queried directly):

- `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- `rustc 1.100.1 (20ddd0171 2026-11-25)`

Every test command used this exact environment prefix:

```sh
env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/shared-storage/target
```

The prefix was followed by each of these commands (the prefix alone is not a
test command):

```sh
cargo test --offline --locked --manifest-path shared-storage/Cargo.toml -p noland-restore --lib pipeline::durability_tests -- --test-threads=1
cargo test --offline --locked --manifest-path shared-storage/Cargo.toml -p noland-restore --lib pipeline:: -- --test-threads=1
cargo test --offline --locked --manifest-path shared-storage/Cargo.toml -p noland-restore --lib native:: -- --test-threads=1
cargo test --offline --locked --manifest-path shared-storage/Cargo.toml -p noland-restore --lib -- --test-threads=1
```

| Run | Tool timeout | Exact test result | Reported test runtime |
| --- | --- | --- | --- |
| New durability regressions | 240 seconds | 3 passed, 0 failed, 0 ignored, 140 filtered out | 0.85 s |
| Broad pipeline suite | 180 seconds | 77 passed, 0 failed, 3 ignored, 63 filtered out | 27.52 s |
| Broad native suite | 180 seconds | 32 passed, 0 failed, 0 ignored, 111 filtered out | 1.61 s |
| Complete restore library suite | 180 seconds | 140 passed, 0 failed, 3 ignored, 0 filtered out | 29.23 s |

All runs reported 0 measured tests; none timed out. The first run additionally
reported 37.32 seconds for its build/profile step. Test runtime is not a restore
throughput benchmark. Counts overlap between filtered runs and the full suite;
they are not separate totals of distinct tests.

The full library run includes the new
`safety_tests::custom_root_binding_rejects_linked_root_and_linked_existing_ancestor`,
as well as native authenticated completion, rollback, selective streaming,
readback, tampering, cancellation, resource admission and publication tests.
The three intentionally ignored opt-in workloads remain unexecuted:

- `pipeline::locality_tests::database_backed_codec_restore_workload`
- `pipeline::scheduling_tests::large_sparse_scheduling_workload`
- `pipeline::tests::large_small_file_publication_workload`

Non-fatal warnings remain in unchanged code: unused workspace dependency/package
fields, deprecated `fetch_update` in `noland-state-db/src/contention.rs`, unused
assignments in `noland-storage/src/rclone.rs`, and unused `with_mode` in
`noland-restore/src/identity.rs`. They were not modified to silence diagnostics.
There are no unresolved compilation errors or failing tests in the executed
Linux restore suites. Formatting/whitespace validation also passed via
`git --no-pager diff --check -- shared-storage/crates/noland-restore docs/DOWNLOAD-RESTORE-PARITY.md`.

No Docker, installation, download/network, credential vault, provider account or
real application state was used. Test data used the suites' synthetic temporary
fixtures. Windows/macOS runtime acceptance and opt-in workload benchmarking
remain separate gates; the parent-reported Windows cross-check is not substituted
for either.

Final integration records the live-source commit/hashes in
`shared-storage/SOURCE.json` and updates task-owned fork digests, preserving
unrelated preexisting records. Windows `pipeline.rs` now retains the actual
`PipelineReport.io` in durable progress details; UI projection remains separate.
See [LIVE-PIPELINE-PORT.md](LIVE-PIPELINE-PORT.md) for aggregate validation and
repository-guard limitations.
