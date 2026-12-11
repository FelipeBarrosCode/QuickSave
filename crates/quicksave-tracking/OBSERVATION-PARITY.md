# Native watch / initial and incremental scan handoff

## End-to-end receipt regression correction — 2026-12-07

The initial retained-session implementation regressed the real service capture
suite to **1 passed / 7 failed**. Its generic source error hid the underlying
tracker rejection: `source events/uncertainty changed while the engine prepared
capture`. Temporary tracker-only diagnostics established two causes:

1. Retiring a redundant notify registration unconditionally advanced uncertainty
   (observed `events=0/0`, `uncertainty=1/0`). Rebuild now distinguishes an
   overlapping handoff from a real gap: every previous route must still have the
   identical approved scope, software, epoch owner and a healthy independent
   retained session. Mode/scope replacements and missing coverage still raise
   uncertainty. No receipt predicate was relaxed.
2. An event preceding a later reconciliation was drained into the retained
   revision but delivered to the app epoch only after the capture was frozen
   (observed `events=1/0`, `uncertainty=0/0`). Explicit reconciliation and background
   observation fences now drain retained events before sampling epochs. A dispatch
   mutex serializes revision claiming and epoch delivery, preventing concurrent
   worker polling from splitting that handoff. Post-freeze events still invalidate
   receipt admission; asynchronous callbacks remain hints, not content authority.

Temporary logging/wrappers were removed from `receipt.rs`; receipt authentication,
exact stamps/selection, stable capture and event/uncertainty checks remain intact.
Permanent fixes are in `native.rs`, `lib.rs`, `scan_watch.rs`, with regressions in
`background_tests.rs`. No service or capture-library edits were needed, but the
previous integration claim was insufficiently validated until this actual suite.

Validation uses `umask 077`, the existing host tool PATH/CARGO_HOME below, and:

```text
CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation
CARGO_BUILD_JOBS=2 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo test --offline --locked -p quicksave-service --lib capture_integration_tests -- --test-threads=2
cargo test --offline --locked -p quicksave-tracking --lib native::background_tests -- --test-threads=2
cargo test --offline --locked -p quicksave-tracking --lib -- --test-threads=2
```

Results: service capture **8/8 passed**; background tests **20/20 passed**; full
tracking **203 passed, 2 previously documented failures** (directory stamp size,
unknown prepared scope). Commands were bounded to 120–180 seconds. No Docker,
network, real state or credentials were used. The parent-deleted retained-watch
build target was not recreated; this correction uses only the supplied diagnostics
target. No new platform runtime acceptance is claimed.

## Retained lifecycle follow-up — 2026-12-07

Implemented inside `quicksave-tracking`; existing public APIs remain compatible.
This section supersedes the watch-lifecycle and unavailable-watch descriptions in
`docs/LIVE-PIPELINE-PORT.md` (that report is outside this agent's edit ownership).

- `IoCounters` also owns the tracker's nonserialized `Sessions` scan context.
  Successful scans retain exact approved-root sessions there, independently of
  the returned publication lease. Initial index publication, later metadata or
  content capture, and reconciliation consequently reuse the same registration.
  There is no process-global cache, persisted watch identity, or restart trust.
- Each scan takes its own revision lease before inventory. Ordinary file events
  advance the retained session revision and invalidate older leases **without
  reinstalling directories**. Linux registration deduplicates native directory
  identities. The existing pre-enumeration descriptor visitor remains the only
  scan registration traversal. This corresponds to Docker `Tracking`/`Watch`
  retention and `Capture`'s per-operation change checkpoint, not its launch lock.
- The owned tracker worker drains retained sessions at its bounded tick, including
  while publication defers reconciliation. It advances routed app epochs and
  queues bounded hints without the apps lock. Rebuild removes duplicate notify
  registrations once an exact retained session covers the route. Native notify
  remains a fallback for scopes without a retained scan session; process evidence
  in `quicksave-observation` intentionally remains separate.
- Exact scope/identity changes, ignored/unmounted watches, subtree installation
  gaps, drain exhaustion and shutdown revoke old leases. The next scan installs
  fresh coverage; obsolete or paused scopes are pruned during route rebuild, not
  during a deferred cold publication. File mutations alone do not retire sessions.
  Shutdown clears ownership and revokes outstanding leases; a restarted tracker
  has an empty registry. Concurrent first scans can temporarily own distinct
  watches, but only one equal scope is retained.
- Linux's 100,000-directory reservation budget now spans **all retained sessions
  and concurrent scans of one tracker**, not just one materialization batch.
  Reservations return when the final watch owner drops. Retained session count is
  additionally bounded by `MAX_ROOTS`; each drain still has its 8,192-event bound.
  Windows/macOS retain native recommended watchers with bounded callback state;
  their backend-internal recursive registration work is not a counted directory
  budget, and asynchronous callbacks are never a synchronous drain proof.
- Initial backend/resource exhaustion, including failure midway through fused
  registration, disables that root's scan observation and performs fresh payload
  reads/hashes plus the existing independent native inventory/stamp verification.
  No cached content hash is accepted on that fallback. It is observable through
  `watchFallbacks`, never retained as covered, and retried on a later scan. Failure
  of an already-retained session instead revokes outstanding leases so an older
  operation cannot silently acquire fallback semantics after its reads finished.
  Cancellation, unsafe paths and failed independent verification still fail.
- An unobserved cold publication remains dirty/historical and cannot issue a fresh
  Windows census handoff. Full reads do not make asynchronous observation trusted,
  supply writer exclusion, or make the application snapshot atomic. Metadata and
  epoch tags remain partition/invalidation evidence, never content authority.

### Parent integration / remaining limits

No capture-library or service/UI edits or new public API are required for retained
ownership. Existing capture calls using this tracker share its sessions. External
capture engines must continue their existing independent source reads, native
receipt checks and final admission: they do not receive a writer-exclusion proof
or an engine-long synchronous lease through the unchanged public API. If the
parent wants such an engine-long lease API, it needs a separately coordinated
contract; this change does not imply that callback silence supplies it.

The Docker launch-lock/write-audit optimization, dirty-path-only inventories,
Windows/macOS native runtime acceptance and performance benchmarks remain gaps.
This is retained watcher lifecycle parity, not whole-Docker-pipeline parity.

### Follow-up validation

All fixtures use private temporary roots. No Docker, live app state, credentials,
network or dependency installation. Host environment for every Cargo command:

```text
PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin
CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache
CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/retained-watch-validation
```

Commands were bounded to 120–180 seconds (initial dependency compilation 200s):

- `cargo test --offline -p quicksave-tracking --lib scan_watch --no-fail-fast`:
  **13 passed**, including real cold publication followed by reconciliation,
  retained reuse after file mutations and subsequent content capture,
  subtree rebuilding, exact selection replacement, shutdown/restart invalidation,
  lifetime budget release, and selected/tree watch-exhaustion full-read fallback.
- `cargo test --offline -p quicksave-tracking --lib native::background_tests --no-fail-fast`:
  **18 passed**, including duplicate notify retirement and event-epoch delivery
  during deferred reconciliation while the apps lock is held.
- `cargo test --offline -p quicksave-tracking --lib --no-fail-fast`:
  **201 passed, 2 failed** in the final run. The failures are the same named directory-stamp-size
  and unknown-prepared-scope failures documented below; neither was suppressed.
- `cargo test --offline -p quicksave-observation --lib`: **33 passed**.
- `cargo check --offline -p quicksave-tracking --tests --target x86_64-pc-windows-gnu`:
  passed (cross-compilation only, not Windows execution).

`git diff --check -- crates/quicksave-tracking crates/quicksave-observation
crates/quicksave-platform` also passes. Filtered counts overlap and must not be
summed. The historical investigation below remains preserved rather than rewritten
as a fresh baseline comparison. The two failures are
`frozen_native_index_reuses_actual_metadata_arc_and_never_issues_capture_or_saved_proofs`
and `trackingresume_tests::another_destination_completes_without_replacing_default_or_retained_work`.
No macOS compile/runtime or Windows runtime acceptance was performed.

## Source provenance

Algorithmic adaptation from the read-only No Land checkout at commit
`6054cdf4d6223488f19a9a07ad10557b0b102b9f` (HEAD verified before inspection):

| Source under `state-agent/crates/noland-state-agent/src/` | SHA-256 |
| --- | --- |
| `docker_upload/tracking.rs` | `03b606f6db4b89129d776d7cd8464b4670e99ca5ebdaa89af08a9ff89bbd05f2` |
| `docker_upload/filesystem.rs` | `70dd990793581246ddebbb6292f1fa0aa03751cefa93bad6065d2ca37a224f1d` |
| `docker_upload.rs` | `7829cd07a3a63717ed655a23070b4f62b69c07c5d97070f1fd8e48d9e9761e79` |

Mapping:

- `Watch::add_directory`, `Capture::watch_directory`, `Walk::visit`: register a
  directory before enumerating its children. Linux `scan_watch.rs` registers
  inotify against `/proc/self/fd/<pinned descriptor>` from the new compatible
  `SafeRoot::metadata_entries_with_directory_visitor` callback. The platform's
  existing bounded no-follow inventory lends each directory handle immediately
  before child enumeration. There is **no separate scan-watch registration walk**
  and no payload open during registration. All scan callers use this fused path;
  cold materialization retains the owned lease through publication, and successful
    sessions remain owned by the tracker afterwards.
- `Watch::drain/event`, `finish_watch_installation`: synchronous nonblocking Linux
  drain; revision-fenced mutations and sticky coverage loss on overflow, ignored
  watches, unmount, root moves/deletion or exhausted drain budget. Installation
  unavailability instead uses the untracked full-read fallback above. Limits
  include 100,000 live scan registrations per tracker (one shared atomic budget,
  including retained sessions and parallel root preparation), a 32 KiB read buffer and
  8,192 drained events. Platform depth/entry/path budgets and tracking aggregate
  entry/path budgets still govern inventory. Selected leaf scopes watch only
  their parent and never enumerate siblings. A tree fence without installed
  directory watches cannot pass verification.
- `prepare`, `verify_capture`: persistent routes are published **before** backend
  registration. Rescan flags (even on access events), subtree changes and errors
  request real watch re-registration; failed registrations remain untrusted and
  retry. Close-write is retained; read-only access noise is ignored. Queue loss
  advances uncertainty independently of queue delivery. Existing bounded queues,
  process-wide reconciliation slots, independent inventories, epoch admission,
  startup invalidation and in-flight mutation fences remain in place.
- `reusable_hash`: payload handles are opened only after a cache miss; required
  save/config paths and non-installation roles cannot use old payload hashes for
  a new content capture. Native process-local event and uncertainty epochs must
  match before the caller can even consider the cache.
- Docker `prepare_upload`'s launch lock / write audit / previous-bundle checks are
  **not** supplied by native notify. `can_reuse_content_cache` therefore refuses
  ordinary cross-scan content-hash reuse. Even high-resolution ctime plus event
  silence cannot prove unchanged repeated writable-mapping writes. An immediate
  metadata comparison following verification of an owned capture/publication
  receipt remains distinct and preserves its captured hashes; it does not reread
  payloads or invent a new cross-capture reuse proof.

New/adapted code remains GPL-3.0-only; no No Land/upstream source was modified.
This document supersedes claims that the watcher/scan sequencing has no derived
source algorithms. This is **partial parity**, not native acceptance of the whole
Docker pipeline.

## What is integrated now

No service API change is required for the scan fence. Explicit content scans,
metadata scans, background reconciliation and materialization already call the
shared capture path. `software`, bundle/file/index pagination and performance
status reads still use cached indices and do not install watches or scan sources.

`performance_counters()` includes `watchWalks`, `watchDirectories` and
`watchFallbacks` (roots completing an unobserved full-read fallback). The scan
watch uses the first capture inventory to register directories, not an extra
traversal. `watchWalks` separately counts attempts to install a recursive
Linux `notify` fallback in the idle worker. Under
[`defer_idle_rescans`](../../docs/DEFERRED-TRACKING-TRACKER.md) the fallback
for indexed manual scopes is root-only, so it adds no such walk.
`watchDirectories` counts scan-session registrations, not OS-internal work,
and `fsWalks` counts the independent inventory passes (two for ordinary Unix
tree capture). These are operation counters, not speed measurements.

`quicksave-observation` still owns process evidence rather than content authority.
It registers before its first source poll, exposes pending loss until native
watch installation succeeds, reinstalls failed watchers at bounded poll cadence,
and carries a restart gap. Its monotonic epoch cannot wrap. Nonrecursive data
hints do not attribute arbitrary nested writes to an application.

## Remaining parity gaps / parent integration

1. **Fused registration and persistent session reuse are implemented.** See the
   follow-up above. Native notify's separate recursive implementation is used
   only for routes not covered by an exact retained session; its internal work
   is not represented as having the scanner's explicit directory budget.
2. **Cold publication leases and retained later-capture sessions are implemented.** `capture_index_observed_with_pin` returns `(Snapshot,
   ScanFence)`. Cold materialization aggregates those non-serialized fences and
   retains them across subsequent roots, unsigned staging, grants, manifest and
   durable record commit. Fences are checked before admission, around final root
   checks, inside guarded renewal's fence, and after commit. A pre-commit change
   rejects publication; a change during a successful durable write keeps the
   historical index (no rollback), marks the runtime stale/dirty with a mismatched
   observation epoch, and suppresses the fresh Windows census handoff. The durable
   cold record is already dirty/reconciliation-required, including on restart.
   Successful sessions survive materialization return and are reused by later
   captures until loss, scope replacement or shutdown. `watch_ok`/reset epochs
   still gate observation; metadata/epoch partition tags remain **not reuse proof**.
3. **Supply real writer/audit proof before content reuse.** No launch-lock, write
   audit, mmap coverage or process-exit quiescence is inferred for arbitrary apps.
   `capture_reuse_epoch` remains a partition tag, not content authority. The native
   source adapter must authenticate its parent/chunks and independently establish
   writer exclusion or complete mutation coverage before skipping content reads.
   The source engine's own reuse gates are outside this task's write scope; this
   change only disables unsupported tracker-side cross-scan hash reuse.
4. **No dirty-path-only incremental inventory yet.** The pinned Docker source also
   does an independent inventory on upload; its optimization principally avoids
   unchanged payload reads. Native explicit reconciliation still verifies the
   entire approved metadata inventory. Status polling does not do that work.
5. **Windows/macOS native barriers and acceptance.** The scan-local implementation
   uses RecommendedWatcher (ReadDirectoryChangesW/FSEvents on supported builds),
   before the existing native metadata census, with constant-memory callback
   invalidation and root checks. Their callbacks are asynchronous: a successful
   callback check is not a synchronous kernel drain barrier or a durable journal.
   Independent metadata verification and conservative content fallback remain
   necessary. No USN, Endpoint Security, ETW or privileged audit is invented.
6. **Unavailable watcher uses an explicitly untracked full-read fallback.** See
   the retained-lifecycle follow-up and `watchFallbacks`. A failed watch does not
   bypass native confinement/identity checks or independent verification, and
   cannot seed tracking trust or a fresh Windows census handoff.

## Isolated validation (2026-12-07)

### Expanded platform-scope follow-up

Distinct build directories, using the same existing toolchain/cache below:
`CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/crates/quicksave-tracking/target/fused-watch-linux`
and `.../target/fused-watch-windows` for the Windows cross-check.

```sh
cargo test --offline --locked -p quicksave-platform --test directory_visitor_unix
cargo test --offline --locked -p quicksave-tracking cold_publication_retains
cargo test --offline --locked -p quicksave-tracking scan_watch::
cargo test --offline --locked -p quicksave-tracking scan::isolated_capture_tests
cargo test --offline --locked -p quicksave-platform -p quicksave-tracking
cargo test --offline --locked -p quicksave-tracking
cargo check --offline --locked --target x86_64-pc-windows-gnu -p quicksave-platform -p quicksave-observation -p quicksave-tracking
```

The four new platform visitor tests pass: borrowed native directory identity,
no link traversal, callback-before-invalid-child/error propagation, ancestor
replacement rejection and retained depth bounds. Tracking tests cover mutation
from a pre-enumeration callback, shared parallel registration budgets, and a
source change injected during grant issuance versus during the durable record
save. The latter proves two inventory walks, zero extra watch walks, two actual
directory registrations, zero payload bytes and zero hashes for a nested fixture.

Full tracking suite: **194 passed, the same 2 unrelated failures** listed below.
The broader platform run has **80 passed, 2 ignored, 1 failed**; the failure is
`metadata_observation_needs_no_payload_read_permission_and_rejects_links` in
`safe_root_unix.rs:64`, whose unchanged `file_metadata` test expects a different
stamp after chmod but observes identical stamps. It also failed on an isolated
rerun; no visitor/inventory call occurs in that test. It is not changed here.
The combined command stops at that platform failure, so tracking was run
separately. Windows library cross-check passes; this is not Windows runtime or
macOS acceptance.

### Service initial-audit timeout investigation

The six reported service tests were run unchanged against both the current
tracker and the preserved pre-observation tracker. This is a **tracker-only
comparison**, not a clean whole-workspace baseline: service and other dependencies
(including platform) remain current. The baseline tracker uses its old inventory
path, not the new directory visitor. Cargo's path override was verified with
`cargo tree -p quicksave-service -i quicksave-tracking`.

| Tracker | Result | Test runtime |
| --- | --- | --- |
| Current, temporary rejection diagnostic | 0 passed / 6 failed | 10.37 s |
| Preserved pre-observation tracker | 0 passed / 6 failed | 10.39 s |
| Current, diagnostic removed | 0 passed / 6 failed | 10.38 s |

Every run fails at the same initial-audit receive assertions:
`quicksave-service/src/native.rs:2898` and
`quicksave-service/src/observation.rs:2984`. Current instrumentation recorded 18
entries into `tracking_reconcile_store_unsupported`, establishing that background
preparation rejects the store before inventory; this is not an inventory timeout.
The isolated enrollment trace completed initial observe/verify/validate in about
405/251/131 microseconds and index persistence in about 12.9 milliseconds.
Instrumentation was removed after diagnosis. Logs from the instrumented current
and baseline runs are in `target/fused-watch-linux/service-audit-{current,baseline}.log`
under this crate (local build artifacts, not source files).

Root cause and required **parent-owned service fixture integration**:

- `native.rs`'s `AuditedStore` forwards legacy store methods but not
  `supports_guarded_reconcile`, `read_record`, or `commit_reconcile`.
- `observation.rs`'s `TestTrackingStore` likewise omits guarded reconciliation.
  Its `load_records` always returns empty, so default durable readback cannot find
  its map-backed records even if capability alone is enabled.
- Both therefore inherit `supports_guarded_reconcile() == false`. Background
  preparation rejects this explicitly with `guarded workspace reconciliation is
  unavailable`; that rejection also exists in repository HEAD and the baseline.
  The real production `StoreAdapter` implements guarded reconciliation.
- Both audit channels currently notify only from legacy `save_record` on the
  tracking thread. Successful guarded reconciliation uses `commit_reconcile`,
  not that notification path. The native wrapper must forward the complete
  contract and notify after a successful commit. The observation fixture needs
  actual durable readback plus compare/build/source-fence/authority admission
  under its publication lock (or a real adapter), with notification after success.
  Merely setting the capability flag, emitting an early notification or extending
  the timeout would not repair the contract.

No service fixture was edited, no unsafe legacy-save fallback was added, and no
production scan change is justified by these six failures. They **remain failing**
until the parent updates the out-of-scope fixtures; later assertions are not
validated by this investigation. The unrelated credential test was not run.

Using the cached host environment below and default root target, the exact
focused command was:

```sh
cargo test --offline --locked -p quicksave-service --lib -- --exact \
  native::tests::native_enrollment_persists_real_index_and_polling_never_hashes_app_data \
  observation::tests::actual_source_import_reacquires_once_after_a_metadata_revision_race \
  observation::tests::commit_admission_holds_workspace_revocation_until_bookkeeping_returns \
  observation::tests::explicit_source_import_uses_actual_native_owner_and_never_hashes_content \
  observation::tests::real_frozen_index_owner_preserves_exact_file_selection_and_full_change_stamps \
  observation::tests::source_import_accepts_real_nested_directories_and_confined_link_metadata \
  --nocapture
```

For the baseline, add Cargo option
`--config 'paths=["crates/quicksave-tracking/target/pre-observation-baseline"]'`.
The instrumented and baseline runs set `QUICKSAVE_DEV_SCAN_DIAGNOSTICS=1`.
All commands were bounded to 90 seconds and offline/locked. After removing the
diagnostic, Linux directory-visitor tests **4/4**, scan-watch tests **6/6** and
cold-publication fence test **1/1** passed again. The Windows library cross-check
for platform/observation/tracking passed again using the distinct
`target/fused-watch-windows` directory under this crate. These do not constitute
Windows runtime or macOS acceptance.

### Earlier observation/tracking pass

No Docker, network, installation, live app state, process census, vault or cloud
operation was used. Filesystem tests use temporary roots; process evidence is
injected. Existing tools were discovered at `/usr/lib/rust-1.97/bin` and the
workspace's cached `target/host-validation-tools/rust/bin` (the latter used for
builds). Set:

```sh
PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin
CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache
CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/crates/quicksave-tracking/target/observation-parity
```

Commands:

```sh
cargo test --offline --locked -p quicksave-observation
cargo test --offline --locked -p quicksave-tracking
cargo test --offline --locked -p quicksave-tracking scan_watch::
cargo test --offline --locked -p quicksave-tracking scan::isolated_capture_tests
cargo test --offline --locked -p quicksave-tracking native::background_tests
cargo check --offline --locked --target x86_64-pc-windows-gnu -p quicksave-observation -p quicksave-tracking
```

Focused tests cover native watch-before-first-injected-poll, synchronous nested
mutation/new subtree detection, sticky loss, exact selected-leaf isolation,
root moves, restart/cancellation, bounded sibling-event storms, epoch exhaustion,
callbacks during registration, rescan-on-access,
registration failure/retry, close-write versus read events, metadata-first payload
opening, personal-state reuse exclusion, and no-scan cached status paths.

Earlier Linux results: observation **33 passed**; tracking **191 passed, 2 failed**.
All new tests pass. Windows cross-checking passed for both libraries; the only
remaining build warning is the pre-existing unused `quicksave-control` workspace
dependency. `git diff --check` passed for both assigned crates.

Two pre-existing tracking failures were independently reproduced in a copied,
standalone baseline under `quicksave-tracking/target/pre-observation-baseline`,
removing only this task's source changes and preserving the prior uncommitted
work (182 passed, two failed):

- `tests::bundles::frozen_native_index_reuses_actual_metadata_arc_and_never_issues_capture_or_saved_proofs`: directory stamp size 4096 versus logical node size 0.
- `tests::bundles::trackingresume_tests::another_destination_completes_without_replacing_default_or_retained_work`: `unknown prepared native scope`.

Do not infer Windows runtime or macOS acceptance from Linux tests or Windows
cross-checking. macOS validation requires an available native toolchain/host.
