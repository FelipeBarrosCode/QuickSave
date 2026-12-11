<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Live No Land pipeline port — 2026-12-07

## Reference and status

Behavioral source of truth: the read-only sibling `no_land` checkout at
`6054cdf4d6223488f19a9a07ad10557b0b102b9f`:

- `state-agent/crates/noland-state-agent/src/docker_upload.rs`
- `state-agent/crates/noland-state-agent/src/docker_upload/{filesystem,tracking}.rs`
- `state-agent/crates/noland-restore/src/pipeline.rs` and its worker modules
- `state-agent/crates/noland-pack/src/lib.rs`

The source checkout remains unchanged. QuickSave's immutable e81238a upstream
snapshot also remains unchanged; its 227-file fingerprint was independently
verified. Existing QuickSave work was retained, with no branch, reset or commit.
`shared-storage/SOURCE.json` records the new reference and exact source hashes
without claiming the original fork was wholesale rebased.

**This is an implemented native pipeline update, not complete one-to-one parity
or three-platform runtime acceptance.** The remaining architectural differences
below must not be hidden behind successful compilation or synthetic tests.

## Follow-up implementation: retained watchers, shared capture core and UI

The user requested implementation of the remaining watcher/capture/UI work and a
plan for retry-storage redesign. This follow-up adds:

- **Retained watcher lifecycle:** exact approved-root sessions survive publication
  and are reused by later scans/reconciliation. Ordinary changes advance revision
  leases without reinstalling all directories. Duplicate notify registrations are
  retired without manufacturing uncertainty; pre-scan events are delivered before
  capture epochs freeze. Loss/scope replacement/restart still invalidate coverage.
  Unavailable installation falls back to fresh reads and independent verification,
  never tracking trust or cached hashes. See the tracking parity report.
- **Shared capture core:** Unix and Windows native streaming paths now use one
  operation-owned producer/shared held-file queue and one common direct reader in
  `noland-cas/src/{held,direct}.rs`. Producer stack, queues and descriptor reservations
  participate in admission. Original frozen file/range IDs and small-file grouping
  remain deterministic. The new production queue is not per-range. Native index
  admission and distinct downstream journal adapters remain intentional differences
  from Docker's fused traversal. See [CAPTURE-PIPELINE-UNIFICATION.md](CAPTURE-PIPELINE-UNIFICATION.md).
- **QuickSave UI:** actual capture/replay/worker/queue and restore/sync/readback
  diagnostics flow through typed engine, service and frontend allowlists into
  accessible activity details. Missing measurements stay absent; raw details,
  paths and private errors never cross the diagnostics boundary. Existing polling
  updates them without a refresh button. Byte totals do not imply completion.
  See [PIPELINE-DIAGNOSTICS-UI.md](PIPELINE-DIAGNOSTICS-UI.md).
- **Native API clarification:** USN, persistent FSEvents and Linux notification APIs
  are real and useful but have different continuity/writer guarantees. Historical
  journal/snapshot adapters are not implemented by this change. See
  [NATIVE-CHANGE-TRACKING.md](NATIVE-CHANGE-TRACKING.md) for checked references.
- **Retry redesign implemented in native capture:** [CAPTURE-RETRY-STORAGE-REDESIGN.md](CAPTURE-RETRY-STORAGE-REDESIGN.md)
  now records shared authenticated local/remote backing, bounded prefix replay,
  device-owned journal/checkpoint adapters, protected disk admission and exact
  owned-file release after durable uploaded transitions. New Unix V4/Windows V5
  captures select it explicitly; old pending layouts are not migrated. Service
  authority, ordinary and signed-batch restart recovery, bounded multi-codec and
  grouped-upload scheduling, authenticated crash intents and periodic diagnostics
  are wired. The linked report distinguishes recoverable states from ambiguous
  artifacts, and synthetic checks from outstanding Windows/macOS runtime acceptance.

### Retry-storage implementation validation (latest)

- Unix retry/admission/overlap/crash recovery: **39 passed**; prepared-envelope
  boundaries: **3 passed**; legacy capture: **49 passed**; shared core: **19 passed**.
- Device authority/policy compatibility: **11 passed**; signed-batch bridge: **12
  passed**; service capture/restart/commit fixtures: **18 passed**. Earlier unchanged
  diagnostic sanitizer and signed-policy checks: **8** and **1** passed.
- Desktop: **290 passed**, TypeScript and production web build passed.
- Windows GNU engine and service test configurations both cross-check. The 21
  engine fixtures include production V5 upload, COMMITTED, native proof and
  restore paths. Separate service fixtures cover ordinary restart/acknowledgement
  routing. No Windows runtime or linking acceptance is implied.
- Source-oracle hashes and all **227 upstream snapshot files** independently match.
  The repository-wide guard still fails on an oversized active-fork file; reviewed
  task-owned fork digests were updated without blessing unrelated changes.
- Detailed remaining gates and earlier service enrollment failures are in
  [CAPTURE-RETRY-STORAGE-REDESIGN.md](CAPTURE-RETRY-STORAGE-REDESIGN.md).

### Earlier watcher/capture/UI follow-up validation

- Frontend: **271 tests passed**, TypeScript and production web build passed.
- Backend diagnostics: **3 passed**; service boundary: **8 passed**. Final full
  native bridge library: **84 passed, 2 installed-rclone fixtures ignored**.
- Service capture integrations: **8 passed** after correcting the newly detected
  duplicate-retirement/pre-freeze event-delivery regression. Receipt checks were
  not weakened. The intermediate run had 1 passed/7 failed and is superseded.
- Shared CAS: **41 passed**; preparation budget: **7 passed**; capture pipeline:
  **49 passed**; native capture/recovery: **9 passed**.
- Retained watcher suite: **13 passed**; final background regressions: **20 passed**;
  observation: **33 passed**; final tracking: **203 passed, 2 previously documented
  failures**. These filtered counts overlap and are not additive.
- Final Windows GNU test-target cross-check passed together for `quicksave-noland`,
  `quicksave-tracking` and `quicksave-observation` after all integration fixes.
  No Windows execution or macOS acceptance is inferred.
- Temporary build directories created for capture/watcher validation were removed
  after successful validation to recover local disk space; user/older artifacts
  were preserved. The shared capture report records an additional tmpfs fixture
  failure and disk exhaustion during intermediate validation.

The older validation table below records the first port checkpoint, not a claim
that every broader suite was rerun or became green in this follow-up.

## Implemented paths

### Initial scan and observation

`crates/quicksave-platform/src/{unix,windows}.rs` exposes a compatible
pre-enumeration visitor with the actual opened directory handle.
`crates/quicksave-tracking/src/{scan,scan_watch}.rs` installs descriptor-bound
Linux inotify watches through that visitor before reading child names. There is
no additional scan-local registration traversal. Registrations share a bounded
budget across parallel root preparation; event loss and mutations fail closed.

The cold-index path in `quicksave-tracking/src/bundle.rs` retains the nonserialized
watch fence through staging, grants and durable publication. Mutation before
commit rejects publication. A mutation detected after a successful commit retains
historical metadata as dirty/stale rather than undoing a durable record or
reporting fresh saved data. Status/index pagination remains scan-free.

Persistent native watcher routes are published before backend registration.
Overflow, subtree changes, restart and installation errors invalidate coverage;
failed registrations retry. Read-only access noise is ignored, not close-write
mutations. Windows/macOS use their native notify backends, with independent
metadata verification rather than pretending asynchronous callbacks are a
synchronous drain barrier.

See [OBSERVATION-PARITY.md](../crates/quicksave-tracking/OBSERVATION-PARITY.md).

### Capture, hashing, packing and upload

`shared-storage/crates/noland-state-agent/src/backup.rs` and
`backup/capture_pipeline/**` use direct anchored native FastCDC/BLAKE3 reads,
frozen reader-sized ranges, bounded source growth and the existing encrypted
zstd pack/upload and resumable-journal machinery. The Windows adapter in
`crates/quicksave-noland/src/windows/pipeline.rs` uses equivalent bounded direct
reads and frozen scheduling, while preserving its existing native authority and
receipt contracts.

The shared source `PackIndexEntry::record_end` validates checked format extents;
native callers additionally enforce canonical pack IDs and chunk/pack ceilings.
Authenticated inherited chunk lengths and missing/truncated referenced packs are
checked before publication. Logical source-read, retained/replay and completed
receipt counters distinguish fresh work from retry reuse.

**Fresh native metadata-only operations reread/hash their selected files.**
Docker's launch lock and write audit cannot be inferred from desktop notify
silence or matching timestamps. A shared-mmap regression proves that changed
bytes can retain the same complete stamp and epoch. Chunk deduplication still
avoids redundant uploads, and authenticated same-operation replay remains.
This correctness requirement means fresh no-change captures are not zero-read.

New Unix native manifests now declare `BestEffort` with an explicit
`validated_stable_files_not_application_atomic` declaration, matching the
source's distinction between stable files and application-wide atomicity.
`crates/quicksave-noland/src/batch_control.rs` accepts that declaration only
alongside its existing exact receipt, manifest authentication, selection and
commit checks. Previously frozen valid legacy receipts are not relabeled.
Windows already uses the non-atomic declaration.

See [NATIVE-CAPTURE-PARITY.md](NATIVE-CAPTURE-PARITY.md) and
[NATIVE-WINDOWS-CAPTURE-PARITY.md](NATIVE-WINDOWS-CAPTURE-PARITY.md).

### Download and restore

`shared-storage/crates/noland-restore/src/pipeline{.rs,/**}` ports the source's
separate bounded durability pool, preparation-to-sync handoff, aggregate
queue/thread-stack admission and joined cancellation. Native metadata, full
handle identity checks, no-replace publication, authenticated journals and
completion barriers remain. Slow sync operations no longer occupy hashing
workers on overlap-enabled paths.

Decoder/assembler input waits, queue waits, sync latency distribution and
publication timing are retained in actual diagnostics. Windows forwards the
shared `PipelineReport.io` into durable operation progress. As in the source,
overlap defaults remain platform-specific; Windows/macOS are not silently
switched to Linux durability scheduling.

See [DOWNLOAD-RESTORE-PARITY.md](DOWNLOAD-RESTORE-PARITY.md).

## Validation

All tests used existing offline host tools and synthetic local fixtures. No
Docker, real app state, credential vault, live provider, provisioning, tool
installation or network access was used. Detailed environment and commands are
in the linked component reports. Counts from overlapping filtered suites must
not be summed as distinct tests.

| Validation | Result |
| --- | --- |
| Final `quicksave-noland --lib` | 81 passed, 2 installed-rclone fixtures ignored |
| Service capture integrations | 8 passed |
| No Land native optimized integration target | 22 passed, 1 benchmark ignored |
| Complete restore library | 140 passed, 3 opt-in workload tests ignored |
| Capture pipeline | 49 passed |
| Final native parity regressions with native-host | 12 passed |
| Native capture/recovery tests with native-host | 9 passed |
| Pack library, including shared extent helper | 13 passed |
| Observation | 33 passed |
| Tracking | 194 passed, 2 failures reproduced with pre-change tracker |
| New directory visitor / scan-watch / cold publication fixtures | 4 / 6 / 1 passed |
| Final Windows GNU test-target cross-check: noland, tracking, observation | Passed; tests were not executed on Windows |
| Windows platform/observation/tracking library cross-check | Passed |
| Six portable Windows helper excerpt tests, before extent-helper centralization | Passed on Linux; not native Windows execution |
| Final whitespace/conflict diff checks | Passed |
| Original upstream fingerprint, dependency boundaries, live-source hashes | Passed |

### Broader failures, not suppressed

- Full service library: **184 passed, 7 failed**. Six initial-audit timeouts also
  reproduce with the preserved pre-observation tracker. Instrumentation showed
  the test stores reject guarded reconciliation before scanning: `AuditedStore`
  and `TestTrackingStore` lack the production guarded-commit contract and their
  notification hooks assume `save_record`. Production `StoreAdapter` implements
  that contract. This is a tracker-only baseline comparison, not a pristine
  workspace baseline. No unguarded production fallback or longer timeout was
  added. The seventh test fails on a deferred legacy credential fixture; its
  pre-task execution status was not established.
- Tracking's two failures concern directory stamp size versus logical node size,
  and an unknown prepared scope. Both reproduce against the preserved starting
  tracker. They were not altered to make validation green.
- The broader platform run had 80 passed, 2 ignored and a chmod/stamp test failure
  on an unchanged `file_metadata` path. That test does not invoke the new visitor.
- The earlier broader backup run had 138 passed, 1 failed, 1 ignored. The all-app
  cache-policy test reports `complete backup contains no application files`;
  pre-task failure status remains unknown. Focused new tests pass.
- `scripts/verify_repository.py` stops on generated files inside the existing
  `shared-storage/target` (`Active fork file exceeds size guard`). A separate
  read-only source-only comparison also finds 22 unrelated preexisting stale or
  missing fork-digest entries. Task-owned digests were updated; unrelated records
  and build artifacts were neither deleted nor silently approved. Thus the full
  repository guard is **not green**, despite passing upstream/dependency checks.

## Remaining parity and acceptance gates

1. **Writer/audit proof:** native apps have no transplanted Docker supervisor
   launch-lock/write-audit protocol. Safe zero-read cross-operation reuse requires
   a real writer-exclusion or complete write/mmap-audit capability; epochs are not
   that capability. Best-effort per-file reads cannot establish app-wide atomicity.
2. **Retained retry storage:** Unix streaming journals retain CAS bytes required
   for authenticated prefix replay, unlike Docker's disposable capture retention.
   No automatic history deletion or artifact retirement was introduced.
3. **Capture architecture:** the operation-owned queue/direct-reader core is now
   shared, but native frozen-index/receipt admission and independent metadata
   passes remain. Windows waves and Unix segment receipts are still distinct
   downstream journal adapters; their unification belongs to the proposed
   versioned retry-storage redesign. This is not literal Docker fused traversal.
4. **Watch lifecycle:** retained sessions and full-read fallback are now implemented.
   Native async callback semantics and restart gaps remain explicit; an external
   capture engine receives no writer-exclusion proof merely from a retained
   watcher. Its original receipt and publication authority checks still apply.
5. **Platform validation:** Windows runtime, macOS compilation/runtime, packaging,
   real provider acceptance, power-loss testing and throughput benchmarks remain
   unverified in this Linux session. Added diagnostics are not a speed claim.

## Retry/compatibility impact

Old Windows metadata-only upload journals with nonempty `unchanged.enc` hints are
rejected because those hints may encode insufficient prior reuse proof. Start a
new frozen upload revision; old journals/ciphertext are retained, not rewritten
or deleted. Existing authenticated layouts without those ambiguous hints and
same-operation completed receipts retain their compatibility checks.

The strict zero-read benchmark acceptance gate remains intentionally unmet;
historical zero-read measurements do not describe this safer revision. Its
explicit revalidation-baseline mode is distinct from full optimization acceptance.
