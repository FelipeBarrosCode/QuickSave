# No Land implementation replacement

User directive: replace QuickSave's competing pipelines as a whole with No Land
code; OS-specific requirements are the exception. This is ongoing work, not a
claim that the present application meets that architecture.

## Reference

- Current local No Land checkout: `/Users/felipebarros/Code/no_land`.
- HEAD observed: `d333875a4d4eeaefcd00c067e411ec5e21e44a11`.
- Historical immutable snapshot: `upstream/SOURCE.json`, commit
  `e81238a7536aae201540956ce76981364fd36595`.
- Active derived code: `shared-storage/`. Do not modify either reference.
- The observed HEAD is a reference identifier, not proof that the reference
  working tree is clean. Record file provenance when copying.

## December 15: native ownership and recovery

- StateAgent reports local repository admission without creating a lock file.
  The same-instance owner still uses authenticated claim cleanup under the OS
  lock. A foreign owner is reported, never treated as idle by this device.
  No Land's cross-PC recovery requires the complete rented-PC inventory and
  an authenticated remote agent. Standalone provider credentials establish
  neither; the desktop cannot issue that recovery authorization.
- Ordinary and group recovery share the source capture-retry states and
  joined-worker availability. An operation header is never commit proof.
  Group history and live dispatch deserialize the same child states. The
  service still owns multi-provider consent and native receipt handoff.
- Tracker full-scope receipt grants use one workspace batch. Autosave binds
  the frozen scopes and grants to the current signed row and writable provider
  in one vault transaction. Retain the opt-in, per-destination dirty generation
  scheduler: the source collector drains observer events, it does not authorize
  unattended desktop uploads.
- Deletion uses source phases and verified-object/command metrics, retained
  after completion. Native restore uses the StateAgent manifest projection for
  preview and execution and one desktop summary on both platforms. Recorded
  local removals require a whole-backup replace preview, explicit opt-in and
  separate confirmation. Ordinary restore remains additive. Native completion
  reports restored data; the source container launch milestone is not proof
  of signature or dependency acceptance on another OS.
- R2 in this product uses the user's S3 configuration (`expires_at_unix = 0`).
  No Land's `faststore.rs` renews broker-issued short-lived credentials only.
  No broker, account entitlement or hosted token issuer is provided here.
  A static session token is not a renewable FastStore lease.
- Linux native builds omit libbpf; the source agent's default observer still
  uses it. Cross-target Cargo checks do not establish native runtime acceptance.

## Publication and repository release

The fresh first complete-application upload follows the local No Land
`state-agent/crates/noland-storage/src/commit.rs` publication order: observe
the bundle marker, resolve `LATEST` or committed catalog history, filter
deletions, upsert the in-memory manifest, and publish the catalog. Under the
exclusive claim, the pre-upload catalog read already established that there
were no committed bundles to recover. Retries and repositories with earlier
bundles retain authenticated recovery when the catalog is missing.

`shared-storage/crates/noland-storage/src/maintenance.rs` uses No Land's
`rclone.rs::delete_prevalidated` for the authenticated activity key. The guard
owns both the initial stat and the final absence check, avoiding a second
pair of stats inside `delete_object`.

## Initial dependency findings

| Current QuickSave area | Replacement owner / action |
|---|---|
| `quicksave-content`, `quicksave-engine`, `quicksave-client` local-repository stack | Removed; CLI uses the same native workspace as desktop |
| Desktop `main.rs` legacy local-operation functions | Delete unused historical command bodies; desktop registers workspace commands only |
| `quicksave-control` | Separate native dialog/IPC requirements from legacy local-engine execution; remove legacy execution dependencies |
| `quicksave-tracking` snapshot, metadata sidecar and frozen-work layer | Replace parallel inventory/capture/recovery ownership with source state-agent/DB ownership; preserve necessary native observation adapters |
| `quicksave-service` upload/batch/retry orchestration | Use source operation lifecycle; remove the parallel service recovery and selection pipeline |
| `quicksave-noland` | Reduce to native host/provider/IPC translation; move no algorithm here that already exists in the source |
| `shared-storage` fork | Compare against current reference, retain source pipelines and document concrete native OS adaptations |
| Windows-specific execution under `quicksave-noland/src/windows` | Fresh capture, restore, deletion, scheduling and repository admission use StateAgent; historical adapters remain |

At the initial audit, the desktop depended on both `quicksave-client`/`quicksave-control`
and `quicksave-service`. `quicksave-service` in turn depends on tracking, state,
observation and the No Land bridge. This establishes competing architectural
layers; it does not establish that every legacy function executes in the UI.
In fact the Tauri handler registers only the three workspace commands.

## Replacement completion

For each pipeline, record source entry point, connected desktop entry point,
deleted old owner/callers, and concrete OS-only differences. Verification uses
isolated filesystem/provider fixtures and source behavioral expectations.
Passing QuickSave's previous tests alone does not establish source parity.

Earlier precheck optimizations are an intermediate checkpoint, not a substitute
for this replacement or evidence of complete source-pipeline parity.

## Connected replacements in progress

- Removed desktop legacy local-repository command bodies and direct client
  dependency.
- Removed `quicksave-control`'s local-engine approval execution and operation
  manager. The native IPC/dialog scheduler remains. Its workspace tests pass.
- Fresh Unix native uploads no longer install the QuickSave retry-storage owner.
- Fresh service uploads no longer build retry authority or write ordinary retry
  locators. Historical recovery entry points remain explicitly historical.
- Fresh native captures no longer call `freeze_retry_storage`; they enter the
  existing No Land streaming implementation with native filesystem receipts.
- Restored `State::new_streaming` partitioning directly from current No Land
  `backup/capture_pipeline.rs` (HEAD recorded above). Both this source file and
  its `streaming.rs` were clean in the reference checkout at comparison time.

- Source-streaming capture, commit and downloaded-byte validation passed without
  a retry-storage owner.
- Destination setup follows the multi-provider sequence in No Land's
  `src-tauri/scripts/prepare_shared_storage_destination.sh`: list the saved
  destination, consult the bucket/container only on absence, create when needed,
  and perform one unique write/read/delete probe. Native Rust subprocess and
  vault integration replaces the source's SSH/shell execution. The script and
  its `shared_storage_manager.rs` caller were clean in the reference checkout
  when provenance was checked.
- Removed the separate Drive exact-folder setup implementation and the bridge's
  catalog/empty-repository setup orchestrator. Unix and Windows setup callers
  now use the same destination setup/probe operations. Windows execution has not
  been validated on Windows.
- Restored source pending-deletion fences and Drive pack-listing evidence reuse
  from `state-agent/crates/noland-storage/src/reclamation/execution.rs`.
- Provider round-trip and state regressions passed; reclamation tests passed
  (26 passed, 2 ignored), as did exact deletion-key validation. Subsequent
  multi-provider setup validation passed: 12 setup tests and 3 bridge destination
  tests on macOS, using isolated local fixtures.

The unused recursive setup/scaffolding implementation and its obsolete tests
were removed. All 10 remaining setup tests passed. The optimized macOS standalone
package including this cleanup built successfully and was relaunched with an
isolated temporary workspace (PID 21736; process confirmed running).

## Current un-packaged changes

- Removed QuickSave's competing transfer daemon and its direct HTTP dependency.
  Unix Drive/R2 uploads reuse a private rclone backend for listings and stats
  during preparation, using the source pack-reader lifetime. The only client
  calls are `operations/list` and `operations/stat`; publication, payloads and
  exact-key metadata reads use source command/staging paths.
- Connected No Land's `rclone/pack_reader.rs` pool to restore. The reference file
  and `rclone.rs` were clean at the recorded source commit. Native adaptations
  retain the pinned executable and credential-attempt lifetime, and use relative
  socket names for macOS's Unix-socket path limit.
- Restored literal-key streaming reads and source direct retry after a pooled
  HTTP stream failure.
- Replaced upload supervision and bounded metadata reads with the source
  implementations. Removed the alternate Drive chunk controller, ambiguous-pack
  readback and bespoke finalization tracking. Native subprocess/credential
  lifetimes and Windows handle-relative staging cleanup remain OS adaptations.
- Copied source hosted-parent pack classification, shared-pack preservation and
  application-wide deletion planning; connected the source state-agent planner
  and its retention preview flag. The desktop's explicit “Delete all app backups”
  action now reaches that planner through the existing frozen-preview flow,
  including the Windows bridge. Omitted or mixed scopes do not imply whole-app
   deletion. The UI/type suite passed 228 tests; the additional whole-app
   interaction regression passed separately.
- Restored source restore-pause release timing and deletion inventory/execution
  sequencing.
- Full `noland-storage` library validation on aarch64 macOS: **303 passed,
  0 failed, 6 ignored**, including reclamation and pack-reader regressions.
- Earlier service validation: **207 passed, 5 failed, 1 ignored**. Historical
  authority fixes subsequently passed (**210 passed, 2 enrollment failures,
  1 ignored**). Deferred sidecar renewal and polling isolation fixes are
  undergoing focused validation.
- Restore library validation: **140 passed, 0 failed, 3 ignored**.
- The newest upload/metadata/deletion changes have a new storage validation
  result: **273 passed, 0 failed, 4 ignored**. The count excludes tests for the
   removed custom supervisor/readback. All 11 copied source upload regressions
   subsequently passed. The remaining partial-capacity source regression also
   passed separately.
- Focused enrollment validation now passes all four native enrollment tests.
- Latest control/service run: control **26 passed**; service **210 passed,
  2 failed, 1 ignored**. Historical completed-file replay passed in isolation
  afterward; its full-suite retained-artifact failure is not yet explained.
  The import fixture now observes the synchronous initial index instead of
  requiring a redundant background write. Tracking restart fixtures now read
  prepared work from the reopened tracker that owns it.
- The alternate-provider restart/completion regression now passes with a
  canonically identified application fixture. Completion authority checks remain
  intact. Explicit import counter validation passed with background reconciliation
  suspended: both imports reuse the metadata owner without additional tracker
  walks or content reads. An indexed runtime may remain `checking` pending watch
  reconciliation; the test retains dirty-state and `VERIFY_REQUIRED` assertions.
- `noland-state-agent --features native-host` now cross-compiles for
  `x86_64-pc-windows-gnu`. Unix sockets are gated to Unix; native root checks
  preserve complete Windows FILE_ID_128 identities. This is compile validation
   only. Native capture root metadata and the separate Windows execution owner
   were migrated in the later checkpoints below. No Windows runtime acceptance
   is claimed.
- Native capture directory pins and checkpoint publication now use the existing
  Windows handle-relative `SourcePath` APIs with full file IDs; the updated
   state-agent cross-check passed. The later Windows source-owner migration below
   connects boot/recovery; the final capture checkpoint connects execution.
- These changes have not been packaged. The previously recorded package predates
  them; no additional app build was performed.

## CLI and fresh-plan cleanup

- Replaced the legacy CLI with a persistent JSON-lines native workspace session.
  It uses the desktop's actual scope-ticket and pinned-path implementations,
  then dispatches to `WorkspaceService`; no new storage or recovery algorithm.
- Deleted the superseded client, engine and content crates, callers and workspace
  dependencies. Their historical provenance notice remains.
- All four CLI tests and four Python smoke-harness tests passed; the isolated
  built-process smoke test passed. The CLI also cross-compiles for
  `x86_64-pc-windows-gnu` (not Windows runtime acceptance). No live provider,
  credential vault or production workspace was used.
- Removed fresh upload approval and batch-plan generation of QuickSave retry
  storage policy. Historical plans retain strict optional-field validation.
- Shared full-scope directory/confined-symlink capture regression passed.
- Protocol and removed-command migration notes: `docs/CLI-WORKSPACE.md`.
- Fresh-plan and upload-admission regressions passed. The integrated run passed
  CLI (4) and control (26); service reached 211 passed, 2 failed, 1 ignored.
  Both failures were historical fixtures relying on fresh plans to generate the
  retired policy. Fixtures now explicitly construct historical policy; partial
  replay passed, while completed-file replay remains intermittent with an
  unknown retained artifact. A later focused completed-file replay passed;
  this does not resolve the intermittent failure.
- Full tracking validation exposed obsolete duplicate-walk counts and fixtures
  assuming synchronous native event delivery, plus a directory payload-size
  assertion that conflated filesystem stamps with logical payload bytes.
  Updated tests retain no-content-read, metadata identity and native freshness
  assertions. The latest full rerun passed 197 of 198 tests; the remaining
  backoff test still expected the removed second walk after a simulated failure.
  Its count is corrected and the focused rerun passed. Watcher synchronization
  helpers are test-only; production does not add polling or extra scans.

## Approved whole-folder integration

- Removed the blanket refusal of unassigned full-root captures. The same signed
  directory approval now reaches the shared capture/history implementation;
  manual namespaces cannot be rebound to a canonical application head.
- Moved the existing manual-key parser into `noland-state-core::native_scope`;
  this is the desktop's explicit-root identity adaptation, not a new scanner,
  transfer algorithm, or application attribution heuristic.
- File-only approvals remain exact selections. The shared full-scope gate checks
  the actual pinned directory capabilities and rejects manual leaf allowlists.
  Windows retains the same scope constraint in its existing bridge.
- Batch membership accepts approved whole folders and excludes file-only
  sources. Native grants/root verification and explicit Autosave consent still
  apply.
- The whole-folder UI interaction regression passed. Windows CLI compilation
  passed after these changes; Windows runtime acceptance remains outstanding.
- Added isolated service capture → source restore → explicit source deletion
  acceptance, and extended additive-history coverage to a manually approved
  folder. Both pass using the fresh source streaming path without retry storage.
  The complete service suite passed **215 tests, 0 failed, 1 ignored**.
- Tracking reached **197 passed, 1 failed** in the combined run. The remaining
  metadata-admission fixture raced its own asynchronous watcher notification;
  it now waits for that real notification before scanning, while retaining its
  lock-serialization assertions. Its focused rerun passed. No production
  freshness check was relaxed.

## Historical codec ownership

- Legacy codec output previously lost its live owner between pack publication
  and checkpoint acceptance. Cancellation could leave an unregistered `.pack`
  that strict recovery correctly refused.
- Unaccepted results now retain an exact native file pin until durable handoff.
  Joined-worker cancellation and dropped results release only that owned file.
  Once checkpoint persistence starts, recovery retains ownership, including
  ambiguous CAS failures. Unknown-file rejection remains unchanged.
- This applies only to the historical retained-work implementation. Fresh
  uploads continue to use No Land's streaming path without retry storage.
- Added a real-codec regression that drops an unaccepted result and reopens the
  authenticated inventory with its original payload reference intact; it passed.
  Historical restart tests also passed in the complete service run.

## Windows source-owner migration

- `quicksave-noland` now depends on the shared state-agent on Windows as well as
  Unix. Windows `NativeEngine::open` boots the actual `StateAgent` in native-host
  mode and delegates interrupted-operation recovery to `StateAgent::recover`.
- Removed the Windows bridge's independent database opening/integrity/recovery
  loop. Existing Windows handle/provider adapters access the source-owned DB.
  Native-host recovery preserves pending remote claims and restore artifacts,
  skips procfs/remote discovery, and does not replay unsigned path journals.
- The updated CLI cross-compiles for `x86_64-pc-windows-gnu`. This does not
  establish Windows runtime acceptance.
- Moved the existing Windows metadata wire/conversion/validation implementation
  out of the competing bridge into `native_capture_windows.rs`; the bridge now
  consumes that shared implementation. Shared full-root capture preserves
  FILE_ID_128, raw FILETIME metadata, directory/leaf scope and historical
  identity checks, without fabricated Unix mode/ownership.
- Shared streaming capture obtains Windows pre-read identity from the real held
  handle. The resulting receipt reuses that validated pre-read stamp; Unix keeps
  its existing metadata observation without additional filesystem reads.
- The Windows bridge and its tests cross-compile with the shared metadata
  implementation. Both whole-folder source acceptance tests passed again after
  the capture-stamp handoff changed. All 12 native parity tests obtained passing
  results across the initial run and focused rerun. One fixture assumed the
  removed tiny-batch partition; it now explicitly partitions its input to
  exercise concurrent workers while asserting the source production partition.
- Windows streaming metadata now uses the existing handle-backed
  `SourceMetadata` at every source boundary, including post-read stability.
  This replaces (rather than supplements) the `std::fs::Metadata` observation
  which cannot establish a complete Windows identity.
- At this checkpoint Windows capture execution remained separate; the later
  capture checkpoint connects it. Native Windows runtime/metadata restoration
  acceptance and service/tracker ownership replacement remain open.

## Windows operation scheduling replacement

- Replaced the Windows bridge's `mpsc<Job>` queue, `JoinSet` worker scheduler and
  active/cancellation map with the actual `StateAgent::operations` manager.
  All upload/restore/deletion jobs use its transfer lane; local authenticated
  restore recovery uses the same joined owner.
- Source reference: `state-agent/crates/noland-state-agent/src/operation_manager.rs`
  and `operation_manager/execution.rs` at the reference checkout above.
  Execution, lane admission, cancellation and running leases remain source code.
- Native runtime adaptations: an event-driven idle wait observes the source
  running lease; the host closes admission before shutdown. A source cancellation
  subscription signals existing Windows synchronous handle readers, while the
  existing source finalization scope preserves asynchronous claim/session
  cleanup. This is required by native restore and credential-handoff lifetimes.
- Removed the 50 ms worker-loop wakeup. The remaining runtime timer only expires
  bounded in-memory credential reattachments; it does not schedule storage work.
- Source operation-manager validation passed **18 tests**, including native
  cancellation/drain and queued terminal-callback ownership. Windows bridge/tests
  cross-compilation passed. All **12 native streaming parity tests** passed
  together after the portable metadata adaptation.
- Unix shutdown and source cancellation/drain now wait on source owner-release
  events rather than checking the owner map every 10 ms. An exact-operation wait
  is being validated separately from the all-idle wait.
- Windows execution is not established by compilation.

## Windows repository/deletion owner replacement

- Windows preview and transfer admission now call the source
  `repository::acquire_scoped` through a native-only API. Removed the bridge's
  separate repository mutex, local lock owner, claim-recovery loop and cleanup
  journal. Source diagnostics retain claim-cleanup failures separately from a
  durable transfer result.
- The Windows native identity adaptation preserves the existing privately pinned
  workspace instance and its exact keyed owner hash, so original interrupted
  claims remain recoverable by the same instance.
- Cloud deletion now executes the same extracted source deletion body as the RPC
  path: repository admission, throttled progress, deletion, browse invalidation
  and claim finalization. The native consent/frozen-plan wrapper remains.
  Removed the Windows per-progress-write deletion observer.
- Shared fresh streaming now selects the portable direct reader on Windows.
  Immutable source streaming receipts use the existing native CAS staging and
  publication adapter on Windows, including real directory/volume barriers.
  This replaces Unix-style directory opens in that receipt path.
- Full Windows capture was not connected at this checkpoint; the subsequent
  prepared-state, capture and completion sections record that integration.
- Repository tests passed (15), deletion tests passed (9), and the Windows bridge,
  tests and CLI cross-check passed for this repository/deletion change.
- The broader native run found four fixture failures: two historical boundary
  tests no longer opted into retired-format production, and two resume fixtures
  omitted native boot's private directory setup. Corrected the fixtures without
  relaxing production admission; all 36 native-filter tests subsequently passed,
  including streaming parity and historical boundary/resume coverage.

## Windows shared restore execution

- `windows/pipeline.rs::download` now calls the existing state-agent restore
  implementation through `restore::run_native_restore_with_provider`. The source
  body is shared with `run_restore_with_session`; the native entry borrows the
  host's checked provider so transport and credential ownership are not duplicated.
- The bridge translates its authenticated frozen plan into `NativeSelection` and
  installs the source restore control before admission. Its original commit and
  manifest digest are checked before selection projection.
- Removed the bridge's restore transfer/progress orchestration, attempt recorder,
  commit recorder, workspace allocator and local recovery implementation.
- Native filesystem adaptations retain Windows's historical
  `restore/<operation>/<attempt>` layout and newest-attempt recovery semantics.
  New native staging directories use the existing private-directory adapter.
- The source handles an authenticated, clean, already committed restore by
  finalizing the original operation without creating another attempt.
- Updated isolated whole-folder acceptance to exercise this source host entry,
  reject an incorrect frozen revision before any destination write, and check
  committed recovery without another attempt.
- Isolated whole-folder validation passed (3 tests). The complete service suite
  then passed **215 tests, 0 failed, 1 ignored**, including source restore
  finalization after credential ownership ends.
- Latest Windows bridge/tests and CLI cross-compilation passed, including shared
  restore completion. This is compilation, not Windows runtime acceptance.
- The complete source-agent suite reached **406 passed, 3 failed, 2 ignored**.
  All 19 operation-manager tests, restore claim/finalization tests and session
  storage tests passed. Remaining retry fixtures created an unprotected retained
  lease or relied on the now-forbidden PATH helper fallback. The retained-lease
  regression now passes. Retry fixture validation reached 67/68; the final fake
  helper lacked source destination admission's `lsd` command. Its local-only
   implementation is added; the integrated source rerun passed **409 tests,
   0 failed, 2 ignored**.
  The helper is digest-pinned in its isolated process and embeds its interpreter
  and sandbox, preserving the production launcher's cleared environment.
- The subsequent sections complete fresh Windows capture wiring. Windows runtime
  acceptance and the service/tracker ownership replacements remain outstanding.

## Shared Windows capture persistence preparation

- The source prepared-state writer now uses protected create-new staging,
  `SourcePath` publication and the existing storage
  `native_windows::replace_private_file` primitive on Windows. That primitive is
  reused unchanged rather than recreating its NT handle/rename/barrier logic.
  Unknown retained partials are not truncated.
- Prepared-state and streaming-receipt readers share the source decoder. Windows
  uses its bounded private no-follow handle reader for both.
- Pending source capture binding is now enabled on both native platforms.
  Historical Unix retry-format production remains explicitly fixture-only.
- Closed the ordinary source-proof writer before Windows publication acquires
  its write-denying control handle.
- These changes prepared the shared capture path, connected in the next section.
  Windows bridge/tests and CLI cross-compilation passed with these changes.

## Fresh Windows captures use source execution

- Both hosts now export the same `capture_control` contract, source node/stamp,
  coverage, root-role and full-scope types. The duplicate Windows contract and
  full-scope binding validator are removed. Windows stamp conversion preserves
  all 128 identity bits and both timestamps.
- `upload_captured_guarded` installs the actual `native_capture` coordinator and
  stores its exact `NativeSelection`. Fresh work uses `Work::SourceUpload` and
  `backup::run_native_backup_with_provider`, sharing the source backup body,
  repository admission, streaming capture, receipts, transfer and publication.
  The host borrows its existing checked transport.
- Source terminal publication waits for host transport/credential finalization.
  Saved confirmation uses the accepted source receipt and existing authenticated
  post-COMMITTED manifest cache. It creates no Windows commit/drain journal.
- Retired `Work::Upload` execution remains for historical frozen-plan recovery;
  fresh admission cannot create it. Removed legacy expected-file freezing and
  metadata walking from fresh submission. Fresh Windows captures no longer write
  ordinary retry locators and require new operation IDs/current approval after
  failure.
- Native reconciliation now indexes paths from the installed source capability,
  rather than walking approved trees again after full-scope capture admission.
  Windows uses the same exact-path source reconciler with native handle metadata.
  Per-app capture admission no longer dirties/validates unrelated native apps.
- The isolated upload → restore → explicit deletion acceptance passed with the
  borrowed-provider upload entry, completion-before-handoff rejection, wrong
  receipt/repository rejection and actual source completion. Exact-path source
  validation passed **409 tests, 0 failed, 2 ignored**; service validation passed
  **215 tests, 0 failed, 1 ignored**. Windows engine, service, CLI and bridge tests
  cross-compiled after the source recovery wiring.

## Completed-capture recovery and service cleanup

- Windows `source_capture.rs` translates the original device-authenticated native
  work into `native_capture::resume::reattach_original_capture`. The source owns
  immutable proof reconstruction and exact selection/history validation.
  `native_completed_capture_manifest` reads the existing repository/key-bound
  committed cache only after the source operation is finalized and drained.
  Recovery opens no transfer session, queues no upload and issues no new grants.
- Retired Windows `capture::freeze`, full-scope preparation and preflight census
  are compiled only in compatibility tests. Fresh production calls cannot enter
  those producers.
- Removed the service's timed upload-authority audit and its blocking-worker
  ownership. Source capture/publication boundaries retain the native guard;
  service progress projection no longer launches another root/grant audit.
- Extended whole-folder acceptance through loss of the in-memory source receipt,
  Tracker reopening, authenticated local cache recovery, original receipt
  reattachment and final acknowledgement before restore/deletion. The first run
  found that the existing test recovery helper assumed a canonical discovered
  app; it now resolves the actual approved manual namespace. The focused
  upload/restart/restore/deletion acceptance rerun passed.
- The latest complete service run passed **212 tests**, failed that new recovery
  fixture and ignored one benchmark. Two tests belonging to the deleted timed
  audit were removed. Windows cross-compilation passed for these changes.
- Failed-capture replacement is now a shared `StateAgent` lifecycle query used by
  both native hosts. Windows fresh manual approval can request new frozen work
  only after the original exact failed operation drained without entering
  publication or retaining repository cleanup. It never resumes the old upload.
- The focused failed/drained/unpublished replacement regression passed. Updated
  Windows bridge/tests, service and CLI cross-compilation passed. Full tracking
  validation now passes **198 tests, 0 failed**.
- The optimized standalone macOS build finished (128.82 MiB, native debug
  profile, `opt-level=2`, dependencies `3`). The packaged executable launched
  as PID 9328 with `QUICKSAVE_DEV_WORKSPACE` set to a fresh private temporary
  directory and created its isolated `data` and `home`. That package predates
  the following edits.

### Source ownership and Windows registration

- Batch handoff now waits for worker release (`OperationManager::wait_stopped`)
  and desktop receipt completion. Removed the 25 ms cancellation loop, 250 ms
  group drive timer, duplicate cancellation map and repeated group plan read
  for progress. The group ledger and coordinator are still present.
- Full macOS service suite: **213 passed, 0 failed, 1 ignored** including the
  restart/restore/deletion case. The focused batch suite also passed (35).
- Fresh Windows uploads persist the exact `native_selection` only in the
  StateAgent operation row, not a second `.plan`/`.device` pair. The desktop
  retains only the in-process approval context alongside completion access.
  Original selection recovery uses the authenticated committed manifest and
  device-bound work. Historical transfers keep their existing reader.
- Windows registration no longer inventories either tree, builds a second UI
  listing, or writes the application before `native_register`. Windows path
  alias exclusion uses the existing native approval resolver. Hard-link
  confinement uses the opened payload's link count at source capture instead
  of comparing an earlier tree census. Bridge, service and CLI cross-check passed.

### Source worker ownership and receipt handoff

- Ordinary transfer completion joins `OperationManager::wait_stopped` on both
  hosts. Activity requests project source progress on demand. Only an unavailable
  or unusable joined result needs another status read. The service suite passed
  **213 tests, 1 ignored** after this change.
- Recent activity reads the source monitoring header and runtime projection
  with one ordered query. Both hosts reuse single-operation display handling
  without a matching-list read followed by up to 50 individual journal reads.
  The StateDb monitoring suite passed **12 tests**, including committed reads
  while another thread holds the writer.
- Fresh Windows completion lookup uses the existing source operation projection
  and original pending work. Historical locators remain readable. Removed the
  unused Windows map of publication callbacks, root copies and weak receipts.
- A group now starts on the same StateAgent `OperationManager` control lane
  as its child transfers' source manager. The existing `child_scope` links
  cancellation through the Tracker handoff. `native_register_for_child` permits
  registration between transfers only when the child's own parent is the sole
  running owner. Ordinary registrations still require idle storage. Removed
  `ExplicitGroupExecution`, the group task registry entry, local running and
  cancellation flags, and the duplicate live activity map. The source manager
  suite passed **19 tests**. Live publication uses the manager's execution-bound
  cancellation receiver rather than reopening a signed control chain per call.
- The signed immutable desktop approval still supplies installation-specific
  selections. Within one run only the admitted child is reobserved after a
  handoff. Explicit reattachment supplies the first observation of retained
  children, removing the separate authentication walk. Restart and cancellation
  still resolve the fixed set. The joined
  source/Tracker proof is now the only new completion marker; historical
  `completed-*.json` signatures are read for compatibility. Removed the second
  completion write and post-worker proof reconstruction.
- Tracker uses one record publication for baseline, exact frame retirement and
  generation on both live and recovered acknowledgements. Full-scope live work
  shares its immutable captured snapshot, and index installation reuses the
  existing measured identity and quota totals.

- Unix and Windows share the approved group binding parser, source submission
  MAC, root fingerprint, selection verifier and committed history projection.
  Windows uses the same operation-manager child scope for registration and
  completion recovery. Both hosts put parent ownership in the existing queued
  row. The native host still owns device consent and per-provider credentials.
- `native_layout` supplies logical roots and file IDs across Tracker, capture
  and restore. History uses direct directory names and pinned directory stamps,
  authenticates immutable records once and reads new control records through
  the original signed ledger reader. The unused shadow lifecycle was removed.
- Accepted Tracker work references the original frozen inventory. Its signed
  `originalBytes` binds the original charge in the combined frame quota.
  Legacy self-contained accepted frames remain readable. Initial and accepted
  frames use the existing measured sidecar writer. Receipt completion skips
  superseded generations and reuses an unchanged installed index. The live
  metadata comparison still detects unreported changes to directory stamps.
- Validation before the compact-frame change: 107 bridge, 213 service and
  198 Tracker tests passed, four ignored. The focused source run passed 32
  tests, native layout and restore passed 14, and the subsequent history run
  passed 59. The Windows bridge, service and CLI cross-compiled.
- `verified_tracking_record` returns the exact software record from the locked
  grant verification. Explicit fresh uploads and new group children now use
  that record for StateAgent's failed-work release decision. This removes the
  separate workspace snapshot, two software reads and a blocking-task hop.
  It gives no replacement authority to a retry or a status request.
- `backup/group.rs::validate_completed` now handles the source application's
  revision, mode and cache policy for native completed-capture resolution too.
  The source saved-selection and completed-child reuse run passed five tests,
  including a new local mutation after the first child's publication.
- December 14 integration: the macOS bridge passed 107 tests (three ignored),
  service 213 (one ignored), state 185. The last full Tracker run passed 197
  of 198; the remaining attribution fixture raced asynchronous rename delivery.
  After synchronizing the fixture, all five attribution cases passed. The
  13 bridge completion cases passed after sharing the selection comparison.
  Windows GNU cross-check passed for bridge, service and CLI. One optimized
  macOS development bundle (128.78 MiB) launched in a new isolated workspace;
  process and workspace creation were observed. This was a launch smoke test.

### Native group persistence and metadata admission (December 14)

- Source: `no_land` `cc405b1b8cb5b40e6bc18337f446015ba2d02624`,
  `state-agent/crates/noland-state-agent/src/{backup/group.rs,backup.rs}`
  and `noland-state-db/src/store.rs`. The active fork shares the
  `backup_children_v1` reader and writer. The desktop passes its existing
  StateAgent database on both platforms. A `native_backup_selection` row is
  immutable consent metadata, excluded from interrupted transfers, recent
  operations and health counts. Repository cleanup stays on the owning child.
  The source all-app runner reuses its parent and child reads.
- Native selection must distinguish installations of the same application
  and preserve the exact approved root bindings. A signed `binding.json`
  authenticates the ordered child pages in StateDb. New groups do not write
  `job-*.json`. Only an original signed header without a source-selection
  version can reference historical job files. A missing DB row cannot trigger
  discovery or use an old file. Preview and execution share a provider digest
  and software lookup table per snapshot.
- The desktop keeps its ordered child iterator across joined transfers.
  An explicit retry authorizes only the retryable children observed for that
  run; the source manager owns the parent exclusively. Restart needs fresh
  retry approval. No new per-child retry files or retry-ID lists are written.
  New signed selection headers use version 2. Cancellation and explicit
  resumption update the StateDb parent state without changing its membership
  or writing control files. History uses the state from the same selection
  read; live transitions update its existing display projection. The state
  alone never grants execution. Original signed job groups and version 1
  selections retain their signed control chain for compatibility.
- Metadata import uses the same pinned Tracker and locked workspace admission
  as commit. This replaces separate revision, bundle, policy and root reads.
  `WorkspaceStore::app_tracking_policy` already authenticates the enabled
  policy. The source run passed eight agent and 16 DB tests; service runs
  passed 21 metadata and 45 group tests. This work postdates the packaged
  launch above.
- On Windows a joined failed or cancelled source child retains bounded,
  invalidated-session access for submission authentication, without a
  completion plan. Replacing the same operation no longer charges both
  sessions to the retention budget. Windows GNU cross-compilation passed
  for bridge, service and CLI; the native behavior has not been exercised.

### Shared dispatch and immutable desktop inventories (December 15)

- Extracted `backup::run_backup_all_targets` from No Land's `run_backup_all`.
  Both paths use the same ordered loop, parent cancellation and child scope.
  `OperationCoordinator::run` joins existing owners before dispatch, then
  holds each source scope through submission, join and receipt finalization.
  The desktop supplies installation-specific approval, provider access and
  activity reporting. Source dispatch and operation-manager tests passed
  (26), as did the focused desktop group suite (45).
- A version 2 initial work frame references the exact immutable index named
  by its signed record. It no longer serializes the inventory into a work
  file. Recovery authenticates those bytes even after a new scan rotates the
  current index grant. Both quota owners count `metadataBytes` once alongside
  the initial and accepted frames. Version 1 embedded inventories remain
  readable. The workspace transaction returns the merged work row directly.
- A confirmed full capture whose receipt index is still installed signs that
  same file as the destination baseline. Merged selections and historical
  results retain independent files. A baseline grant is destination-specific
  and independent of the current index grant.
- Absolute Unix links now produce the same typed root failure as relative
  escapes. Synthetic container enrollment retains independent readable roots
  without authorizing full capture. Manual scans still reject escapes. The
  specific application behind the earlier live scan report was not identified.
- No Land's Linux Docker observation and package baseline are not desktop
  per-installation watcher, autosave or provider-baseline implementations.
  Those native adapters, signed root approvals and restart evidence remain
  desktop-specific. Windows GNU cross-compilation passed for the bridge,
  Tracker, state, service and CLI. Windows runtime acceptance remains open.
- macOS integration passed 107 bridge, 214 service and 185 state tests
  (four ignored). Tracker passed 196 of 198 in the integrated run; both
  remaining fixtures passed after synchronizing their writes with the
  retained watch session. The optimized development bundle (128.77 MiB)
  launched as PID 47844 and created `data/` and `home/` in a fresh isolated
  workspace. This launch confirms startup, not live provider acceptance.

### Shared metadata hashing and restart hydration (December 15)

- Moved the buffered `compact_json_hash` implementation from No Land
  `state-agent/crates/noland-storage/src/metadata.rs` (cc405b1b) to the
  fork's `noland-state-core/src/compact_json.rs`. The native adaptation
  carries the existing document limit and reports the serialized byte count.
  Storage still emits `blake3:` wire digests; Tracker and signed desktop
  records still use raw hex, and Windows retry and receipt bindings use
  binary digests. Native plan sizing no longer builds a second JSON buffer.
- The native selection parser deserializes the borrowed operation value.
  A freshly authenticated baseline and index referencing the same immutable
  `index-` file now share one decoded snapshot on startup. The baseline and
  manifest grants remain independent. Saved index hydration uses the hash
  already established on read and one validated summary. Reconciliation
  reuses the stored file counts and content state. Full-scope evidence uses
  the authenticated destination baseline hash rather than serializing its
  inventory again.
- `discovered_installation_restores_original_bytes_and_preserves_local_files`
  runs the inventory planner against a synthetic Steam manifest, approves the
  discovered installation, then exercises native capture, local publication,
  Tracker acknowledgement, restore and explicit deletion. Restored files
  match the originals and deletion leaves local files intact. This uses an
  isolated filesystem backend, MemoryVault and LocalStorage.
- Nine source capture and two storage metadata tests passed. The extended
  wire compatibility test passed for raw and compressed documents at the
  exact byte limit and rejected a one-byte smaller limit. Windows GNU checks
  passed for the bridge, service, Tracker and CLI.
- The macOS bridge passed 107 tests and service passed 215 (four ignored
  in total). Tracker passed 198/198 on the full rerun after the deletion
  fixture waited for the retained watch event before scanning. These
  changes postdate the 128.77 MiB development bundle.

### Inline group execution and shared Tracker reconciliation (December 15)

- `OperationCoordinator::run` passes approved IDs to the source
  `backup::run_backup_all_targets` loop. The control-lane parent polls each
  admitted transfer directly after releasing the admission lock. Removed
  the separate desktop child task, its task registration, and the intermediate
  retry work slot. The source transfer lane still owns the real upload.
  A child lease spans the local receipt handoff, including cancellation.
- The group starts with one summary. A handoff moves one child between
  counters and folds its joined progress into the corresponding phase and
  unit. Restart joins original owners before dispatch. Cancellation uses
  the same drain/finalization path on restart and explicit stop; cancellation
  evidence alone cannot authenticate a completed upload.
- `Shared::reconcile` and `ReconcileInput::prepare_index` use the same
  inventory summary, snapshot comparison, quota calculation, staging and
  installation. The background commit remains conditional on the reserved
  workspace revision. Unchanged authenticated indexes reuse their original
  snapshot and grant. Changed indexes are measured while writing, with no
  separate serialization for identity. Unix metadata-only scans release
  each root listing after consuming it.
- The native worker borrows watcher routes, and accounts for queued hints
  under one app-map lock before releasing it for filesystem work. Ported
  `Watch::event` loss masks and `Capture::reusable_hash` exclusions from
  `state-agent/crates/noland-state-agent/src/docker_upload/tracking.rs`
  (cc405b1b) into `noland-state-core/src/native_scope.rs`.
  Exact selected leaves still filter sibling events.
  Desktop extensions are case insensitive. Fresh reads follow
  `native_capture::prove_reuse`: native watcher silence cannot authorize
  skipping content reads.
- No Land's Linux launch lock, container write audit and app-ID dirty
  paths cannot represent desktop installation grants or distinct provider
  receipts. The native Tracker retains those bindings, opt-in autosave,
  OS observation, and the signed workspace index and frozen-work readers.
- Integrated macOS regression run: 215 service tests passed (one ignored)
  and 198 Tracker tests passed. The unchanged-index regression now expects
  zero serialization passes and zero index emissions. Windows GNU checks
  passed for the bridge, Tracker, service and CLI. Linux GNU Tracker
  cross-compilation passed with `blake3/pure`.
- The final focused run passed 40 service and two Tracker tests. The
  optimized macOS development bundle (128.88 MiB) launched as PID 63107
  and created `data/` and `home/` in a fresh isolated workspace.
