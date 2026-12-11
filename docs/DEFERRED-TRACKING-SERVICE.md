<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Deferred app tracking in the native service

The service opts in to `TrackingPolicy::defer_idle_rescans`. Launch and status polling are not app discovery or source reconciliation requests.

- **Startup:** Verify the stored tracking policy, approved root identities and grants, and authenticate the saved baseline and index sidecars. The existing index can be browsed but is not proof the source is unchanged. On Windows, already-linked SQLite history can still annotate pending display rows. It does not issue a current source acknowledgement. Startup no longer runs the source metadata importer: even with a signed sidecar, that importer can revisit the live source. It also does not run discovery when a verified policy exists but there are no saved records.
- **Status:** `app_tracking.refreshRecommended` is always a JSON boolean. It is `true` for ready startup with a verified policy and no live inventory pass (including zero saved records), or after a nonfatal incomplete explicit refresh. The user can select **Refresh app tracking**; `true` does not mark an app complete or Saved and is not an upload gate. Partially available saved indexes keep the valid apps browseable with per-app diagnostics. A failed policy check, failed hydration, or inability to verify any of the saved indexes is an error, not a ready recommendation.
- **Explicit work:** Enable and Refresh still run scoped discovery and materialization with native approvals and pinned bases. The Windows fresh-index source DB handoff remains on that path. Manual upload retains native preflight, grant and root pins, exact selection reconciliation, target-only engine registration, and capture/publication checks. If no Windows source revision was acknowledged in this session, the regular rooted capture path is available after its normal checks; a historical DB row cannot substitute for the acknowledgement. Signed batches still resolve each frozen child by its signed identity and reconcile within that child's approved roots. Restart/retry does not widen scope or recapture completed work.
- **Autosave:** Persistence and approval are unchanged. The deferred tracker can reconcile a separately approved app after a routed change; startup or a gap alone does not authorize that scan or upload. See [Deferred native tracking](DEFERRED-TRACKING-TRACKER.md) for watcher behavior and limitations.

## No Land oracle

Reviewed read-only: `no_land` at `6054cdf4d6223488f19a9a07ad10557b0b102b9f`, `state-agent/crates/noland-state-agent/src/docker_upload/tracking.rs` (`spawn`, `prepare`, and `verify_capture`). The idle worker drains retained watches and marks lost coverage dirty; capture preparation and reuse validation are scoped to one app. The immutable upstream snapshot's `backup.rs::run_backup_inner` likewise reconciles the selected app when required, and `backup/group.rs::plan` preserves frozen child IDs on retry. QuickSave does not copy the managed Docker launch-lock/audit proof or infer trust from watcher silence. No oracle code was copied or executed.

## Regression coverage

Isolated service fixtures cover production startup with and without saved indexes, an unavailable discovery base that is only opened by explicit Refresh, signed file-index browsing across an offline change, and selected-scope reconciliation. Windows fixtures exercise the production hydration path with source preparation enabled and assert zero startup preparation or import transactions, then exercise explicit registration. The Windows durable fixtures require the existing volume-flush capability. A service upload fixture checks that the recommendation does not block an approved exact upload or retry.

### Linux validation (2026-12-07)

Ran `cargo test -p quicksave-service --lib --offline --locked --jobs 1 --target-dir target/diagnostics-ui-validation <filter> -- --test-threads=1` using the cached host toolchain and registry, `CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`, and a 180-second limit per invocation. The first invocation reached that limit during compilation; reusing the cached artifacts completed the run.

| Filter | Result |
| --- | --- |
| `production_startup_with_policy_but_no_saved_records` | 1 passed |
| `approved_folder_keeps_its_saved_index` | 1 passed |
| `diagnostic_tests` | 19 passed |
| `capture_integration_tests` | 0 passed, 18 failed; each stopped before capture with `fixture prepare: freeze actual Tracker metadata work` / `upload is in backoff` |

A `strace` rerun of `actual_selected_capture_is_custom_and_empty_selection_never_grants_full_permission` showed repeated `inotify_init1(IN_NONBLOCK\|IN_CLOEXEC) = -1 EMFILE` before the same preparation failure. Three additional isolated checks run directly from the built service test binary passed: explicit Linux launcher Refresh, partial-versus-failed hydration status, and the injected manual upload/retry fixture. That run did not validate capture. After fresh inotify instances were available again, the same Linux `native::capture_integration_tests` filter passed all 18 tests, including restart and original-revision verification. Windows GNU `quicksave-tracking` and `quicksave-service` test targets type-checked offline. Windows and macOS tests were not run. No live providers, live app state, or Docker were used; no checks or fixtures were relaxed.
