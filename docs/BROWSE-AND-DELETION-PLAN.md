# QuickSave: faster backup selection, file pages and deletion review

Review: 2026-12-19. Companion to No Land
`docs/plans/shared-storage-browse-and-deletion.md`. The current measurements
are in `docs/DELETION-PIPELINE-PERFORMANCE-AUDIT.md`, first section. Earlier
iterations in that audit are historical, not the current implementation.

## Implementation and measurements (2026-12-19)

The desktop passes its current revision across views. The service checks
provider scope, serializes refreshes per provider, reuses matching snapshots
for 30 seconds and indexes app history. The navigation fixture made one
catalog call across backups, history, pending and back. Resident file pages
use one bounded 32 MiB display projection with commit-bound cursors. A test
fails if page two opens the manifest again. Downloads still use live plans.

Deletion reviews render 50 dependencies per page from one frozen response,
up to 1,024 dependencies (Windows: 1,024 total targets). Larger reviews fail
closed. The desktop requires visiting every page before acknowledgement.
Shared inventory and sizing timings are logged separately; the dialog shows
an immediate waiting status. The 32-backup single-selection fixture measured
692 ms preview and 1,190 ms execution. Live provider timing, Windows runtime validation,
streamed progress and server-paged reviews beyond the bound remain open.

## Original review: Priority 1 — reuse one authenticated browse revision

`apps/desktop/src/App.tsx::BundleBrowser` clears rows on each request. Moving
between All backups and App history resets the cursor. The pending panel also
starts without a cursor. `quicksave-service/src/lib.rs::catalog_page` requests
access and calls the engine on **every** cursorless query, replacing the
provider projection even when only the view changed. `catalog.rs::page` then
filters rows from the beginning to locate a cursor. Selecting a displayed row
itself is local. Measure service calls, coalesced reads and actual remote I/O
separately: Windows already coalesces overlapping refreshes.

1. Give the browser a scoped snapshot handle and explicit refresh intent.
   Share one fetch across apps, bundles, history and pending views. Use
   `CatalogView::Apps` for a compact app-first view where appropriate; preserve
   direct access to all versions, distinct modes and partial coverage. Bind
   reuse to authenticated workspace/provider/root/account/key scope and actual
   revision, not just `providerId`. Bound lifetime, bytes and entries.
2. Build per-app row offsets and cursor-key indexes once in `catalog.rs::replace`.
   Page by validated revision/filter/key, preserving deterministic order,
   byte limits and rejection of stale cursors. Keep same-scope rows visible
   during refresh; clear selection and plans on incompatible identity changes.
   Invalidate after backup, deletion, recovery or profile changes. Refresh on
   explicit request and terminal mutations, not merely navigating back.
3. Verify a warm round trip through history, pending and page one makes zero
   additional provider calls. Test concurrent requests, stale completion,
   revoked access, failure and two profiles with identical app IDs.

## Priority 2 — stop reopening the same file manifest

`bundle_files` obtains access and invokes the engine on each page. Unix
`quicksave-noland/src/native.rs::files` rereads and sorts the full manifest;
Windows `windows.rs::files` also calls `manifest` before paging. Files are
already opt-in. Do not fetch every app's manifest when opening the picker.

- Reuse No Land's verified metadata and identity checks. Build a bounded
  in-memory display projection or compact sorted offsets once per authenticated
  bundle/commit and repository scope. Share concurrent first reads and evict
  on memory pressure. Never retain a full set of renderer DTOs for a huge tree.
- Bind file cursors to revision, app, bundle, commit and scope. Handle eviction
  with explicit reload; discard stale replies. Keep restore and deletion
  authorization independent from display data. Revalidate live state before
  acting. Test identical ordering/file IDs, exact page boundaries and no
  manifest reread or repeat sort on resident subsequent pages.

## Priority 3 — faster verified deletion review

- Trace `prepare_delete` → Unix `native.rs::preview_delete` / Windows
  `windows.rs::preview_delete` through admission, inventory, sizing, release,
  dependency projection and first rendered review. Both adapters hold a
  submission lock. Measure lock wait separately. Preserve exclusive mutation
  admission; do not block independent display reads on rendering or paging.
- Port No Land's shared preview observer and small-selection sizing strategy
  into `shared-storage/` with source provenance and refreshed fork hashes.
  Keep `upstream/no-land/` immutable. Do not duplicate the dependency algorithm
  in the service. The existing 32-bundle fixture takes 921 ms for preview with
  130 reads and 3 lists at 15 ms injected latency. Small-pair parallelism alone
  did not reduce the read count.
- Show requested identities immediately, then verified affected backups and
  retained shared objects. The service currently requires exact dependency
  counts and caps inline dependencies at 256. For larger reviews implement
  bounded pages bound to the native preview ID and digest, with complete
  dependency acknowledgement before confirmation. Never truncate the set,
  treat a pending-plan cursor as a new preview or infer physical deletion from
  visible file rows. Reject expired/replaced plans.
- Preserve additive native history. Only explicit user-confirmed deletion may
  reclaim cloud objects. Keep fresh execution inventory, frozen scope, recovery
  and both absence checks. Evaluate persistent exact-key operations only after
  profiling command overhead on each supported adapter.

## Validation

Use isolated temporary repositories and mock latency only. Record time to
first usable app, history page, file page, first progress and verified review,
plus provider requests, transferred bytes, peak memory and execution time.
Target warm pages under 200 ms, first progress within 250 ms and a 50% cut in
matched 32-bundle preview time. Test provider switches, catalog recovery,
shared packs, missing objects, invalid receipts, interrupted deletion and
surviving restores. Verify Unix and Windows adapters separately and run
`scripts/verify_repository.py`. No live account or cloud deletion is needed.
