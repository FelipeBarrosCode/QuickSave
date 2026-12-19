# Deletion listing, review and execution audit

## 2026-12-19 active fork

The historical iterations below include changes that were superseded. The
current No Land port admits up to four concurrent small encrypted pairs (eight
requests, 32 MiB speculative budget), decodes one pair at a time and isolates
large pairs. Receipt checks and post-authentication marker checks use the
full read window. Small pack selections use exact stats or Drive shard
listings; empty selections skip sizing. Receipt publication uses up to four
workers with 8 MiB per manifest; larger manifests run alone. New receipts check
the exact marker, frozen manifest hash and plan-bound receipt readback. A failed
window drains before any marker is removed. The six-target fault fixture observed
four concurrent publications and completed the same plan on retry. Empty
directory removal also uses a bounded window. Native uploads remain additive.

Latest isolated run of the fixture below (15 ms injected latency):

| Backups | Preview | Execution |
| --- | ---: | ---: |
| 1 | 112 ms | 523 ms |
| 8 | 214 ms | 617 ms |
| 32 | 692 ms | 1,190 ms |

The 32-backup preview made 130 metadata reads and two listings plus an exact
pack stat. The preceding 700/1,210 ms result is close enough that the difference
may be run-to-run variation. Only one target was selected, so this fixture does
not measure multi-target receipt concurrency. It injects latency into reads and
listings, not stat, and excludes desktop and claim setup. This measures
explicit deletion in a temporary local repository, not cloud upload performance.

## Scope

Code review and isolated native-storage fixtures. No live account, credential
vault or application state was inspected. These findings do not establish the
duration of the user's current cloud operation.

## Original critical paths (before optimizations)

1. **Preview scans the repository, not just the selected backup.**
   `reclamation.rs::inventory` recursively lists `bundles`, loads the authenticated
   catalog, then iterates committed bundles serially. Each live bundle reads a
   deletion receipt, manifest, pack index and commit marker. Only the manifest
   and index can overlap, subject to provider tuning. This is required to find
   shared-pack dependencies, but the serial scheduling magnifies network latency.
2. **Pack sizing lists the complete pack namespace.**
   `build_plan` recursively lists `packs` even when the selection references only
   a few packs. The existing algorithm is bounded but its cost follows repository
   size rather than selected object count.
3. **Catalog recovery can duplicate substantial work.**
   If a published catalog cannot be loaded, `load_catalog_document` reconstructs
   it from committed bundles. Preview subsequently performs its own inventory.
   A normal catalog read also lists deletion receipts and authenticates them.
4. **Review has admission overhead before inventory.**
   `rpc_handler/deletion.rs::prepare` acquires and releases repository admission.
   The native adapter holds its submission mutex throughout preview. The storage
   microbenchmark excludes provider setup, this admission and the desktop IPC.
5. **Execution repeats inventory after user confirmation.**
   `execution.rs` compares a fresh repository inventory with the frozen preview,
   verifies target fingerprints and checks for newly introduced references.
   This is a correctness boundary, not a cache that can simply be discarded.
6. **Each pack has four control operations.**
   Normal execution performs preflight stat, exact DELETE, immediate absence
   stat, and independent final absence stat. Metadata gets DELETE and two absence
   checks. Execution has a rolling window capped at four requests. The existing
   115-pack regression explicitly requires 345 pack stats plus 115 deletes.
7. **Deletion does not use the persistent control transport.**
   `rclone/daemon.rs::persistent_control` accepts only `lsd` and `lsjson`.
   `delete_prevalidated` therefore falls back to the command path for each exact
   DELETE. Reads/stats may use the daemon when enabled; it would be incorrect to
   claim all listing requests start fresh processes.
8. **Some finalization work is serial.**
   Per-target deletion receipt publication/readback and empty-bundle cleanup are
   loops outside the four-worker deletion window.
9. **Preview has no phase-specific progress.**
   `BundleBrowser::previewDelete` waits for one completed preview response.
   Execution has detailed progress, but the inventory work before review does
   not tell the user how many backups have been checked.

## Recommended order

- Instrument preview phases: provider setup/admission, bundle listing, catalog,
  receipt/manifest/index validation, pack sizing, and dependency closure.
- Use bounded cross-bundle inventory concurrency with a total decoded-metadata
  memory budget. Preserve post-read commit-marker validation and drain admitted
  requests on failure.
- Compare exact selected-pack stats against full-prefix listing; use the bounded
  cheaper strategy without treating an incomplete listing as deletion authority.
- Add exact-key deletion through the existing persistent transport, retaining
  provider-specific permanent-deletion semantics, cancellation and verification.
- Consider bounded receipt publication and directory cleanup after the required
  phase barriers.
- Keep confirmation-time revalidation. A reusable authenticated reverse-reference
  index would be a larger format/protocol change, not merely a UI cache.

## Reproduction

`reclamation::optimization_tests::deletion_preview_history_latency_benchmark`
creates 1, 8 and 32 independent committed backups, publishes their catalog, and
selects one backup for preview/deletion. It injects 15 ms into each small metadata
read/listing, reports request counts and phase timestamps, and deletes only its
isolated temporary fixture.

```sh
cargo test --locked --offline --target aarch64-apple-darwin \
  -p noland-storage --lib deletion_preview_history_latency_benchmark \
  -- --ignored --nocapture --test-threads=1
```

Run from `shared-storage`. Synthetic latency is not measured Drive latency.

### Measured isolated results

Every row selects just one backup with one pack:

| Repository backups | Preview reads | Preview lists | Preview time | Execution time |
| --- | --- | --- | --- | --- |
| 1 | 6 | 3 | 145 ms | 522 ms |
| 8 | 34 | 3 | 532 ms | 867 ms |
| 32 | 130 | 3 | 1,846 ms | 2,190 ms |

Preview reads follow `4 × committed backups + 2` in this fixture. Listing calls
remain three, but their returned inventories grow with repository size. For
32 backups, execution reached the preparing phase only after 1,884 ms:
about 86% of its total duration was spent in initial validation before preparing
destructive state. These figures exclude repository guard acquisition and release.
Metadata read/list latency was synthetic; object stats/deletes used local storage.

The benchmark passed. The initial broader reclamation run passed 23 regression
tests; its first draft benchmark had an invalid divergent-head fixture (corrected
before the results above). The opt-in real-rclone local test failed during fixture
publication with `rclone metadata read failed (Permanent)` and does not establish
real-rclone acceptance for this run. No production deletion behavior was changed.

## Applied bounded-parallel rework

The audit above describes the pre-change path. The active fork now reuses
`execution::bounded`, derived from the pinned No Land snapshot
`e81238a7536aae201540956ce76981364fd36595`. The upstream snapshot is unchanged;
original notices remain and new QuickSave adaptations are GPL-3.0-only.

- Inventory admits at most two bundles concurrently, with at most four bounded
  manifest/index documents live. Providers with only two download slots retain
  the original one-bundle/two-document behavior. Admission stops on failure and
  admitted futures drain before returning.
- Results retain deterministic UUID ordering, aggregate reference bounds and
  post-read publication-marker validation.
- Selections referencing at most four packs use bounded exact-key stats instead
  of a recursive listing of the full pack namespace. Missing or mismatched
  objects fail the preview. Larger selections retain the bounded listing.
- Target deletion receipts and empty-bundle cleanup use the existing four-worker
  rolling window. All receipts complete before any commit-marker deletion.
- Fresh confirmation-time inventory, pack preflight, immediate absence checks
  and independent final absence checks remain.

Same published-catalog fixture and 15 ms synthetic metadata read/list latency:

| Backups | Preview before | Preview after | Execution before | Execution after |
| --- | --- | --- | --- | --- |
| 1 | 145 ms | 126 ms | 522 ms | 511 ms |
| 8 | 532 ms | 298 ms | 867 ms | 677 ms |
| 32 | 1,846 ms | 966 ms | 2,190 ms | 1,398 ms |

The request count remains `4B + 2` metadata reads for preview; concurrency reduces
elapsed time rather than discarding validation. Small-preview listings fall from
three to two. Exact pack stats have local latency in this synthetic fixture, so
the listing-vs-stat improvement is not a measured cloud comparison.

Validation: 26 reclamation tests passed, including the opt-in synthetic benchmark,
four-document cross-bundle overlap, deterministic equivalence to serial inventory,
missing selected-pack rejection, failure draining, marker changes, reappearance,
transitive dependencies and interrupted deletion recovery. The previously failing
opt-in real-rclone fixture was excluded, not counted as passing.

Persistent exact-key DELETE transport and preview phase reporting remain future
work. This change does not resolve the separate manual-folder upload UI blocker.
