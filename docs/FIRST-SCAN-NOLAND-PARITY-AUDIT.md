# First-scan differences from No Land

Compared December 13, 2026 against the read-only local checkout
`/Users/felipebarros/Code/no_land/state-agent`. This is a source comparison,
not a new benchmark. No No Land files were modified.

The binding requirement is `FULL-SHARED-STORAGE-CONTRACT.md`, especially
“Optimizations are required” and reuse of validated native indices. The earlier
`PORTING-PLAN.md` explicitly describes itself as a historical reduced-scope plan.

## Reference flow

No Land's `crates/noland-state-agent/src/reconcile.rs::reconcile_roots`:

1. Load existing associations into an in-memory map.
2. Determine minimal scan roots, ownership, exclusions and scan policy.
3. Consume a filesystem walker and project metadata into path/state records.
4. Write batches of 512 through `upsert_scanned_paths` and
   `reconcile_file_states`.
5. Finish reconciliation or retain dirty state on truncation/failure.

The writes to **both** path associations and file states already exist in No
Land. They are not extra QuickSave writes. Database transaction checks and
association compare-and-swap are also part of the reference implementation.

## Confirmed differences in the macOS/Unix first-scan path

| Difference | QuickSave source | No Land reference | Change direction |
|---|---|---|---|
| Second filesystem listing and per-node verification during metadata indexing | `quicksave-tracking/src/scan.rs:1464–1544` re-lists each tree, checks stamps, links and ownership metadata | `reconcile.rs:635–789` consumes the walker and batches records; no equivalent whole-tree second pass in this function | Separate initial metadata inventory from stable capture. Match inventory semantics without claiming verified file content. Keep actual capture validation in the upload path. |
| A separately persisted full tracker index before SQLite import | `quicksave-tracking/src/bundle.rs::stage_index_inner` writes `index-*.json`; tracker records reference it | Reconciliation writes source DB records directly | Consolidate initial inventory ownership/persistence rather than introducing another cache or journal. Account for existing upload/UI consumers before removing sidecars. |
| Full-index JSON projection and typed-vector materialization | `quicksave-service/src/observation.rs::load_typed_frozen_nodes`, Unix owner constructor | Walker records feed 512-row batches directly | Feed typed immutable nodes into batches; avoid whole-index JSON conversion and duplicate retained vector. |
| Hidden per-page authorization verification still exists before import | `load_typed_frozen_nodes` requests pages of 500; `quicksave-tracking/src/metadata_index.rs::node_page` calls `revalidate()` before AND after each page | No equivalent authenticated JSON paging bridge in `reconcile_roots` | Replace this bridge with one admitted immutable typed view. Removing checks in the downstream importer alone did not remove these checks. |
| Per-node DB lookups BEFORE writing | `quicksave-noland/src/observation_control.rs::make_entry` calls `get_path_by_canonical`, then `associations_for_path` for existing paths | `reconcile.rs:544–547` builds `existing` once; line 661 uses a map lookup | Load associations once per app and reuse the map, preserving previous-association transaction semantics. |
| Per-node DB lookups AFTER writing | Import loop called `verify_written`, which performs one path lookup per entry plus association reads | No equivalent post-write pass in `reconcile_roots` | Removed from the import loop in current source. Other event-path callers are separate. |
| Import batches of 256 | `observation_control.rs::PAGE` and service owner page limit | Reference uses 512 | Changed to 512 in current source. |
| Repeated full policy/root/sidecar checks per import batch | Former importer loop called owner verification and `ApprovedRecord::verify` repeatedly | No equivalent per-page bridge admission in reference reconciliation | Removed in prior build; start/final checks remain. |
| Separate graph-registration phase after tracker scan | `quicksave-service/src/native.rs::refresh_observation` calls `materialize_source_indices`; Unix path iterates tracker bundles again | Reference reconciliation itself populates the source graph | Have initial metadata production feed the graph directly, rather than finishing one inventory then importing it into another. |
| Unconditional dirty writes around each import | `observation_control.rs::materialize_index_inner` calls `mark_dirty` before import and at completion | Reference finishes reconciliation when allowed, marks dirty on truncation/failure; trust reuse depends on dirty/gap evidence | Match the reference state transition, maintaining `VERIFY_REQUIRED` for unverified content. Do not add a new DB write per batch. |

## Implications for the reported 134,222 nodes

- Removing post-write read-back eliminates roughly one path lookup per imported
  node plus batched association reads.
- Pre-write lookups remain: one path lookup per node, and another association
  lookup when that path already exists.
- The Unix staging bridge still projects every node through JSON and validates
  each 500-node page twice. Across 13 instances, the exact page count depends on
  the per-instance node distribution, not just the combined count.
- The tracker metadata scan has an earlier second filesystem pass. The final
  **SQLite import completion** does not perform that second walk; the overall
  first-scan pipeline nevertheless includes it.
- “No full pass at the end” was therefore too narrow as an explanation of total
  first-scan cost.

## Implementation order for parity

1. Finish deploying the 512-row/no-post-write-read-back change already tested.
2. Replace per-node pre-write queries with No Land's per-app association map.
3. Remove Unix JSON paging/typed-vector duplication and its per-page reverification.
4. Unify metadata scan and source registration; eliminate redundant persistence
   only after replacing consumers of that persistence.
5. Match No Land's initial metadata-walk and dirty-state semantics separately
   from content capture.

Do not introduce extra DB writes, new verification passes, or a second cache to
implement these changes. Compare node counts, scope, associations, transaction
failure behavior and actual backup capture against isolated fixtures.

## Limits

This compares the normal source reconciliation function with QuickSave's native
macOS/Unix adaptation. It does not assert that No Land has no checks elsewhere,
that Linux discovery is interchangeable with macOS discovery, or that these
changes have all been implemented. The 512-row/read-back-removal changes passed
the existing observation-control tests but were not yet packaged at audit time.
