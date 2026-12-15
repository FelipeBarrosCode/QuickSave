# Upload precheck comparison with No Land

Source audit, December 13, 2026. Reference: read-only local
`/Users/felipebarros/Code/no_land/state-agent`. QuickSave references below are
relative to this repository. Focus: fresh ordinary Unix/macOS upload before
payload transfer. No provider, credential, application-state or remote operations
were performed for this audit. These are code-path findings, not new timings.

## Reference behavior

No Land's `crates/noland-state-agent/src/backup.rs`:

- `run_backup` acquires repository admission (line 842).
- Fresh work calls `fresh_preflight`: discovery and observer event processing,
  with operation-state persistence (778–804, 971).
- Reads identity, registration generation, dirty state and pending mutations
  (973–1006); loads parent and, for complete-application mode, catalog
  (1008–1028).
- Reconciles when required or for complete-application backups (1045–1063),
  then plans/classifies the selection.
- Authenticated prepared retries return to their frozen revision before fresh
  discovery (950–970).

No Land itself has validation, operation writes, repository admission and
conditional rescans. The comparison is against those operations, not against
an unchecked upload.

## Extra work in QuickSave

### 1. Provider access obtained, discarded, then obtained again

`crates/quicksave-service/src/lib.rs:2726–2733` obtains write access and drops it;
2911–2914 obtains access again. `access` invokes
`WorkspaceStore::provider_access` in a blocking worker (659–677).

The normal No Land backup entry receives its provider and master key directly.
Consolidation target: retain one operation-bound access object, replacing it only
when a credential refresh actually requires replacement.

### 2. Separate remote health/catalog probe before native repository work

`lib.rs:2734` calls `ensure_provider_health`. This is **conditional**, not every
upload: 2218–2229 checks profile-scoped verification before probing.
`verify_provider_scope` also persists health (2257–2261).
`crates/quicksave-noland/src/provider_probe.rs:247–270` performs a root health
check, authenticated catalog loading and, when the catalog is absent, namespace
inventory. Native admission/backup subsequently needs repository information.

No equivalent separate QuickSave-style health gate appears in the reference
`run_backup` flow. Consolidation target: use authoritative upload admission
results for upload health instead of an independent preflight browse; retain
explicit connection-verification behavior for connection setup.

### 3. Repeated source/provider authority evaluation before transfer

Fresh upload service path:

- Scope comparison: `lib.rs:2690`.
- Source pin: 2724.
- Scope comparison before registration: 2857–2861.
- Pin verification after registration: 2876.
- Another pin verification: 2922–2923.
- Another source-scope comparison: 2928–2930.
- Submission publication guard: 2948.
- Retry preparation invokes that guard again:
  `retry_authority.rs:290`.
- Locator writing invokes its wrapped guard again: `lib.rs:3047`.
- Native capture admission invokes the guard:
  `crates/quicksave-noland/src/native.rs:1146`.

The guard is not merely a boolean: `lib.rs:2338–2356` reloads the workspace,
recomputes scope, checks provider write authority and verifies the source pin.
`retry_authority.rs:286,385` also creates another source pin and verifies it.

These wrapper-level repetitions are absent from the reference backup function.
Consolidation target: one admitted operation context shared across adapters,
with current authority checked at the actual admission/publication boundaries.
Do not treat deletion of adjacent checks as proof that cross-await revocation
handling remains correct.

### 4. Fresh uploads take the recovery-authority construction path

The `retry_attempt` condition includes `retry_native.is_none()`
(`lib.rs:2961–2983`), so this work also runs for a new upload:

- Reopen the original work frame: `retry_authority.rs:276–278`.
- Compare its work document: 279–285.
- Pin the source again: 286.
- Revalidate original work: 305.
- Enumerate **all selected nodes** in 500-node JSON pages, build a sorted set,
  convert it back to JSON and fingerprint the selection: 348–394.

`trackingresume.rs:589–617` projects metadata into JSON and serializes the page
for a size bound. Unlike the old first-scan JSON pager, this function does NOT
call authority revalidation twice per page.

Native capture installation enumerates the selection again:
`shared-storage/crates/noland-state-agent/src/native_capture.rs:1201–1250`.
Thus the recovery approval and capture installer separately process the full
selection before transfer. These are metadata passes, not proof of repeated
file-content reads.

Consolidation target: carry the newly admitted typed frozen work and canonical
selection into capture and recovery initialization. Reopen durable frames for
actual restart, rather than immediately reopening newly issued work.

### 5. Additional ordinary retry locator construction and persistence

`lib.rs:3030–3051` repeats the root fingerprint lookup, reloads the workspace,
derives provider binding, freezes a locator, checks authority and writes it.
This follows retry-authority preparation, which already receives root/provider
bindings. Native admission subsequently installs retry storage at
`native.rs:1148`.

This is additional QuickSave recovery-layer work relative to No Land's prepared
backup branch. It is not sufficient evidence that every persisted record is
redundant: identify their recovery consumers before consolidating. Reuse the
already admitted binding and combine recovery representation where equivalent;
do not introduce another journal/cache.

### 6. QuickSave's stale-deletion exception adds remote object checks

Both implementations check pending deletions before and after acquiring the
claim. QuickSave additionally calls `deletion_payloads_absent` in both loops:
`shared-storage/crates/noland-storage/src/maintenance.rs:211–213,257–259`.
No Land's corresponding loops are at 209 and 253 and have no such call.

This exception was added to unblock already-absent, retired deletion payloads.
Its object checks can therefore be repeated within one admission. Cost is
conditional on a pending plan. Consolidate/batch that evidence under the claim;
do not remove exclusion of genuinely unfinished deletion.

## Other repeated review

`lib.rs:1029–1033` reviews manual-upload readiness for approval and
2756–2767 reviews it before preparing capture. Those occur across user approval
and are not automatically redundant. Reuse a revision-bound admission only if
the current source revision is still proven equivalent.

## Priority

1. Share operation-bound provider access and remove the independent upload health
   browse where native admission can supply the same outcome.
2. Share one source pin/context across service, retry authority and capture.
3. Build the typed selection once; remove fresh-work JSON/reopen/reconstruction.
4. Consolidate recovery binding/persistence after mapping restart consumers.
5. Batch conditional stale-deletion object checks under repository admission.

## Implementation underway

- Fresh uploads retain their first provider access and skip the separate health
  probe. Restart recovery still uses its existing health/reconciliation path.
- Removed the two adjacent standalone pin verifications before submission;
  submission/publication guards retain the live authority check.
- Retry preparation shares the original source pin and no longer invokes an
  additional publication guard during approval construction.
- Retry selection construction now visits borrowed root/path pairs, avoiding
  full-node JSON projection, page serialization and parsing.

Correction: `Tracker::original_work` already prefers its loaded handle or
`pending.original_frame`; it reads the frame file only on the fallback path
(`trackingresume.rs::original_work`). It still performs reference read-back and
validation. “Reopen” above must not be read as an unconditional disk read.

The remaining recovery representation and separate native selection processing
have not yet been consolidated. The earlier performance audit's timing samples
are historical and do not measure the current build.
