# Full Shared Storage port — binding implementation scope

The requested product is **No Land's whole optimized Shared Storage feature,
running natively**, not a replacement folder copier or a UI over planned
capabilities. The local-only preview and workspace-v2 checkpoint are historical
increments, not completion of this scope.

## Architecture replacement directive — December 2026

No Land is the implementation authority, not merely a format or algorithm
reference. Replace QuickSave's competing implementations as a whole with reused
No Land code. Preserve the source pipeline's execution order, optimizations,
concurrency, database model and durability boundaries. Retain adaptations only
where the host OS requires them, plus the desktop presentation/integration
boundary.

This applies across discovery/indexing, capture/upload, provider transfer,
restore, deletion, scheduling and operation lifecycle. Removing individual
checks from a duplicated QuickSave pipeline does not satisfy this directive.
When a source implementation is connected, remove its superseded QuickSave
implementation, callers and dependencies rather than maintaining two paths.
Record source revision and actual OS differences for derived code.

The reference checkout is read-only. Reuse belongs in `shared-storage/` and
necessary native adapters; existing source snapshots must not be modified.

## User requirements

- Overview, Backup and Restore are the only navigation pages.
- Every displayed software bundle is backed by a real native identity, verified
  roots and an actual bounded file index. Never generate `discovered-*` software
  placeholders, fake counts, fake tracking, or a successful empty bundle.
- Native app discovery, runtime/process evidence, classification and learned
  associations feed the source application graph. Include installation, saves,
  configuration, runtime/private workspace, dependencies and exact control files
  where supported by evidence. Names are not ownership proof.
- A native-approved automatic tracking policy can enroll validated applications
  within its exact identity/root rules. Discovery itself is not content authority.
  Unresolved identities/permissions are diagnostics, not pretend bundles.
- Import No Land finds `state.json` automatically. The authoritative identifier is
  **`com.noland.connect`**, using the native application-data directory, not the
  QuickSave identifier or an arbitrary checkout. One valid source is selected
  automatically; multiple sources use a chooser. Manual picking is an advanced
  fallback, not the normal flow.
- Import is read-only at source and copies only the necessary storage material
  into QuickSave's own vault. No source migration getter, permission repair,
  source write, or unapproved credential read.
- Whole-app, selected-app, all-app and individual-file operations use actual
  source capture/pack/commit/restore algorithms and authenticated frozen plans.
  Partial bundles must not be advertised as complete applications.
- Preserve catalog heads, history, source/completeness/parent information, pending
  deletions, freshness, exact deletion dependency identities and revision-bound
  pagination.
- Persist non-secret operation bindings and exact parent/child plans. Restart,
  cancellation, retry and reattachment must not duplicate work or widen selection.
- Complete provider lifecycle: connection, real health verification, private
  authentication/refresh, checked token rotation, disconnection, import and
  recovery-key handling. A configured adapter is not a connected account.
- Restore includes native mappings, conflicts, selected files, verified metadata,
  identity-bound recovery and original supported application reconstruction.
  Existing bytes are never overwritten/deleted without exact native authority.
- Autosave is opt-in, keeps local data, reconciles gaps/restart, preserves changes
  during uploads and records additive deletion-state snapshots without physical
  cloud deletion.

## Optimizations are required, not optional polish

Keep the source's FastCDC/BLAKE3, deduplication and unchanged-file/chunk reuse,
zstd packs, bounded adaptive provider concurrency, immutable batch/staged metadata
publication, selective pack retrieval, ordered streaming assembly, bounded
hashers/handles, overlapped verified flush/publication and resumable journals.

### Fresh-start upload policy (December 2026 user revision)

New QuickSave uploads start a new operation from the current approved selection
after failure. They do not resume the failed operation's capture. Intermediate
capture checkpoints may remain process-local under an authenticated restart-only
policy, while artifact ownership, deletion intents, transfer admission, verified
upload receipts and final publication boundaries remain durable. Batch payload
retirement is allowed only after all members have exact native release permits.
Retain historical resumable readers for existing records; never silently convert
one policy into the other. The UI offers fresh uploads rather than original
operation/batch retry. Completion verification and explicit restore recovery are
separate actions.

Transient immutable pack transfers may retry the same sealed bytes within the
current operation, bounded to three total attempts and only after definitive job
termination. Ambiguous submissions/status, authentication errors and immutable
conflicts must not trigger another upload job.

Do not introduce full content scans on UI refresh/status polling, duplicate
whole-tree hashing in each adapter, one config/vault call per chunk, serial
per-file remote transfers, whole-pack copies per restored file, giant IPC file
lists, or relaxed integrity/resource limits.

Reuse validated native indices/capture receipts and propagate dirty/gap epochs.
An optimization may reuse unchanged data only with its real change/identity proof;
event silence is not proof. Benchmark/counter evidence must distinguish bytes
read, hashes, filesystem walks, pack/network bytes, readback, memory and final
durable completion. Do not invent speed measurements.

## Native coordination

New primary service operations:

| Operation | Native behavior |
| --- | --- |
| `enable_app_tracking` | Approve/persist identity- and native-base-bound enrollment policy, then materialize actual source-backed bundles |
| `refresh_app_tracking` | Reconcile actual native application/evidence/index generations |
| `app_tracking` query | Real enrollment/scanning/index progress and bounded diagnostics |
| `discover_noland_import` | After native consent, inspect only authoritative standard data locations and retain candidate file proofs |
| `import_noland {sourceId}` | Use the opaque, pinned discovered source; retain advanced `stateFile` only as an explicit fallback |
| `upload_all` / selected-app upload | Freeze an exact native plan set and durable child IDs; never forward an unguarded raw `*` |
| `preview_restore` | Freeze source/destination mappings, conflict inventory, mode and recovery authority |
| `download` / `recover_restore` | Spend the exact approved plan and validate ownership before every publication/rollback step |

Server-only fingerprints/path proofs remain inaccessible as incoming JS authority.
All large inventories/plans use bounded native handles and pagination. Source
publication guards, authenticated retries and metadata ceilings remain mandatory.

## Mandatory safety differences and acceptance

No automatic local deletion or cloud convergence/retirement; history is additive.
Explicit deletion remains separately previewed, authenticated and confirmed.
No remote Linux provisioning/SSH/lifecycle service is part of this native app.
Do not execute source binaries/installers merely to infer app ownership.

Native filesystem/OS permissions, platform acceptance, compatible executable
formats, licensing and distribution are separate factual gates. Implement real
paths and disclose actual permission/entitlement failures; never substitute a
placeholder or claim acceptance from a Mac build.

Development validation uses synthetic app roots, injected vaults/observations and
isolated provider fixtures only. Do not test on live No Land state, credentials,
machines or repositories.
