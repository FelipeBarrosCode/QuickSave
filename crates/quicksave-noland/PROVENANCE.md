<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Native Shared Storage bridge provenance

This is original QuickSave integration code over the audited local library fork
in `shared-storage/`, derived from No Land commit
`e81238a7536aae201540956ce76981364fd36595`. The immutable reference remains
`upstream/no-land/`; it is not a runtime dependency or deployment directory.

`src/managed_r2.rs` and `src/managed_curl.c` are QuickSave's macOS staging transport for the audited `SharedStorageProvider` trait. The C bridge uses system libcurl's AWS SigV4 implementation. Catalog response projection follows `noland-state-agent/src/cloud_catalog.rs`; authentication, manifests, packs and restore remain No Land library operations. `src/managed_r2_tests.rs` adapts the synthetic pack fixture from `quicksave-managed-api/native/quicksave-client/interop/noland-fixture/src/tests/pipeline.rs` (reference `1731edb0a6b998cc89ea1f0ec4ec908d287b1ce0`). It tests the library pipeline only, not an exemption from desktop repository admission.

The bounded ciphertext bridge implements `DownloadStreamConsumer` delivery from the audited `shared-storage/crates/noland-storage/src/lib.rs` for `noland-restore/src/pipeline.rs`. `src/managed_publication.rs` adapts the bulk observer loop from `upstream/no-land/state-agent/crates/noland-storage/src/lib.rs` (e81238a7536aae201540956ce76981364fd36595). Conditional requests and creation-version ownership are QuickSave managed-provider integration. Fixtures use the audited `noland-storage/src/maintenance.rs` and `commit.rs` on an isolated conditional transport, with LocalStorage for foreign-claim evidence. The managed API (`apps/api/src/storage/state.ts`, `grants.ts`) separates read, backup and cleanup and advertises no conditional writes. Neither exact execution-scoped activity creation/release nor immutable pack/commit creation and fenced `catalog/LATEST` updates are authorized. No cleanup, pilot transfer or rclone session substitutes for those capabilities.

The desktop additive upload path adapts No Land's `backup.rs`, `commit.rs`
and operation progress projection (reference `cc405b1b8cb5b40e6bc18337f446015ba2d02624`).
Fresh complete additive captures reuse the authenticated published catalog
under a single borrowed exclusive claim. Recovery, retries and partial uploads
retain live reads. Admission overlaps the initial inventories and the claim
readback with its listing. Desktop polling uses the existing lane start time.

Unix upload inventory reuse adapts that revision's `rclone/pack_reader.rs`
private session, process lease and config rotation to `operations/list` and
`operations/stat` in `rclone/upload_inventory.rs`. The macOS socket path limit
requires the private working directory and a relative socket name. Each upload
uses its own authenticated Unix socket; the process closes before metadata
publication. Literal metadata reads, supervised transfers and visibility writes
use the existing source commands.

The December 15 follow-up uses No Land `d333875` (`state-agent/crates/`):

- `noland-state-agent/src/repository.rs` and `rpc_handler{,/execution}.rs`:
  read-only OS admission probe. Desktop activity projects a fixed diagnostic;
  it cannot assert liveness for another machine.
- `noland-storage/src/reclamation/execution.rs`, `rclone.rs`, and the agent's
  `session_storage.rs`, `deletion.rs`, `operation_diagnostics.rs`: deletion
  phases, verified objects, timing and command deltas, terminal retention.
  Keep native exact-claim release and the existing progress throttle.
- `noland-state-agent/src/restore.rs`: source startup timings. The native
  selection section of the derived agent now serves both hosts and execution.
  `restore_preview.rs` projects the native plan. Recorded local removals use
  `noland-restore`'s native rollback transaction and distinct desktop consent.
- Shared capture retry states come from `rpc_handler.rs`. The native adapter
  retains original-work grants and installation bindings. Tracker batches
  frozen grant verification under one native workspace read; No Land's
  container observer has no desktop vault or opt-in provider grant.
- Native Linux disables the unused libbpf dependency at Cargo feature selection;
  the source agent still enables it by default.

- Capture, FastCDC/BLAKE3, CAS, compression, NLNE/NLZ1/NLPK, authenticated metadata,
  adaptive transfers and streaming restore come from the actual fork libraries.
- Native controllers bind canonical product IDs separately from installation
  instances, exact native roots/allowlists, frozen scopes, source-produced hashes,
  device grants and original operation IDs. Renderer JSON cannot instantiate
  a capture receipt, index owner, process proof or publication authority.
- Native process evidence enters the real source application/path graph as
  `VERIFY_REQUIRED`; it never turns watcher silence into saved/trusted state.
- Restore mappings ignore original absolute source hints. Authenticated native
  layouts can reconstruct real package directories, resources and confined
  links, but do not manufacture Runnable/signature/dependency acceptance.
- History is additive. Exact cloud deletion and local replacement/recovery have
  independent previews, native consent and ownership checks.
- Provider sessions, repository keys, device keys and credential refresh remain
  native-private. No remote provisioning, lifecycle service, SSH or production
  operation is executed by the bridge or its synthetic tests.

New code is GPL-3.0-only. Original source/package notices remain intact; the
upstream root GPLv3/engine-manifest MIT discrepancy still requires owner/license
review before distribution. See `shared-storage/SOURCE.json`,
`shared-storage/FORK-CHANGES.sha256.json` and `docs/REUSE-AND-LICENSE.md`.

## Windows frozen-index source DB import

`src/windows/metadata_index.rs`, `metadata_index_tests.rs`, and
`metadata_admission_tests.rs` are original
QuickSave GPL-3.0-only integration, adapting the existing Unix
`observation_control` contract to the audited fork's `NativeMetadataEntry`,
`NativeWindowsStamp`, and checked transactional import. Full volume and both
file-ID words are preserved; no Unix inode/mount projection is fabricated.
The bridge uses Windows `SafeRoot` rich handle-relative metadata for frozen
nodes and retains `SourcePath::native_metadata` for exclusion resolution only.
It reuses root roles, relative-path validation and logical file IDs. No upstream code,
service code, shared-storage schema or core was modified by this bridge work.

Windows exports `observation_control::{NativeIndexScope, NativeIndexOwner,
NativeIndexImportFailure}`. The scope fields and owner callbacks match Unix.
`NativeIndexImportFailure::stage() -> &'static str` is the redacted diagnostic.
Engine methods are synchronous:

- `register_materialized(&self, record: &serde_json::Value) -> anyhow::Result<()>`
- `prepare_native_index(&self, record: &serde_json::Value,
  owner: Arc<dyn NativeIndexOwner>) -> anyhow::Result<PreparedNativeIndex>`
- `prepare_fresh_windows_index(&self, record: &serde_json::Value,
  owner: Arc<dyn NativeIndexOwner>, frozen: &quicksave_tracking::NativeMetadataIndex,
  evidence: &quicksave_tracking::FreshWindowsMetadataIndex) -> anyhow::Result<PreparedNativeIndex>`
- `commit_prepared_native_indices(&self, indices: Vec<PreparedNativeIndex>,
  authorities: &BTreeMap<String, serde_json::Value>,
  workspace: &quicksave_state::WorkspaceAdmission<'_>,
  tracker_views: &[quicksave_tracking::MetadataAdmissionView<'_>]) -> anyhow::Result<Vec<serde_json::Value>>`
- `native_materialize_index(&self, record: serde_json::Value,
  owner: Arc<dyn NativeIndexOwner>) -> anyhow::Result<serde_json::Value>`
- `native_release_index_owner(&self, software_id: &str) -> anyhow::Result<()>`

Registration pins roots without a tree walk, DB writes, or replacement of
capture bindings. Per-software registrations retain separate installations;
old admitted owners/pins survive failed replacement imports. Release drops
both pending and admitted registrations for that software only. It does not
delete DB history. The service converts authenticated Tracker pages into one
bounded typed immutable node cache; the bridge consumes exact typed pages of at
most 256 plus an empty terminal page. Imports retain at most 250,000 nodes under
a conservative 64 MiB bridge budget charged from actual retained fields and
container overhead. Registration metadata/handle retention is also bounded.
These are ceilings, not guaranteed capacity for 250,000 long paths.
Independent workers can call `register_materialized` and `prepare_native_index`
without the engine submission mutex; neither writes to the DB. Registration
changes cannot replace the exact `Arc` reserved by a guarded publication. Index
state is locked only for in-memory checks and bookkeeping, not owner/workspace
callbacks, filesystem checks, or SQLite work. The caller controls the worker
count and supplies the guarded authorities for the separate batch commit.

One full owner/policy/root admission precedes filesystem reads. The targeted
preparation reopens every frozen node beneath its retained no-follow root and
compares its full stamp. It shares root and parent checks within each page and
restores the original frozen order before fingerprinting.

The separate Windows-only preparation requires opaque Tracker evidence that
matches the exact frozen owner and scope. It reads typed pages directly from
that owner, using the prior source-qualified census observation without a second
per-node targeted reopen. Both paths share native row validation and the fingerprint format, including
exact-leaf and alias checks and unchanged admission budgets. The fresh bridge
uses Tracker's checked `fresh_windows_header` to authenticate the frozen owner
and proof together, in addition to the independent owner, root and workspace
preflight. After paging it checks proof currency, protected IDs and live roots;
it does not run a second full owner/frozen verification on success. A lost
proof can still return Tracker's typed revision error after revalidation.
The fresh path cannot be selected by owner pages, JSON, or a caller-supplied
flag; restored or otherwise unproven indices still need targeted preparation.
This follows No Land's `noland-state-agent/src/reconcile.rs` design at the
reference commit: pass observations from the scoped metadata walk to the real
path/association database without re-reading the same files for registration.
QuickSave uses its existing per-app checked SQLite transactions instead of
No Land's 512-row reconciliation writes; it retains signed Tracker revisions
for browsing and capture. The fresh proof is checked again from the exact
Tracker view before the transaction and in its final precommit callback.
These are observed stamps, not current contents or permission to capture.

Fresh rows are charged against the previous expanded bridge/DB limits,
fingerprinted in frozen order and packed into a sealed `NativeMetadataStage`
during one page traversal. The stage shares instance/revision/root text, stores
both exact paths in one UTF-8 arena, and holds typed stamps. The targeted bridge
remains on the owned-row format. Both formats can share one checked DB commit.

`native_index_import_metrics` reports successful fresh preparations and header
checks, frozen page reads (including the terminal page), rows accounted and
fingerprinted, arena payload bytes, and gross per-row scope text no longer
copied. These are work counters, not a heap profile or a timing claim. SQLite
still stages one row at a time inside its existing checked transaction. The
bridge retains the bounded stage until commit; Tracker snapshot/sidecar
production, page construction, and service scheduling are separate stages.
Path-alias validation still retains its normalized key set, and mixed batches
still need physical-path conflict validation.

Publication runs under the native owner's composed admission callback or the
caller's equivalent guarded batch admission. Tracker
revision, workspace operation and state-file guards remain held through final validation,
the checked DB transaction, admitted-owner bookkeeping and acknowledgment
construction. Only borrowed guard-aware authority is read inside that callback;
ordinary Tracker/owner/WorkspaceStore reads there would deadlock and are not
called. Precommit rejection rolls back all writes and retains prior owners.
After the callback returns, a new revocation/revision may legitimately occur;
the acknowledgment describes the guarded commit, never future content trust.
Rows always remain `VERIFY_REQUIRED` metadata.
No source file contents, provider sessions, or broad source/private tree are
read. Grant verification still delegates to WorkspaceStore's native authority
checks; no successful verifier stub is used in production. Reparse nodes,
hard-link aliases, DOS short-name forms and unsafe Windows names fail explicitly.
This conservative admission does not claim symlink support.

Exclusions resolve an existing native prefix and append the entire validated
missing suffix. Only `NotFound` permits ascent; access-denied, sharing and other
errors fail admission. The intended absent path is never replaced with its
nearest existing ancestor. Existing prefixes are checked through no-reparse
native handles; dot/traversal, reserved devices, short-name forms, streams and
unsupported path namespaces are rejected before lookup. Whole-tree scopes use
symmetric ancestor/descendant overlap. Exact-leaf scopes compare only selected
leaves, allowing unrelated protected descendants of their parent. The same
selection-aware rule applies to private data, including fresh precommit checks.

The DB rollback callback saves its original `anyhow::Error` outside the callback,
returns a private rollback sentinel, then restores the original error. The outer
`NativeIndexImportFailure` retains the cause chain, including the service's
`quicksave_tracking::MetadataIndexRevisionChanged` type. Revocation/invalid grants
are not converted to revision changes or made retryable.

The acknowledgment matches the service's frozen-import contract:
`sourceIndexMaterialized=true`, `metadataOnly=true`,
`fileStateTrust=VERIFY_REQUIRED`; `coverageTrusted`, `complete`, `saved`, and
`cloudWrite` are false. It is not a capture receipt or classifier approval.

Tests use synthetic owners, temporary native roots, and `StateDb::open_in_memory`
without production DB elevation. They test native projection/readback, full
unsigned volume/128-bit IDs, installation separation, pagination, bounds,
protected IDs, changed stamps, aliases, exact leaves and precommit rollback.
The private observed-page seam also tests fingerprint parity after a source
leaf is removed and rejects mismatched scope, raw stamps, native kinds, links
and aliases. The seam does not mint Tracker proofs.
The shared private `IndexAdmission` path additionally exercises registration,
all signed authority bindings, exact acknowledgment, exclusions, rollback/error
chains, tampering and retained prior owners. Its default fixture uses in-memory
HMAC-authenticated grants and revocation state, not a no-op verifier or a fake
lease. Production's private `IndexWorkspace` implementation delegates directly
to WorkspaceStore. The durable-workspace/MemoryVault integration test is marked
ignored with its explicit Windows volume-flush privilege requirement: the
unprivileged run failed during workspace creation with OS error 5, before
admission. Run that test with `--ignored` only on an appropriately privileged
synthetic host. Neither these tests nor compilation establish production
DACL/elevation, live-app or packaging acceptance.

### Composed service commit admission

The engine method signatures above are unchanged. Both platform owner traits
now expose the object-safe API (Windows import uses it):

```rust
fn with_commit_admission(
    &self,
    scope: &NativeIndexScope,
    commit: &mut dyn FnMut(&Value, &dyn NativeIndexCommitAuthority)
        -> anyhow::Result<Value>,
) -> anyhow::Result<Value>;
```

The default returns an error without invoking the callback. Native implementors
must invoke it once synchronously and return its result unchanged. The `Value`
is the current root authority supplied under Tracker admission. Protected IDs
must be immutable for the frozen owner or stabilized by the same guard.
`NativeIndexCommitAuthority` exposes only `verify_grant(kind, scope, grant)` and
`app_tracking_policy()`. The implementation for `WorkspaceAdmission<'_>` uses
its guard-aware reads, never reacquiring the workspace locks. The view cannot
be retained beyond the borrowed callback. No renderer JSON creates authority.

Service `observation.rs` forwards the trait call to its existing inherent
`SourceMetadataIndexOwner::with_commit_admission`. That composes actual
`NativeMetadataIndex::with_metadata_admission` and
`WorkspaceStore::with_metadata_admission`, retaining their real mutation locks:
**Tracker apps -> workspace operation -> state-file -> DB**. The engine's
submission mutex still serializes publication, not external mutations or
independent registration/preparation. Batch publication uses `try_lock` while
holding Tracker/workspace guards; it never waits for a submission that might be
waiting for Tracker.
The bridge performs signed policy, roots, sidecar and grant validation once
inside the checked DB precommit hook after transactional writes. The initial
unlocked admission remains a separate fail-fast/source-read guard. Typed callback
errors survive rollback. It retains the owner and constructs the acknowledgment before
returning from the guarded callback. Missing/noninvoked admission cannot publish
success. Unix's existing import algorithm is not changed by this Windows work.

`metadata_guard_tests.rs` uses real fixture mutexes to block concurrent revision
and grant-revocation mutations, asserting contention and that neither crosses
the real in-memory DB commit/bookkeeping callback. Ordinary owner reads inside
the guard are rejected by the fixture. It also tests fail-closed default
admission. These are bounded synthetic concurrency tests, not native durability
acceptance.

`metadata_native_tests.rs` additionally constructs actual Tracker, WorkspaceStore,
NativeEngine and native SQLite over temporary roots with MemoryVault. Its two
privilege-gated tests cover DB identity readback and real revision/revocation
races through the production bridge callback. Their initial unprivileged run
failed before admission with OS error 5 (NTFS/ReFS volume-flush permission).
The subsequent elevated run exposed a bridge contract bug: private Tracker
records contain `bundleIndexSource.revisionId`, not a mandatory top-level
`revisionId`. The old synthetic fixture invented that duplicate field, masking
the mismatch. The bridge now reads the authoritative nested revision, rejects
an inconsistent optional top-level projection, and still requires all frozen
owner, signed-sidecar and guarded precommit checks. The synthetic fixture now
matches Tracker's record shape; regression tests reject missing nested revisions
and conflicting projections.

On 2026-11-21 the rebuilt bridge passed the elevated runner's four exact tests:
native revision/revocation serialization, native DB identity readback, durable
workspace/MemoryVault admission, and state precommit revocation serialization.
All exited 0 without timeout. Receipts and stdout/stderr are recorded under
`target/elevated-validation/memory-vault-admission-d68397460c8d4620a4a358cdf72d8630/`.
The tested bridge executable was `quicksave_noland-c8c9c115b713b0f6.exe`, SHA256
`8B8B4346A4C9D12FE2F71C3118465C06052B6C9946BF78CAF79366A5806B397A`.
The non-elevated metadata suite passed 15 tests with 3 explicitly ignored
privilege-gated tests. These results cover isolated temporary native roots and
MemoryVault only, not live vault/data, provider or packaging acceptance.
Reproduction commands on an appropriately privileged Windows test host:

```text
cargo test -p quicksave-noland native_windows_production_ --lib -- --ignored --test-threads=1
cargo test -p quicksave-noland full_admission_with_durable_workspace_and_memory_vault --lib -- --ignored --test-threads=1
```

This integration adds `src/index_admission_control.rs` and the guard/native tests
as original GPL-3.0-only QuickSave code. Service edits are confined to forwarding
the new trait method; tracking, state, DB core/schema and upstream remain untouched.

Acceptance is recorded separately in
`docs/SHARED-STORAGE-INTEGRATION-STATUS.md`. Formatting, host tests and cross-target
compilation are not live-provider, native Windows/Linux or packaging acceptance.

## Adaptive transport — December 2026

`windows/provider.rs` forwards the No Land working-tree `SharedStorageProvider`
and `DownloadStreamConsumer` range contracts through the existing Windows
authorization gate. The macOS staging-only managed R2 reader uses the same
No Land planner and limiter with signed libcurl range GETs and lease validation.
Reference: `../../no_land/state-agent` relative to the workspace's QuickSave
shared-storage directory, base `d76a625144861aebe2ab79cfe156be7c177f48ed`
plus the local changes described in `shared-storage/SOURCE.json`.

The macOS debug staging adapter in src/managed_conditional.rs targets the user-specified JSON execution/publication endpoints, not an observed deployment. The audited fork adds optional ServerAdmission in noland-storage (lib.rs, maintenance.rs), forwarded by noland-state-agent session_storage.rs. Its repository.rs skips object recovery and object-based absence inference only for server admission. No Land retains its OS lock, durable owner identity, pending-deletion checks and guard. D1 must exclusively arbitrate this generation and fence every conditional publication; old object-claim writers must not coexist. The fork's rpc_handler.rs accepts an in-process provider factory only for approved native macOS debug work. It reuses No Land's queue and provider runners without serializing credentials or retaining a managed retry request. The desktop bridge in native.rs and restore_control.rs binds explicit capture or frozen create-only restore to the worker. Live server acceptance remains unverified.
