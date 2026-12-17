# Native engine handoff

The binding scope is `docs/FULL-SHARED-STORAGE-CONTRACT.md`.
`ProviderAccess` comes directly from `quicksave_state`. Private keys, provider
sessions and native authority objects never cross renderer IPC.

- `open(data_dir, home)` creates only `data_dir/shared-storage/{state,run}`.
  No live No Land state, OS vault, RPC listener, discovery or process launcher.
- `register(software)` accepts
  `{id,appId?,name,roots:[{id?,path,role?,identity?,allowedFiles?}]}`.
  Call only with the service's native-approved, persisted root identities.
  The service must re-register persisted approved software after opening.
  `identity:{device,fileId:[low,high]}` is checked against the pinned actual root;
  the second Windows file-ID word must not be discarded.
  `allowedFiles:null` means the approved whole tree; a nonempty array means
  **only those parent-directory leaves**, without enumerating siblings. The
  allowlist is included in the frozen root fingerprint and does not change the
  stable root ID when a new native grant adds a leaf.
- `upload_captured_guarded(access,selection,guard,controller)` is the production
  service path. `selection` is the original metadata-only Tracker work;
  `controller` pages real frozen nodes and receives an actual source-produced
  `PreparedCaptureReceipt`. The source performs stable capture, hashing, chunk/
  pack reuse, compression, encryption and publication. The service never hashes
  the tree first to predict that receipt. See [`PUBLICATION-GUARD.md`](PUBLICATION-GUARD.md).
  Whole/empty snapshots require a typed full-scope owner, exact baseline/omission
  grants and pinned roots. An empty JSON array alone grants nothing.
  `upload_guarded` is retained for legacy prehashed work, not as a service fallback.
- `verify_capture_completion(operation_id,binding)` is a once-per-completion Saved
  barrier. It verifies the real device-bound capture and authenticated post-
  `COMMITTED` result after worker drain. A completed DB row or prepared receipt
  alone cannot acknowledge Tracker work. Ordinary status does not fetch credentials
  or contact a provider.
- `preview_restore(access,{bundleId,appId,destination,fileIds?,mode})` freezes
  authenticated content, root layouts, destination identities and conflicts.
  `restore_preview_scope(id)` exposes its exact native consent scope.
  `download_guarded` spends only `{restorePreviewId,overwriteAcknowledgement}`
  plus native-held operation/path proofs; it does not accept replacement paths
  or file selections. Existing bytes and root metadata require exact conflict
  approval. Real root changes are not counted as fictitious files.
  Native layouts can reconstruct package directories/resources/confined links;
  readiness stays `files_only` or `reconstruction_unverified`, never an invented
  Runnable/signature/dependency result. Original absolute source hints are ignored.
- `catalog_projection` returns bounded native catalog evidence for the service's
  revision-bound apps/history/instances/pending-deletion cache. `files` takes
  `{bundleId,appId,cursor?,limit?}` and returns `{files,nextCursor}`. For local
  files call `software_files({softwareId,cursor?,limit?})`.
- `preview_delete` takes `{bundleId,appId}` and returns a sanitized frozen
  `{previewId,dependentBundles,...}`. `delete` takes
  `{previewId,acknowledgeDependencies}`. Native confirmation remains the
  service/ticket layer's responsibility; dependency acknowledgement is checked
  separately against the frozen source preview.
- `status`, `recent`, `cancel` return bounded Activity DTOs. A terminal DB row is
  projected as finalizing while the actual worker still owns the operation.
  Receipt-backed recovery uses an authenticated `NativeFrozenWork`, original
  source submission/checkpoint/receipt and fresh native publication authority;
  never a new capture under an old work ID. Missing legacy frames fail explicitly.
  Ordinary `retry_guarded` must not substitute for that recovery protocol.
  Deletion reattachment loads only the existing authenticated pending
  `FullDeletionPlan`; it requires the original persisted dependency
  acknowledgement and never expands a new plan automatically. If no frozen plan
  was published before interruption, a new preview/native confirmation is needed.
- `SourceRuntime::discover().await` / `NativeEngine::preflight().await` verifies
  the desktop package's build-pinned rclone, version >=1.76 and required flags.
  Unpinned Unix developer builds retain fixed-location system discovery. Packaged
  builds do not fall back to a system binary or download tools at runtime.
- `probe(&ProviderAccess).await` (alias `health`) returns
  `{providerId,canList,canRead,repositoryAccessible,repositoryEmpty,keyVerified,
  observedAt,evidence,error}` when it obtains repository evidence and finalizes
  the native session. It lists the root and uses Shared Storage's bounded
  catalog read, including authenticated recovery from committed history or
  bundles. Only when the loader returns no catalog does an independent inventory
  check for remaining repository objects. No repository probe writes remote
  objects, creates a repository or acquires a write lease. Empty repository:
  `canList=true`, `repositoryAccessible=true`, `repositoryEmpty=true`, but
  **`canRead=false` and `keyVerified=false`**: no encrypted object exists to prove
  read/decryption. Never describe that as a verified key/backup read.
  Service/store connection-state rule:
  `canList && repositoryAccessible &&
  (repositoryEmpty === true || (canRead && keyVerified))`.
  An optional `authenticated` field should mean the existing encrypted-catalog
  proof (`canRead && keyVerified`), **not** merely a configured/empty provider.
  Preserve `evidence` and `observedAt` when recording the report. Decode negative
  evidence with `ProviderProbeFailure::from_negative_evidence`, not `error`:
  - `catalog_read`: `catalog_access_denied`, `catalog_read_rate_limited`,
    `catalog_read_retryable`, `catalog_session_unavailable`,
    `catalog_read_transport_failed` or `catalog_read_failed`.
  - `catalog_verification`: `catalog_metadata_authentication_failed` (a different
    key or damaged ciphertext), `catalog_metadata_invalid`, `catalog_history_incomplete`
    or the generic `catalog_authentication_or_read_failed`.
  - Only `missing_catalog_head_with_existing_repository_objects` maps to
    `MissingCatalogHead`. No failed read or verification establishes emptiness.
  On Windows and Unix, other probe failures downcast to `ProviderProbeFailure` (or
  `WindowsRclonePackageUnavailable` for missing/unverified Windows packages).
  Its `stage()`, `reason()` and `message()` are fixed strings; do not retain
  native error text. After serialization, use `approved_message()` to accept
  only exact messages from this type.
- `prepare_provider_destination(&ProviderAccess, Arc<dyn Fn() -> anyhow::Result<()> + Send + Sync>).await`
  is the guarded native setup entry point on Windows and Unix. Pass a writable
  native QuickSave profile and a guard that rechecks the exact approved profile,
  account/client, endpoint and destination, creation fields, key reference,
  authority revision and write policy; ordinary OAuth token rotation is allowed.
  The service owns consent, serialization across aliases and health persistence.
  `create_drive_folder` is a Drive-only compatibility alias.
  - Drive, OneDrive, Dropbox, Box, SFTP and WebDAV can create missing components
    of the exact approved path. Setup first confirms absence of the full path,
    then uses an authenticated parent inventory and typed exact-directory
    not-found for each missing component. It verifies each `mkdir` before
    proceeding. A verified empty repository may gain
    only the missing `catalog`, `bundles`, `packs`, `checkpoints` and `instances`
    directories; foreign entries, duplicates and files occupying those names
    fail closed. Authenticated nonempty repositories are not changed.
  - S3, R2, Wasabi, Spaces, generic S3, B2, GCS and Azure check the named bucket or
    container independently of its prefix. Only a definitive absence may reach a
    scoped backend-native creation command. B2 and generic S3 also need the
    account listing to corroborate absence. Recheck the exact base after creation.
    S3, Wasabi, Spaces and generic S3 need an explicit saved region for creation;
    GCS requires the saved project number. The native S3 backend does not offer
    safe automatic creation in AWS `us-east-1` (a concurrent CreateBucket can
    reset an existing bucket ACL there). Use an existing bucket in that region.
  - Prefixes get no dummy files or marker directories. A typed missing virtual
    prefix is accepted only after a read-only listing of its exact bucket or
    container succeeds in the unchanged session. The normal probe still checks
    catalog authentication and repository contents, and the first authorized
    upload still performs its usual admission checks. A successful setup report
    has the same evidence shape as `probe`; it does not prove object-write
    permission, initialize a catalog, or assert the repository key was verified
    for an empty repository. Failures use fixed `ProviderProbeFailure` and
    `ProviderRootCreationFailure` diagnostics. After any attempted mutation,
    a failure does not imply rollback. Remote listings and mkdir are not an
    atomic compare-and-create across independent clients.

## Tracker/service selection contract

Bridge file IDs are now exactly `quicksave_tracking::file_id(root.id, relative)`,
including the `file-` prefix and length-prefixed BLAKE3 input. A new source
`$NOLAND_CUSTOM_ROOT:quicksave-v1-<hex appId>-<hex rootId>` stores those stable IDs
in the **existing No Land custom-root mechanism**, not a new storage format.
For imported original No Land logical roots, the logical token is the root ID.
Cloud `FileItem.rootId` remains the source logical token; its `id` is the same
tracker-compatible identity for native-created bundles.

Pass `Tracker::root_authority` / `prepare_upload_scope` approved root objects intact,
including `identity` and `allowedFiles`, to `register`. Do not project them to
`{path}`. Keep the private software ID, installation `appId` and canonical
`sourceIdentity.app_id` distinct. Pass original work/file IDs unchanged to
`upload_captured_guarded`; no retry widens to newly appearing files.
Call Tracker `complete_upload` for the original work/generation only after real
authenticated committed completion. Older immutable bytes may be saved while
newer local changes remain dirty.

Uploads/downloads/deletion are the real source managed operations. An accepted
submission returns `{operationId}`. Poll `status`; submission is not completion.
Progress and errors are allowlisted, not raw engine detail/diagnostic JSON.
Windows has a separate native host over the same storage/CAS/pack/restore
libraries; it does not link the Linux StateAgent/collector. Cross-compilation is
not Windows runtime or whole-feature acceptance. See `src/windows/README.md`.

## Native restore recovery safety gate

Native boot **never invokes** upstream path-based restore recovery, including
forged/legacy v3 journals with no operation record. It retains all artifacts and
marks unfinished restore operations interrupted, not completed. Native failure/
cancellation retains outputs and artifacts when ownership cannot be proved.
`restore_recovery_scope(original_id)` and
`recover_restore_local(selection,consent_gate)` use authenticated original journals
and exact destination ownership. Recovery is local-only: no provider connection,
helper, repository key or new download. A successful rollback does not turn the
original failed download into completed. Retained/unverifiable artifacts remain
visible and block unsafe cleanup/retry.

Native partials are precreated/journaled before plaintext is written. Their open
ownership is tracked separately from first assembly admission: unfinished-file
counters equal the count/sum of started, incomplete files, including zero-byte
placements. Checked transitions reject inconsistent/overflowed counters rather
than saturating them, and successful completion requires both counters to be
zero. Existing handle, hasher and verification/publication budgets are unchanged.

## Native SQLite admission and durability

Native boot uses `StateDb::open_native`, not the upstream named-path default.
The main DB is precreated/pinned as an owned single-link 0600 regular file below
a pinned private 0700 directory. Existing main, `-wal`, `-shm` and `-journal`
paths must pass native no-follow type/ownership/mode/link/identity checks before
SQLite I/O. Main writer and read-only monitoring connections use
`SQLITE_OPEN_NOFOLLOW`; native receipts require actual WAL + `synchronous=FULL`.
Directory/file pins are rechecked across initialization and DB lock admission.
The bridge additionally checks its held root identities and native file privacy
before/after boot. Existing insecure files (including 0644 DBs) fail explicitly;
there is no global umask change or chmod repair.

On Unix this is **not a custom SQLite VFS**. SQLite still opens/manages named sidecars;
pre/post checks do not prove every hostile concurrent rename race impossible.
The private directory and single-native-engine lock remain required. Sidecar
replacement/removal during admission fails closed, even if recovery would
otherwise have been possible. Non-native source `open` retains its original
NORMAL-synchronous/default-opening behavior. No new platform/power-loss
acceptance claim follows from these flags.

Windows instead uses the audited native VFS admission with full file IDs,
current-user ACLs, pinned main/sidecar handles and checked WAL/FULL durability.
No fallback to an unprotected default VFS is allowed.

## OAuth rotation safety gate

OAuth storage requires the installed native refresh/CAS/recovery authority.
Explicit session finish reads back rotated credentials before private cleanup,
checks the original provider/account/generation and propagates vault failures.
An uncertain finish remains failure with retained recovery artifacts, never
success from a best-effort Drop callback. Revocation/disconnection cannot be
undone by a late refresh. `preflight` reports the actual installed capability;
PKCE tokens or an available adapter alone do not establish a connected account.

No live provider account, production key-vault entry, remote operation or native
Windows/Linux packaging acceptance was exercised in development.
