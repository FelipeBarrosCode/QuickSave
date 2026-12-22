# QuickSave desktop workspace

Original GPL-3.0-only React / TypeScript frontend. The normal interface has only
**Overview, Backup, Restore**. Its sage/cream theme is retained without capability
pages, repository/key-file setup, or large help panels.

## Local checks

```sh
npm run typecheck
npm test
npm run build
```

`npm run dev` is a browser-only preview on `127.0.0.1:1420`: native actions are
disabled, with no mock data or browser storage/network fallback. `dev:native` and
`build:native` belong to native integration; frontend checks do not establish
packaging, signing, filesystem safety, or Windows/Linux acceptance. Both native
commands require Python 3.11+ and bundle a target-specific rclone v1.76.0 from
its official, checksum-pinned archive (cached in `target/rclone-cache`). Users
of the resulting desktop builds do not need to install rclone separately. Use
these commands rather than invoking `tauri` directly for provider-capable builds.
Desktop release builds reject a missing platform rclone pin instead of producing
an unbundled app that expects a system installation.
For a normal-mode debug executable without an installer, first run `npm run build`,
then `npm run build:native:local`. It stages and pins the same helper beside the
binary under `target/native-desktop/<target>/debug/`. Add `-- --offline` to
require a cached archive. A bare Cargo build does not stage the helper. See
[the provider connection audit](../../docs/PROVIDER-CONNECTION-PARITY.md) for
required fields and differences from No Land.

For a Linux debug-only inspection of installed apps, set
`QUICKSAVE_DEV_WORKSPACE` to a new private subdirectory of the native temporary
folder and `QUICKSAVE_DEV_HOST_DISCOVERY=1`. This mode presents real host app
bases for native tracking approval while retaining temporary QuickSave state,
an in-memory vault, isolated imports, and no live provider access or startup
tracking resume. The native service rejects provider connection requests before
approval or preflight, and the desktop explains why the control is disabled. Leave the host XDG data/config variables unchanged for normal
launcher and app-data discovery. Without the second flag the development window
only inspects synthetic roots under its temporary home.

## Native interface

`docs/WORKSPACE-V2-CONTRACT.md` defines the camelCase DTOs and three commands:

1. `workspace_query({query, params})` reads sanitized metadata.
2. `workspace_prepare({action, params})` obtains exact native consent.
3. `workspace_execute({ticketId})` consumes that one-use ticket only.

Parameters are captured before consent. Execute cannot replace a root, selected
file list, destination, provider, or deletion acknowledgement. Tickets are never
cached, logged, shared, or automatically retried. The backend remains authoritative
for filesystem identities, confinement, provider verification and all safety.

- Provider definitions load dynamically when the connection sheet opens.
  Native definitions are the No Land array (`kind`, `label`, `isOauth`,
  `credentialType`, fields with `key`, `fieldType`, `required`, `credential`).
  Manual credentials use its exact `{type, value}` shape; bucket/prefix remain
  top-level and OAuth client fields are passed to the native OAuth action.
  Credential fields are private, transient, cleared when submitting, and never
  stored by the frontend. OAuth is a native action; tokens/keys never return to JS.
- **Import token** uses `import_connection_token {token,passphrase}` to add
  read-only profiles. FastStore sign-in is separate. Binding an imported FastStore key
  requires its own approval for `use_faststore_key {providerId,sourceProviderId}`.
  Only a non-disconnected, non-FastStore token profile can supply the key.
  Legacy No Land profiles remain visible but are not key sources.
- On macOS debug staging, `managed_key_setup` accepts only the provider ID and
  enrollment/recovery mode. Sign in again for recent primary authentication.
  Confirm the exact account and newly provisioned empty location with no other
  writers before first setup. Save the QS2 code offline and re-enter it in
  AppKit, never in the webview. After an uncertain result keep the code and
  try recovery, not another creation. Recovery requires the original code;
  neither path enables uploads. Signed device Keychain access is required.
- Previously verified connections marked `verifyOnUse` count as connected until
  native health reports otherwise. New imports need **Check connection** before
  restore, then a separate **Enable uploads** (`authorize_provider_writes`)
  approval for writes.
- Existing connected/error profiles offer `reauthorize_provider`. OAuth sends
  only `{providerId}` and reuses the native registered client/browser flow;
  no token/client replacement fields are exposed. Static providers use only
  credential fields from that existing kind's native definition, as
  `{providerId,credentials:{type,value}}`. Bucket, prefix, kind, root, key and
  client edits are not part of reauthorization. Transient fields are cleared at
  submission and native errors cannot reflect credentials back into the UI.
  Imported profiles remain read-only; old autosave approvals are not assumed valid.
- `export_recovery_key {providerId,destination}` uses the native **Save** dialog
  to choose a new external private file, followed by a separate native ticket.
  No key bytes enter the UI. Only a `{written:true,keyMaterialReturned:false}`
  receipt produces an export notice; existing-file/native failures never cause
  an overwrite fallback. Export remains available for disconnected profiles.
- **Track folder** picks one directory and prepares `add_folder {roots:[{path}],providerId?}`.
  QuickSave requires native confirmation and rechecks the exact directory's identity
  before watching. **Add files** still approves explicit native-picked files. Both
  work without a connected provider and do not enable writes or Autosave.
- App tracking is opt-in via native consent for `enable_app_tracking`. New
  macOS/Linux approvals request installation, saves, settings and runtime;
  Windows requests saves and settings. `refresh_app_tracking {}` checks the
  existing scope without expanding it. Raw detections are not backup rows.
- **Upload to** selects one writable connection for manual uploads and new
  sources. A common saved default or the only available provider on an unbound
  workspace can be preselected. A lost destination requires a new choice.
  Changing the dropdown clears group selections. Changing an existing default
  requires a separate `set_provider` action and revokes that source's Autosave.
- **Your apps** and **Files and folders** list eligible sources, using optional
  `Software.attribution` (`software` or `unassigned`) and actual `roots[]`.
  Expanding a row loads paged `software_files`. A current regular file can show
  `softwareOwner:{id,name}` for a verified match or `null` for Unassigned. The label
  never moves files to another source or changes backup authority. An individual
  backup reviews the selected source without waiting for unrelated app discovery.
  File-only approvals require a file selection for a `Custom` backup.
- Individual transfer IDs never derive from arbitrary path inputs. File pages
  contain at most 100 rows; replacing pages keeps the DOM bounded. A selection is
  limited to 512 IDs; discovered software renders 20 rows per page.
- All-app and selected-app uploads first prepare/execute
  `preview_upload_all {providerId,softwareIds?}`. **All** omits `softwareIds`:
  the backend chooses approved apps and whole folders bound to that provider,
  irrespective of the UI's filter/page. File-only sources are excluded from
  groups. Selected items retain at most 512 exact
  software IDs across display pages. The response requires
  `{planSetId,providerId,softwareCount,summary?}`; the review shows the destination,
  count, bounded sample names and optional file/byte totals when known.
  File/byte totals remain unknown otherwise: roots/identities are frozen, while
  each original child's metadata capture occurs when it starts. A separate
  **Start upload** confirmation sends only `upload_all {planSetId}`.
  No wildcard, per-row fallback, automatic submission or automatic retry exists.
- Cloud pages retain original `appId`, bundle/commit/parent/source-instance IDs,
  `mode`, `completeness`, `captureScopeLabel`, current/per-mode head flags,
  `readiness`, incremental bytes and deletion-state counts. A complete-mode head,
  mode label or file count never upgrades partial/unknown coverage into a whole
  application. Unknown catalog freshness and reconstruction readiness are explicit.
  **View app history** queries `history {providerId,appId,cursor?,limit:100}`;
  pending summaries load only when opened through
  `pending_deletions {providerId,cursor?,limit:100}`. Names/summary counts are not
  deletion authority, and unknown dependencies stay unknown. Both lists replace
  pages rather than append; stale-cursor refresh starts from page one. No
  pending-plan execution/retry capability is invented.
- Cloud deletion requires an authenticated frozen preview, a separate dependent
  backup checkbox when needed, then fresh native prepare/execute. A submitted
  preview cannot be reused from the dialog, even after failure.
  Service previews use `previewId`, `providerId`, `bundleId`, `appId`,
  `dependentBundleCount`, bounded `dependentBundles[]`, `items`, `logicalBytes`,
  `physicalBytes`, and `packCount`. Dependency counts and selected scope are
  validated before displaying a usable preview.
- Expand a backup to choose a restore folder, browse files or view history.
  **Restore options** exposes the mode and **Manage backup** contains deletion
  controls and technical details. Restore prepares `preview_restore` with the exact
  `{providerId,bundleId,appId,destination,fileIds?,mode,applyDeletionState?}` plan; `mode` is
  `create_new`, `merge`, or `replace`. A usable native response requires
  `{previewId,files,bytes,conflicts:[{path,reason?}],requiresOverwriteAcknowledgement}`.
  Optional total `conflictCount` is distinct from the bounded conflict sample;
  native `blockingConflicts` cannot be resolved by checking overwrite approval.
  The final `download` contains only
  `{restorePreviewId,overwriteAcknowledgement,deletionAcknowledgement?}` through
  a fresh native ticket. Recorded deletions require a whole-backup replace
  request and separate confirmation of any local removals.
  Missing/unsupported preview APIs never fall back to direct downloads. Submitted
  previews are not reused after failures. `recover_restore` and `retry` send only
  an original `operationId`, and controls require actual `canRecover`/`canRetry`
  flags. Historical bundle IDs and optional `sourceBundleId`/`sourceAppId` are
  preserved, not collapsed into a latest-only row.
- Activity and batch uploads use serial two-second status checks with no request
  cap while work is active. Three consecutive failures pause checks until resumed.
  App-tracking checks slow down during long scans and stop on native completion.
  Pausing UI checks never claims that native work stopped.
- Batch status uses `batch_status {planSetId}` after a native accepted
  `operationId`, or a native Activity `planSetId` for restart reattachment. Its
  actual response is an Activity envelope with `operationId`, `planSetId`,
  capability flags and nullable `batch` containing `softwareCount`, `jobCount`,
  per-state counts, phase/unit `progress`, and `closeBlocked`. Initial null totals
  are unknown, not zero. Checks continue until native workers drain
  and never query remote catalogs or rebuild selections. Cancel/retry require
  explicit clicks and send the original native-returned `operationId`.
  Local `recover_restore` rollback reports are not converted into completed
  replacement downloads.

The fixed shell has one main vertical scroll with `min-height: 0`; the provider
sheet has its own stable-gutter content scroll and focus trap. Long paths/names
truncate within bounded flex/grid cells. Layout supports an 880×680 desktop window
and a 360px browser viewport without an overall horizontal scroll.

Tests mock the native gateway; one inventory fixture indexes only newly created,
isolated temporary roots, never installed apps or user data. They verify command sequence,
scope capture, malformed/cancelled authorization, privacy, dynamic fields, import,
read-only grants, non-optimistic autosave, transfer subsets, lazy pagination,
restore/deletion acknowledgements, finite app tracking, activity polling and scroll CSS. They do not access
provider accounts, real No Land state, actual vault entries or user file data.
Source-only cross-boundary tests read the actual synthetic Rust catalog fixtures
and native projection field names. They do not execute Rust serialization or
native IPC and do not establish whole-feature, provider, packaging or OS acceptance.
