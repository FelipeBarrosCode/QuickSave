# QuickSave

**Encrypted, versioned backups for the computer you are using.**

QuickSave is a new, standalone native desktop application for Windows, macOS,
and Linux. It is being extracted from No Land's Shared Storage engine, with
native platform adapters instead of SSH and remote Linux provisioning.

> **Development preview, not a production release.** The software/provider
> workspace revision uses **Overview, Backup and Restore**, non-secret
> `state.json` settings, native vault references and a separate No Land library
> fork. The binding requirement is the
> [whole optimized Shared Storage contract](docs/FULL-SHARED-STORAGE-CONTRACT.md).
> See [current integration status](docs/SHARED-STORAGE-INTEGRATION-STATUS.md) and
> [optimization evidence](docs/OPTIMIZATIONS-PARITY.md) for measured results and
> unresolved gates. The older workspace-v2 acceptance record is historical;
> source integration or provider definitions do not establish full feature parity.
>
> The earlier explicit local-folder CLI remains a separate implementation with
> a **different QuickSave repository/envelope format** and external recovery-key
> files. Its successful tests do not establish No Land bundle interoperability.

The [initial local-engine status](docs/IMPLEMENTATION-STATUS.md) and
[original porting plan](docs/PORTING-PLAN.md) remain historical context, not
acceptance of the new workspace revision.

## Independence and safety

- No Land remains in its original repository and directory. Nothing is moved.
- `upstream/no-land/` is an attributed, unmodified source reference pinned to
  `e81238a7536aae201540956ce76981364fd36595`.
- `shared-storage/` is the separate active, provenance-tracked library fork;
  no provisioning, remote-agent deployment or lifecycle execution is authorized.
- QuickSave never implicitly connects to existing No Land cloud storage or loads
  No Land credentials, runtime databases, or application state.
- No automatic source deletion, cloud retirement or version pruning is allowed.
  Workspace-v2 explicit cloud deletion requires a fresh frozen preview, native
  confirmation and separate dependent-backup acknowledgement.
- Import connections and backup keys only via encrypted connection tokens.
  Native token import grants new profiles read/write access. Development/tests never use actual No Land
  state or live credential stores.
- A file copy is **not** advertised as an application-consistent snapshot.

## Repository

```text
apps/desktop/                 Tauri + React desktop application
crates/quicksave-cli/         Persistent native workspace CLI
crates/quicksave-control/     Exact-scope approvals and bounded native worker admission
crates/quicksave-platform/    Native paths, identity and confined filesystem IO
crates/quicksave-integrations/Read-only discovery and integration capability models
crates/quicksave-state/       Workspace settings, provider references and native vault boundary
crates/quicksave-tracking/    Approved software roots, reconciliation and opt-in autosave
crates/quicksave-observation/ Scoped native process/file-use evidence and uncertainty
crates/quicksave-noland/      Private native Shared Storage library bridge
crates/quicksave-service/     Software/provider workspace orchestration
shared-storage/              Active library fork; no remote deployment
upstream/                    Pinned source provenance; not a runtime deployment
docs/                        Architecture, porting plan, support matrix and threats
scripts/                     Isolated verification and smoke checks
```

## Development

Prerequisites: Rust 1.89 or newer, Node.js 22.12 or newer, npm, and the
[native Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.
Use the lockfiles for reproducible builds.

```sh
cargo test --locked --workspace
cargo run --locked -p quicksave-cli -- capabilities
```

Desktop:

```sh
cd apps/desktop
npm ci
npm run build
npm run tauri dev
```

Linux desktop builds additionally need the documented WebKitGTK/GTK development
packages. Cross-compilation or a successful macOS test run is not native Windows
or Linux acceptance.

The [desktop build/test pipeline](docs/DESKTOP-BUILD-PIPELINE.md) covers native
Windows, macOS and Linux runners on x64 and ARM64, with unsigned package artifacts.

## Contributing

QuickSave welcomes focused bug fixes, tests, documentation improvements, and
carefully scoped feature proposals. Start with
[CONTRIBUTING.md](CONTRIBUTING.md); please read the
[Code of Conduct](CODE_OF_CONDUCT.md),
[Security Policy](SECURITY.md), and [Support Policy](SUPPORT.md) as well.

The desktop exposes only `workspace_query`, `workspace_prepare` and
`workspace_execute`. Legacy local-repository/discovery commands are not a UI
fallback; selected filesystem/provider operations require exact native tickets.

### Backing up to another provider

In **Backup**, choose a writable connection under **Upload to**. This sets the
destination for manual uploads, selected files and new sources. Group uploads
include only items assigned to that provider. To change an app's default, expand
its row and choose **Use … as default**. This separate action turns off Autosave
for that app until you approve it again. The same local index is reused;
each destination keeps its own saved baseline and interrupted work. One capture
per app can run at a time, and a retained plan can only be resumed against its
original provider. Deduplication uses the selected repository's own pack index, not
another provider's packs; copying an existing cloud revision is a separate flow.

### Windows scanning in this revision

The desktop approval flow now uses native Known Folder enrollment bases,
bounded Win32 uninstall-registry inventory, and retained-handle filesystem
inspection. Installation paths must be below an approved installation base;
registry names do not authorize unrelated AppData or save folders. Partial or
failed scans remain visible with diagnostics rather than appearing as successful
backup setup.

New Windows desktop tracking approvals use **save/config-only** coverage.
The default policy can still produce no bundles because native package
enumeration and reviewed Win32 save mappings are not implemented. The legacy CLI
`discover` remains unsupported on Windows; it must not bypass desktop consent.

Local tracking-index persistence and Shared Storage source-database import are
separate stages. The Windows bridge imports authenticated frozen metadata in
bounded groups, with one checked transaction per group. It preserves full-width
native file identities and records imported file states as `VERIFY_REQUIRED`.
The locally indexed and source-registered counts are separate: neither proves
content was captured or uploaded, and Windows process observation remains
unsupported.

Scan progress reports settled candidates (including rejections) separately from
successful local indices, retaining the total across completion. The current-app
label identifies the candidate being processed, not per-file progress. QuickSave
checks tracked apps at startup and when you request **Refresh app tracking**;
it does not run a scheduled all-app scan while open. File change events still
schedule work for the affected app. If watcher coverage is lost and the affected
app is unknown, QuickSave keeps the old index but requires a refresh or restart
before treating it as current.

Windows durable state/index writes currently require permission to flush the
actual NTFS/ReFS volume. A normal user session can fail with `volume flush
permission required`; QuickSave must not treat that failure as saved. See
[Windows validation limits](docs/WINDOWS-BUILD-PIPELINE.md#local-discovery-validation)
before relying on this preview.

## Explicit CLI workflow

The CLI uses the same native workspace, provider vault and No Land storage
implementation as the desktop. The competing local-format commands and engine
have been removed. Existing local-preview repositories are not silently treated
as No Land repositories.

```sh
quicksave capabilities
quicksave directories
quicksave discover

quicksave workspace --data-dir /absolute/workspace --home /absolute/home
```

Send JSON-lines requests on stdin; one response is written per line. `query`,
`prepare`, `execute`, and `shutdown` share the desktop's validations and pinned
scope tickets. Keep the process open for previews and asynchronous operations.
See [the CLI protocol](docs/CLI-WORKSPACE.md). Tests use `--isolated`, an ephemeral
vault and temporary directories; they never open real provider credentials.

## License and provenance

New QuickSave code is conservatively marked **GPL-3.0-only**. The source repository
has GPLv3 at its root but MIT in engine workspace declarations. Original notices
are preserved; the ownership/licensing discrepancy requires review before
distribution or any alternative licensing. See `LICENSE`, `upstream/SOURCE.json`,
and `docs/REUSE-AND-LICENSE.md`.

No public GitHub repository, release, signing identity, paid resource, or
production cloud operation is created by the local development setup.
