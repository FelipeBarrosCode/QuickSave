# Operation-scoped rclone transport

**Historical implementation, removed during the No Land replacement.**
The active transport uses No Land's command/staging upload and metadata paths,
and its read-only pack pool for restores. This document records the superseded
design, not current behavior. See `NOLAND-REPLACEMENT.md`.

QuickSave's Unix native transport starts an authenticated `rclone rcd` process
on a private Unix socket. Upload groups use `sync/copy`; listings and stats use
`operations/list` and `operations/stat`. Bounded metadata reads use
`operations/getfile` with the same configured backend and an exact object key.
If that read cannot complete, the existing bounded subprocess read uses the
same saved connection and repository key; catalog authentication is unchanged.
These APIs reuse rclone's filesystem/backend cache. `core/command` is not used:
it would start another process.

The process belongs to one `RcloneStorage` execution, not a global provider
connection. Concurrent sealed-pack groups retain the existing byte/slot
admission limits. A successful job, not its byte count, acknowledges a group.
Cancellation or an ambiguous upload response kills and reaps the process before
the retained capture can be replayed. A dead transport does not silently restart
an upload with another process.

## Publication boundary

The existing native OAuth publication contract requires all refresh-capable
helpers to drain before access-token-only `COMMITTED` and `catalog/LATEST`
writes. The credential handoff therefore retires the daemon at this boundary;
final publication and subsequent cleanup retain their short-lived helpers.
This is **one persistent data-phase process**, not a claim that the entire
backup, including publication, launches exactly one process.

Explicit destination creation and restore pack downloads retain their existing
transport. The daemon is enabled for native Unix executions with checked
credential handoffs, not the synthetic helper-script runtime or Windows.

## Verification

The ignored `persistent_daemon_*` tests use an explicitly supplied packaged
rclone on `PATH`, an empty or synthetic local-only config, and temporary files.
They exercise process reuse, HTTP metadata reads, immutable conflicts,
cancellation/reaping, and native publication-barrier draining. Ordinary rclone
tests continue to cover the subprocess publication path.

No production account, credential vault, or No Land state is used by these tests.
Live Drive performance and Windows support are not established by them.

## Provenance

No Land's local checkout and `origin/dev` at `380547e` use `PackUploadSession`
for operation-wide inventory and upload scheduling, with subprocesses beneath
it. This RC transport is a new QuickSave implementation, not a copied No Land
daemon. The No Land checkout and upstream snapshot were not modified.
