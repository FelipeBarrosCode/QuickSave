<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Windows ordinary upload/autosave retry through WorkspaceService

## What changed

The Windows engine could already reopen an encrypted, device-HMAC-authenticated
`FrozenPlan` by operation ID and resume its own retry storage. The service did
not have an ordinary Windows restart route: its durable exact-ID locator was
Unix-only, the generic native reattach did not carry the actual Tracker capture
controller, and failed Windows attempts did not retain original Tracker work.
The Windows path now uses the existing native plan and Tracker persistence. It
does not import Unix checkpoint/start-ticket machinery or touch the V4/V5
capture pipeline and layouts.

1. Before fresh ordinary manual upload or autosave submission, `WorkspaceService`
   writes a bounded, no-replace `ordinary-retry-v1/<source UUID>.json` using the
   existing device operation MAC and held private-directory write/readback. The
   Windows MAC domain, exact filename UUID, directory identity, approved
   provider/root scope (including provider authority revision), and original
   Tracker work ID, generation, request digest and original frame-reference hash
   are bound. No credentials, repository key or file inventory are copied into
   this locator. It is routing metadata, not a second capture plan.
2. Explicit `retry` resolves just that canonical original ID (or a known
   in-session alias), checks its exact drained source row and reloads the signed
   `NativeFrozenWork`, including its original frame lineage if already accepted.
   Current write and tracking/autosave grants and native root identities still
   apply. Old renderer input, recent activity and unsigned DB rows cannot select
   a different provider, root, operation, work or generation. Status is only an
   availability hint. There is no automatic retry at startup.
3. Windows native dispatch reads the existing original `.plan` and `.device`
   files using the fresh access for that original operation. It verifies plan
   device HMAC, repository crypto/root, engine instance, original work/generation,
   capture mode, approved roots, exact node IDs and authorization. The worker
   queues that same plan, including its original bundle/commit IDs. It does not
   register a new source index, call `prepare_upload_scope`, or freeze a new
   selection. The newer service attempt ID is only for monitoring and consent.
4. If Tracker had not accepted a receipt, the real Windows pipeline must produce
   its first immutable receipt before `Tracker::resume_pending` can accept it.
   If it had accepted one, the original signed sidecar supplies the exact
   randomized source envelope. Windows checks it against the independently
   device-authenticated native `prepared.enc` manifest, then reattaches the
   original seal with `resume_pending`. Sealing the same manifest again would
   produce a different envelope and is not used for accepted recovery. Neither
   branch substitutes a new Tracker work owner or blesses a plaintext status row.
5. On native completion, the existing Windows verifier checks the real
   COMMITTED manifest readback and joined/drained receipts against the Tracker
   binding. The service checks operation/work/generation, revalidates authority,
   and only then releases the private per-attempt COMMITTED proof used by
   `Tracker::complete_upload`. The service requires Tracker's acknowledgement of
   that exact historical generation; it does not mark a newer generation saved.
   Drained attempt failure preserves the original authenticated frame.

## Native COMPLETED before Tracker acknowledgement

If the exact native backup is stopped and `COMPLETED` and the locator still
points to an accepted pending Tracker frame, the explicit retry action offers
**completion only**. Consent fingerprints the mode; a change in mode between
review and dispatch requires a new confirmation. This is a separate service
branch and cannot call capture submission or fall back to transfer.

The bridge reopens the authenticated plan and accepted sidecar using the exact
operation/provider and checks current write and tracking/autosave authority.
The new transport is forced read-only. It reads the exact current COMMITTED
marker and encrypted manifest and requires the original app/bundle/commit in
an authenticated **published** catalog (a scan-derived projection is not
sufficient). It also reuses the Windows verifier of the local device-signed
post-COMMITTED and joined/drained receipts; all proofs must match the original
plan and accepted receipt. It does not acquire a remote write claim, upload,
update the catalog, reopen source payloads, or run the capture queue. A missing
published revision, changed binding, or revoked grant blocks acknowledgement.

Only after both verification barriers does the service pass the original
accepted receipt to Tracker's `resume_pending` and historical completion.
Tracker reauthenticates the existing accepted frame and seal, does not issue
another capture receipt, and leaves newer dirty data and the current index
intact. Successful acknowledgement retires the old pending reference; a repeat
on the same completed source is not offered. The service does not reconcile
older Windows history without authenticated original locator and receipt files.

Unix ordinary completion-only is also wired, using the existing signed-batch
accepted-receipt bridge with strict live catalog and COMMITTED verification.
See [the Unix authority report](RETRY-STORAGE-AUTHORITY.md) for the Linux fixture
and test results.

## Isolated fixtures and limits

`native/windows_retry_tests.rs` adds separate ordinary manual and autosave
fixtures. They construct a real isolated `WorkspaceStore` with `MemoryVault`
and `Tracker`, admit work through `WorkspaceService`, replace both process
owners, and invoke the exact-ID public retry action. The fixtures check locator
copy/tamper rejection, input-provider override rejection, the same authenticated
Tracker work and provider session operation ID, no second index registration or
submission, and no acknowledgement or frame consumption from a fabricated
COMPLETED projection. The completion-only cases supply synthetic proof at the
native interface while using real Tracker acceptance, device grants, sidecars,
and historical acknowledgement. They assert no resubmission, preservation of a
newer index and dirty generation, rejection of tampered source evidence and a
revoked accepted receipt grant, and refusal to acknowledge twice. They do not
exercise a real Windows `FrozenPlan`, native COMMITTED marker, or authenticated
remote catalog. They require Windows private ACL and volume-flush support.

After the parent-reported engine test-target check (21 engine fixtures), the
service initially could not call `WorkspaceOperationSigner::seal_existing` on
Windows (`E0599`). The same existing-key-only method is now compiled for Unix
and Windows; it still uses `WorkspaceStore::operation_mac_existing` and never
creates a device secret. The Windows GNU service test-target check passed in
7.36 s (24 service warnings, no errors) using the cached environment and target
from [the Windows retry-storage report](RETRY-STORAGE-WINDOWS.md), bounded to
180 seconds:

```sh
/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo check --offline --locked --jobs 1 -p quicksave-service --tests --target x86_64-pc-windows-gnu --message-format short
```

Completed-status projection reads the exact local monitoring row, a locator
bounded to 1 MiB, and the matching pending reference in a workspace snapshot
bounded to 32 MiB. It does not read provider objects, source files, or full
Tracker frames. Recent native history is capped at 50 rows but can repeat those
local reads. Catalog and COMMITTED retrieval occur only on explicit recovery.

The Windows service fixtures were type-checked, not linked or executed. Runtime
proof of the full Windows service-to-COMMITTED acknowledgement path remains
outstanding. No live provider, machine credential vault, Docker, or upstream
code was used.

An existing drained FAILED/CANCELLED/INTERRUPTED capture is eligible for transfer
retry; a native row already recorded COMPLETED is never requeued. Older operations
without a locator, missing/tampered original owners, and changed root identity or
provider authority fail closed; none reconstruct work under the same ID. Native
file/stamp checks still apply to transfer replay, not to historical acknowledgement.
Native Windows filesystem/volume guarantees and V4/V5 resource constraints are
unchanged. Historical backup artifacts and locators are not swept automatically.
