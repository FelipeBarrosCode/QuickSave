<!-- SPDX-License-Identifier: GPL-3.0-only -->
# Unix retry storage: device authority bridge

## Status

The production Unix bridge implements `NativeRetryAuthority`, wires the existing
workspace operation signer in `NativeEngine::with_workspace`, and installs owners
before fresh native backup scheduling and exact original-capture retry. The Unix
`noland-cas` dependency is present. The service now implements both required
`NativeRetryApproval` and `NativeRetryLease` adapters in `src/retry_authority.rs`,
and its real `EngineAdapter` binds them per operation before submission. There is
no remaining placeholder approval/lease adapter or repository-key fallback.

**Ordinary Unix restart passed coordinated Linux synthetic validation against the
latest source append/release changes.** All four ordinary boundary cases passed
in the service capture suite (17/17). Unix retry-control passed 11/11, signed-batch
bridge 12/12, shared retry core 19/19, and both focused LocalStorage bridge tests
passed. The earlier diagnostics run passed 8/8. See
[ordinary-operation restart](#ordinary-operation-restart) for commands and
remaining boundaries. This is not production acceptance. In the earlier Linux
run, the final
service capture suite passed 13/13 (including both pre-receipt restart fixtures
and historical budget/target approval), retry authority 10/10, operation diagnostics 8/8,
shared storage retry core 19/19, and signed-policy compatibility 1/1. Broader
bridge native tests passed 59 with two existing rclone tests ignored. The Unix
owner's metadata-provenance hook is installed and exercised by these fixtures.

The earlier broader service native run had two enrollment failures outside the
retry path; that broader service suite was not rerun in this final pass. Exact
commands, results, cleanup and remaining recovery boundaries are recorded below.

No `quicksave-state` changes were needed for the implemented local authoritative
checkpoint. Its freshness anchor is separate from both journal and checkpoint
ciphertext, persisted and authenticated by keys derived from the existing device
operation signer. It is not a hardware/non-rollbackable device counter; see the
rollback boundary below before making stronger security claims.

## Native composition API

Export: `quicksave_noland::retry_control` (Unix only).

- `RetryScope`: original source operation UUID, application/provider IDs, the
  complete canonical native selection (including software instance, root
  fingerprint, capture scope and full-scope proof), exact repository/provider/key
  bindings, replay policy and limits. No credential/session/master-key bytes.
- `NativeRetryApproval::approve(&RetryScope) -> Arc<dyn NativeRetryLease>`:
  authenticate that scope against the **same existing approved work owner** and
  approve the frozen resource/replay policy, including potential provider egress.
  Do not derive approval from incoming JSON or simply accept an upload callback.
- `NativeRetryApproval::approved_limits()`: return the ceiling in the ORIGINAL
  approved policy. The default preserves old one-reader embedders. New service
  plans explicitly approve a core-memory/held-queue-bounded reader ceiling; actual
  admitted workers/queued requests may be smaller. All other limits match exactly,
  and the complete first header is immutable on retries. Prior one-reader policy
  serialization/key bindings remain accepted without widening them.
- `NativeRetryLease::pack_target_bytes()`: retain the original signed target,
  including early-v4 single-reader **32 MiB**, rather than today's **512 MiB**
  default. It is checked against the authenticated first header on reopen and
  lease replacement. Historical `RetryScope` serialization/key derivation is
  unchanged. Only the exact issued policy shapes are supported; this is not
  arbitrary target selection or silent migration.
- `NativeRetryLease::revision()`: return the **original** authenticated revision,
  including on restart, not the current UI request or replacement capture.
- `NativeRetryLease::revalidate()`: validate retained native grants/root/provider
  authority and revocation epochs. No vault/config reads, source scans, receipt
  acceptance, publication callbacks, or reentry into the retry owner. This must
  remain valid before any capture receipt exists and fail on revocation.
- `NativeEngine::set_retry_operation_authority(operation, approval)`: actual service
  wiring, used alongside `with_workspace(existing_store)`. Rebinding requires
  drained workers. `release_retry_operation_authority` refuses a running owner.
- `NativeEngine::with_retry_storage_authority(approval)`: optional trusted native
  factory wiring; production service uses the per-operation interface instead.
- `retry_provider_binding`, `retry_roots_fingerprint`, `native_retry_policy`:
  non-secret exact binding/policy helpers shared with service approval.
- `open_device_retry_authority`: the same production persistence for a directly
  embedded StateAgent; used with a real injected WorkspaceStore by fixtures.

There is no IPC setter or default-success implementation. Service approval calls
`ServiceTracking::original_work`, verifies the actual `NativeFrozenWork`, and
reconstructs the complete canonical selection from authenticated 500-node pages,
original full-scope evidence and the registered native root fingerprint. Its
revision is the original work generation, never a new UI attempt ID.

New upload RetryPlans and signed batch plans freeze the advertised remote-prefix
policy, resource limits, source `PACK_TARGET`, and provider request/egress warning.
Legacy signed plans omit the optional field without changing their serialization;
legacy pending operations are not upgraded. The service retains admitted v4
Tracker work on failure rather than retiring its frame or calling `begin_upload`
for a replacement revision. In-session retries resolve that exact frame and use
the retained source controller; accepted-receipt restart recovery remains separate.

### Live approval and revocation

The operation-owned lease checks atomic revocation and held native root identities.
It has no wall-clock expiry, background authority audit, or configuration/vault
reads in the hot path. The service authenticates the original work and checks
current authority at admission (including retry) and still checks current grants,
provider access, and capture receipt at the original publication barriers. The
upload progress monitor sees revocation without rereading `state.json`. File
changes remain the watcher's responsibility.

A bounded weak-owner registry synchronously revokes affected leases before service
root/tracking/provider/autosave changes, provider disconnection, explicit write
grant replacement, reauthorization and import. Its mutation epoch also rejects
approval prepared concurrently with a mutation. Mutation guards stay inside the
blocking worker until the mutation finishes. The native publication callback checks
this lease both before and after the fresh guard, so a mutation already signaled
cannot authorize publication merely because its state-file write is still pending.
External/out-of-band authority changes rely on the fresh publication barriers, not
instantaneous events. Cancellation revokes both service and native owners without
releasing files.

The service revokes the lease after source terminal-and-drained status, then
releases native ownership. Admission errors revoke the lease and release only if
the engine proves workers drained; otherwise finalization stays blocked. Dropping
an Attempt revokes authority but never releases the source registry's owner.

The bridge binds the full selection/revision digest into key derivation, then
retains only fixed-size header bindings rather than another full file inventory.
Selection hashing uses the existing bounded streaming serializer. Provider
identity and repository binding reuse the bridge's existing exact
`bound_session_identity` algorithm and the fork's `noland-repository-cache-v2`
format. Repository keys are used **only for repository identity bindings**, never
as the journal/checkpoint/anchor signing or encryption authority.

## Installation and unchanged guards

- `native.rs::with_workspace` lazily installs a closure over
  `WorkspaceStore::operation_mac_existing`. It does not create a device key or
  acquire credentials at engine construction.
- `upload_guarded` and `upload_captured_guarded` recheck their original guard and
  install the owner before `StartBackup`. Capture-controller installation,
  original full-scope evidence, provider lifecycle finalization and publication
  guard behavior are preserved independently.
- Non-receipt `retry_guarded` installs/rebinds from the recorded native selection
  and reattached private provider access.
- `batch_control.rs::recover_original_capture` only reattaches the original signed
  work/receipt, manifest and capture authority; it schedules no workers and does
  not require a new attempt lease. `retry_original_capture_guarded` verifies that
  original manifest/receipt and installs the exact owner before `RetryOperation`.
- `retry_guarded` dispatches capture jobs to a retained in-session controller or
  the original-receipt recovery path. A partial in-session capture need not invent
  an accepted receipt: the original controller still verifies the real receipt
  at publication, exactly as on the first attempt.
- Replacement leases require identical operation/scope/revision bindings and
  drained source workers. A replacement selection cannot reset a pending owner.
- Owners remain registered across failed attempts. Shutdown/completed-owner
  capacity reclamation clears registrations only after workers are drained.
  The service also releases drained failed-attempt owners so the exact persistent
  store can be reopened under a new lease. Dropping an owner closes handles; it
  does not remove its stored artifacts.
- Legacy operations without this owner directory are not initialized or migrated.
  Source version dispatch remains authoritative: a v4 operation with deleted
  authority storage fails the source's mandatory-authority check, never falls
  back to legacy or repository-key metadata.

## Pre-receipt signed-batch restart (Linux synthetic validation passed)

`batch_adapter.rs::recover_original_work` now branches on the actual authenticated
`NativeFrozenWork::accepted_receipt()`. The accepted branch retains its old
exact-receipt-seal requirement. The pending branch requires the original signed
batch replay policy and original capture binding, not a new scan/work/revision.

`batch_control.rs::recover_original_capture` authenticates the original source
submission and stages a bounded strong original controller without scheduling
workers. `retry_retained_capture_guarded` then installs the real service approval
and device operation lock, reads the original prepared envelope again, and calls
`native_capture::resume::reattach_pending_capture`. That function:

- Requires an existing authoritative v4 checkpoint; missing is NOT initialization.
- Revalidates its original operation/revision/provider/key/header and binds the
  original bundle/app/environment to `native_authority_digest`.
- Loads exact metadata pages from the authenticated original Tracker owner,
  reopens approved root identities only, and never inventories/reopens selected
  nodes. Historical full-root metadata and original parent/deletions stay frozen.
- Reconstructs no regular-file proofs. The existing v4 runtime must validate the
  complete original jobs/ranges/header, journal/tip and receipts; completed files
  bypass source opens, and partial prefixes replay original local/remote refs.
- Admits a first receipt only after genuine source capture/verification finishes.
  The controller calls existing `Tracker::resume_pending`, which can issue the
  first device grant while preserving work ID/generation. It then authenticates
  the persisted accepted frame/sidecar through `bind_first_recovered_receipt` for
  the existing COMMITTED verification path. No synthetic receipt or successful
  status flag substitutes for source capture or publication.

### Source hook — installed by the Unix owner

The Unix owner added the required call in
`shared-storage/crates/noland-state-agent/src/backup.rs`, in the existing
`#[cfg(unix)] if agent.config.native_host` block after
`capture.freeze_retry_storage()?` and before `PreparedBackup { manifest, ... }`:

```rust
crate::native_capture::bind_pending_capture(agent, op_id, &mut manifest)?;
```

The implementation is in the assigned `native_capture.rs`. It hashes only actual
already-recorded metadata proofs and the exact source-captured directory/symlink
manifest entries (including modes/ownership/targets) into the prepared environment.
The first device checkpoint then independently authenticates these observations.
Without this hook, the repository-key envelope alone would not prove those native
observations; recovery therefore **rejects** pending captures containing metadata
nodes without that binding. File-only old v4 pending captures need no such proof;
old captures with directories/links are not silently upgraded or recaptured.
The bridge agent verified this call site after the Unix owner installed it; the
bridge agent did not edit `backup.rs`. Both full-scope restart fixtures compiled
and passed in the final service suite.

That validated partial-capture path used a v3 envelope with active
`quicksave-unix-capture-v4` streaming capture and an existing device checkpoint.
The source-state owner now also exposes `reattach_pending_prepared_capture`.
The bridge stages the original controller without selecting an envelope, installs
the original device lease, then calls this source-owned reader with the exact
repository cache binding. The reader, not the service, decides which independently
authenticated prepared boundary is available: a durable device start ticket
before the first checkpoint, original streaming state, or an authenticated final
prepared-proof transition before the first receipt. This does not authorize new
inventory or a replacement revision. Missing or ambiguous original evidence
blocks recovery and remains untouched. The accepted-receipt path remains distinct.

### Ordinary-operation restart

Before submitting an ordinary Unix v4 native upload (manual or autosave), the
service publishes `ordinary-retry-v1/<original-source-uuid>.json` under the held
private workspace. It syncs the new file and parent and authenticates held readback
before allowing `StartBackup`. It uses the existing device operation signer with
an ordinary-capture purpose domain and binds the exact filename UUID and directory
identity. It neither replaces an existing locator nor creates a device secret.
The immutable locator is bounded to 1 MiB, with no repository key, credentials,
session, source payload, or copied file inventory.

The locator freezes the native retry resource/pack policy, replay warning,
original scope digest and manual admission revision (if any), software installation
and root registration, provider profile and repository/provider/key binding
fingerprints, original Tracker work UUID/generation, native metadata/selection and
whole-work digests, and the original signed metadata-frame reference digest. An
accepted frame must be the signed successor of that reference. A renderer cannot
supply a locator or authorize a different capture using a source row.

The service's existing `retry` action resolves the locator by the requested exact
original UUID (or its known in-session attempt alias), queries the native DB by
that UUID only, and reopens the exact Tracker frame by ID and generation. No
`begin_upload`, matching by convenient recent work, or automatic retry at startup
is used. Recent activity remains a display projection; for each existing failed
upload row, it can indicate whether that exact ID has an authenticated locator.
Confirmation binds the original scope and frozen retry policy. Dispatch still
requires the live provider write grant and original repository/key profile,
tracking/autosave grants, held root identity, and revocable original-work lease.

The public operation status query takes only `operationId`; status, `cancel`,
and explicit `retry` require a non-nil lowercase hyphenated UUID, not an alias
spelling of a UUID. The only other retry field is the gateway's native `_scopeFingerprint`.
Neither endpoint accepts a YAML/JSON locator document, local path, root override,
provider override, or file list. An exact status query also rejects an engine
projection for a different operation. A retry confirmation shows the public
operation identifiers and replay policy, not the locator path, original private
work/frame/receipt, or registration and credential-reference fields. Locator and
Tracker work authentication errors use fixed public messages. `canRetry` is an
availability hint, not consent or proof of replayable source artifacts; dispatch
must verify the exact drained source and original work again.

The original controller is reattached via the shared pending/accepted recovery
path and `RetryOperation` keeps the original source operation, bundle, Tracker
work and revision. The new service attempt UUID is UI bookkeeping only. The
completion path authenticates the real COMMITTED manifest against the original
receipt before Tracker acknowledgement; a database terminal row or prepared
receipt alone is not success. Completed source rows are not eligible for a
transfer retry. Locators are not inferred for older history, and failure before
the source has an authenticated prepared boundary does not restart by recapture.
No locator or other artifact is swept automatically.

`ordinary_retry_restarts_by_exact_id_and_acknowledges_committed_original_work`
adds a fresh `WorkspaceService`/Tracker/StateAgent/WorkspaceStore restart fixture.
It rejects an edited policy, a hardlinked file, and a copied locator at another
UUID before service admission. Then it invokes the real service `retry` action,
including confirmation scope, original-work lookup, retry lease, completion and
Tracker finalization. The local transport verifies real exact SDK submission
replay, executes the source pending-prepared API against isolated LocalStorage,
requires a real COMMITTED marker and authenticated manifest, and decrypts the
payloads back to the original bytes after removing a completed source file. It
uses a test transport rather than native rclone or a live provider. Source-state
transition coverage and the new bridge ticket-MAC test are separate gates.

The same ordinary service fixture now exercises three additional on-disk states:

| Boundary | How the fixture reaches it | What restarts |
| --- | --- | --- |
| `ordinary_retry_restarts_before_first_checkpoint` | Rejects the first native checkpoint authorization after the real source has published its device start ticket and prepared envelope. The reopened device owner must still have no checkpoint. | Source opens the device-bound original prepared plan and reads only its original uncaptured files. |
| `ordinary_retry_restarts_after_final_cas_before_first_receipt_without_source_reads` | The real device owner durably writes the final CAS, then the fixture stops before source promotion or Tracker receipt acceptance. The authenticated `.partial` is still on disk and the Tracker frame is still metadata-only. | Source selects the staged final envelope and sealed proof; Tracker accepts the first real receipt. |
| `ordinary_retry_restarts_after_receipt_acceptance_without_reissuing_receipt` | Stops at the real publication guard after the actual immutable source receipt has been accepted and verified by Tracker, before COMMITTED. | The source reattaches its actual encrypted proof using the original signed Tracker frame and receipt/sidecar; Tracker retains the exact prior receipt and grant. |

Both late cases remove all original regular files before restart and require
zero source opens, inventory nodes, or fresh source proofs in the recovered
coordinator. All cases require the same operation/work/generation/bundle/commit,
authenticated LocalStorage COMMITTED objects and decrypted original payloads.
Before the service acknowledges the old capture, the fixture indexes a genuinely
newer file and requires it to remain dirty and absent from the committed manifest.
Endpoint assertions reject noncanonical UUIDs and private-path parameters and
check returned projections for private locator/work/receipt data. Completed
original source operations cannot be scheduled for transfer again through `retry`.

#### Completion-only after a drained `COMPLETED` source

The existing signed-batch completed-child API authenticates the original frozen
selection, accepted Tracker frame/receipt, native source proof, and a committed
manifest. It may use a local manifest cache and did not require a live published
catalog. The ordinary-specific bridge now uses a strict path with those same
reauthentication and reattachment primitives: require a read-only original
provider session, a drained durable `COMPLETED` backup, an authenticated
**published** catalog containing the exact app/bundle/commit, and live exact
COMMITTED marker/manifest authentication. A derived catalog view does not count.
Only the existing accepted receipt can enter this branch. It never calls
`StartBackup`, installs replay authority, takes a repository write claim,
uploads data, or issues a replacement capture grant or work revision.

The Unix service worker binds consent to completion-only so it cannot
fall back to transfer, then verifies the original signed locator, accepted frame
lineage, exact provider/repository/key and current tracking/autosave/write
authority. It downgrades the bridge-facing session to read-only. Tracker receives
the existing accepted receipt and authenticates COMMITTED again via the existing
cached source-proof callback before acknowledging the historical generation.
Recording that baseline does not replace the current index or mark newer dirty
work as saved. Live source files are not used to prove the historical content.

`ordinary_completed_before_tracker_ack_recovers_without_provider_writes` runs the
real source `run_backup` on instrumented LocalStorage up to actual durable
`COMPLETED`, then replaces service, Tracker and source owners without first
acknowledging Tracker. It exercises the public retry route, the strict published
catalog/COMMITTED reader, actual source proof and accepted receipt reattachment,
and checks zero transfer retry/`StartBackup` calls, uploads or deletes; newer
files remain dirty and the exact original grant is retained. As with the other
ordinary integration cases, the service test adapter substitutes LocalStorage
for rclone. This is not a live provider test.

Status and confirmation only project local metadata: an exact native monitoring
row, one locator (at most 1 MiB), and the pending-frame reference in the bounded
workspace snapshot (at most 32 MiB). Native recent history is capped at 50
rows on Unix and Windows. It may repeat local snapshot reads for matching rows,
but does not open Tracker frames, read source files, or contact a provider on
polls. The Linux fixture observed zero provider reads, stats, listings, or
downloads through status and confirmation. Live COMMITTED/catalog reads begin
only after the explicit completion-only action.

The shared wiring was applied after the Windows slot was released; the staging
patch was removed. The fixture first failed because its test sink required a
volatile retry progress row that had been retired at terminal recovery. When an
independent real COMMITTED witness is already installed, that sink now uses the
durable terminal row only for diagnostics. Receipt and publication proof checks
were not changed. The focused fixture and the full suite passed after this fix.

Serial Linux validation used the cached toolchain and the exact Linux environment
prefix documented below (no `TMPDIR` override), with a 180-second timeout per
invocation. Append the following arguments to that prefix:

| Cargo arguments | Result |
| --- | --- |
| `test --offline --locked --jobs 1 -p quicksave-service --lib ordinary_retry -- --test-threads=1` | 4 passed (transfer-retry cases; the new fixture has a different name) |
| `test --offline --locked --jobs 1 -p quicksave-service --lib capture_integration_tests -- --test-threads=1` | Initial: 17 passed, new fixture failed; rerun: 18 passed |
| `test --offline --locked --jobs 1 -p quicksave-service --lib ordinary_completed_before_tracker_ack_recovers_without_provider_writes -- --test-threads=1` | Reproduced the test-sink failure, then passed after the fix and again with the no-provider-reads polling assertions |
| `test --offline --locked --jobs 1 -p quicksave-noland --lib batch_control -- --test-threads=1` | 12 passed |
| `test --offline --locked --jobs 1 -p quicksave-noland --lib retry_control -- --test-threads=1` | 11 passed |

The [Windows service crosscheck](RETRY-STORAGE-WINDOWS-SERVICE.md) ran first. No
Cargo command ran concurrently or timed out. No Windows runtime, production
provider, network installation, or Docker was used.

#### Latest coordinated validation after the Unix append/release changes

Working directory: `/home/macm/Documents/QuickSave`. All commands used the same
absolute `/usr/bin/env … /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo`
prefix defined in the next section, with no `TMPDIR` override. Each was bounded
to 180 seconds, offline, locked, one Cargo job, debug info and incremental
compilation disabled, and one test thread.

| Arguments | Final result | Build / test |
| --- | --- | --- |
| `test --offline --locked -p quicksave-service --lib native::capture_integration_tests --jobs 1 -- --test-threads=1` | 17 passed, including pre-checkpoint, streaming, final pre-first-receipt, and already-accepted receipt | 35.47s / 75.20s |
| `test --offline --locked -p quicksave-noland --lib retry_control --jobs 1 -- --test-threads=1` | 11 passed | 0.18s / 1.33s |
| `test --offline --locked -p quicksave-noland --lib batch_control --jobs 1 -- --test-threads=1` | 12 passed | 0.17s / 5.12s |
| `test --offline --locked --manifest-path shared-storage/Cargo.toml -p noland-storage --lib retry_storage --jobs 1 -- --test-threads=1` | 19 passed | 0.20s / 0.13s |
| `test --offline --locked -p quicksave-noland --lib native::tests::real_source_full_subset_additive_history_and_files_only_roundtrip --jobs 1 -- --test-threads=1 --exact` | 1 passed after the bridge fix | 13.63s / 3.51s |
| `test --offline --locked -p quicksave-noland --lib native::tests::post_capture_publication_guard_blocks_revoked_authority_and_rechecks_catalog --jobs 1 -- --test-threads=1 --exact` | 1 passed | 0.19s / 1.80s |

The initial service, retry-control and batch-control runs also passed 17/11/12
before the focused round-trip exposed a Unix regression. Under the host's `0002`
umask, legacy preparation could create `packs/resume` group-writable, and the
new reader correctly refused it as not owner-controlled. The Unix `NativeEngine`
now creates a fresh `packs/resume` through a held `SafeRoot` before either writer
runs. It does not chmod existing directories or relax the source check. An existing
unsafe directory still fails closed; repair/migration is not part of this change.
The bridge and service counts above are from reruns after the fix. The core did
not depend on the bridge change and was run once. The source owner separately
reported 36 `retry_unix`, 3 `native_boundaries`, and 49 legacy passes; those are
not counted in this run. No invocation timed out. Dependency warnings remain.

Validation used isolated LocalStorage/MemoryVault, not production rclone, live
providers, Docker or network. The two rclone-gated bridge tests were not run.
Physical crash/power-loss durability, macOS/Windows runtime, and live provider
acceptance remain unverified. No test outputs were removed: root free space
was 4,687,609,856 bytes before the run and 4,429,475,840 bytes afterward.

#### Earlier coordinated offline validation of the expanded boundary matrix

Working directory `/home/macm/Documents/QuickSave`. These invocations ran
serially with the absolute toolchain and shared target, each bounded to 180 seconds.
For the initial run, append the arguments from the table to this exact prefix:

```sh
/usr/bin/env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo
```

For the two reruns, insert `TMPDIR=/dev/shm` immediately after `/usr/bin/env`.

| Arguments, in execution order | Result | Build / test |
| --- | --- | --- |
| `test --offline --locked -p quicksave-service --lib ordinary_retry --jobs 1 -- --test-threads=1` | 3 passed; streaming stopped before the checkpoint on `/tmp` disk headroom (exit 101) | 46.10s / 11.51s |
| `test --offline --locked -p quicksave-service --lib ordinary_retry --jobs 1 -- --test-threads=1` | 4 passed with isolated fixtures in tmpfs | 0.19s / 8.03s |
| `test --offline --locked -p quicksave-service --lib native::capture_integration_tests --jobs 1 -- --test-threads=1` | 17 passed, including the same four cases, using the same executable | 0.21s / 35.81s |

The initial streaming run had 80,252,928 bytes available at its snapshot check;
it required 20,025,908 bytes plus the unchanged 67,108,864-byte safety margin.
Redirecting only the test temp directory resolved it without code changes,
bypassing checks or reducing fixture size. Both success runs exercised real
native source recovery, device checkpoint/receipt authentication and decrypted
LocalStorage payload verification, not physical crash durability. No Cargo
invocation timed out. No real provider, Docker or network was used.

Available root space was 293,277,696 bytes before the build and 90,537,984 bytes
at the post-build inspection. The only explicit deletion was the test executable
created by this run, absent in the pre-build listing:
`target/diagnostics-ui-validation/debug/build/quicksave-service/1bc88fbea42f0af5/out/quicksave_service-1bc88fbea42f0af5`.
It was verified as a single-link regular file: 111,851,672 logical bytes,
110,841,856 allocated bytes, device 64512, inode 6432516, and mtime
1796671263216275899 ns. Root free space had independently risen to 4,667,064,320
bytes just before that deletion, and was 4,777,906,176 bytes afterward. No other
executable, dependency or fixture was explicitly deleted. The tmpfs free space
was unchanged at 16,482,697,216 bytes, with no capture fixture directories left.

#### Earlier coordinated offline validation of ordinary streaming restart

Working directory: `/home/macm/Documents/QuickSave`. Cargo invocations ran
serially, bounded to 180 seconds, with this exact prefix:

```sh
/usr/bin/env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 /home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin/cargo
```

Append the following exact arguments to that prefix. Build/test times are from
Cargo output. The focused ordinary test is included in the capture suite.

| Arguments | Result | Build / test |
| --- | --- | --- |
| `test --offline --locked -p quicksave-service --lib native::capture_integration_tests --jobs 1 -- --test-threads=1` | Initial: 14 passed | 57.71s / 59.00s |
| `test --offline --locked -p quicksave-service --lib native::capture_integration_tests --jobs 1 -- --test-threads=1` | Final after removing an unused import and adding scope rejection checks: 14 passed | 21.42s / 50.73s |
| `test --offline --locked -p quicksave-service --lib ordinary_retry --jobs 1 -- --test-threads=1` | 1 passed | 0.17s / 4.11s |
| `test --offline --locked -p quicksave-noland --lib retry_control --jobs 1 -- --test-threads=1` | 11 passed, including prepared-ticket MAC reopen and owner substitution checks | 28.75s / 1.21s |
| `test --offline --locked -p quicksave-noland --lib operation_control::diagnostic_tests --jobs 1 -- --test-threads=1` | 8 passed; repeated after the batch check to capture a separate summary | 0.14s / 0.01s (final run) |
| `test --offline --locked -p quicksave-noland --lib batch_control --jobs 1 -- --test-threads=1` | 12 passed | 0.14s / 4.04s |

The ordinary fixture also rejects a widened ancestor root, a changed provider
prefix, and a substituted repository-key binding. Fresh production scheduling
order was verified by code inspection: the awaited `Store::write` must pass its
held create-new sync and authenticated readback, then the original work and guard
are revalidated, before `upload_captured_guarded` can reach `StartBackup`.
Binding the retry lease earlier does not schedule a worker. The restart path
checks the same captured selection/Work digest, frame, native roots, and provider
access before scheduling `RetryOperation` for the exact source UUID.

No Cargo invocation failed or timed out. Existing dependency warnings remain.
No Docker, network, real provider credentials, live app state or upstream tree
changes were involved. This fixture does not exercise production rclone/native
provider execution, physical crash durability, or macOS/Windows runtime. The
ordinary fixture in this run covered restart from a real streaming checkpoint;
pre-checkpoint and final pre-receipt transitions ran separately under the
source-state owner and are not counted above. This run also predates the local
ordinary accepted-receipt dispatch case described above; the suite separately
covered accepted source receipt recovery, authentic COMMITTED verification, and
signed-batch proof checks.

To keep disk available for serial linking, only this pass's own executable files
were removed, after checking their regular type, single link, device, inode, size,
and modification timestamp. Under `target/diagnostics-ui-validation`:

| Path relative to target | Logical / allocated bytes | Device / inode |
| --- | --- | --- |
| `debug/build/quicksave-service/1bc88fbea42f0af5/out/quicksave_service-1bc88fbea42f0af5` (initial) | 111,445,688 / 110,440,448 | 64512 / 6432550 |
| Same service path (final) | 111,458,968 / 110,452,736 | 64512 / 6432553 |
| `debug/build/quicksave-noland/0982a91e0556d472/out/quicksave_noland-0982a91e0556d472` | 76,115,600 / 75,419,648 | 64512 / 6432570 |

Available space was 304,074,752 bytes at the start and 145,989,632 bytes after
cleanup. Cached dependencies, directories, and other agents' artifacts were not
removed.

### New synthetic coverage (compiled and passed)

- `native/pending_restart_tests.rs`: real WorkspaceStore/MemoryVault approval and
  LocalStorage pipeline; a wrapper delegates every persistence operation to the
  production device CAS then fails at an actual durable completed/partial-file
  checkpoint. All old audit/source/device owners are drained/dropped; new Tracker,
  WorkspaceStore and StateAgent instances reopen the original state. Completed
  source files are deleted; a 9 MiB file exercises old partial-prefix replay and a
  remaining suffix. Assertions require original IDs/bundle/revision, zero capture
  coordinator metadata opens, first real receipt acceptance and actual COMMITTED
  payload verification. A genuine device-MAC signed plan/capture binding is used.
- These are component/service-approval integration tests, **not** execution of
  `WorkingNativeBatchBackend`/`NativeEngine` over an SDK, and they intentionally
  do not claim Tracker final acknowledgement without a commit witness.
- `retry_control_tests.rs`: approved reader ceilings accept the initial smaller
  count but reject changed retry headers and changed resource policy.
- Early-v4 policy tests validate actual service approval and production checkpoint
  reopen under the original single-reader/32 MiB policy. Changing the header,
  replacement lease or reopened policy to today's target is rejected; original
  scope serialization and key binding remain unchanged.
- No Docker, network, OS vault or live state was used. The eleven owned Rust files
  were formatted with the absolute local Rustfmt tool; Cargo compilation and
  test results are recorded below. The restart fixture uses actual native
  `StateAgent::recover()` after reboot: direct `run_backup` does not have the RPC
  worker that normally records terminal failure. Native recovery preserves the
  original operation as `INTERRUPTED` without procfs discovery or restore replay.

## Persistent layout and authentication

Under the held native `shared-storage` directory:

```text
retry-authority-v1/<original-operation-uuid>/
  .cas.lock                  # nonblocking exclusive operation flock
  data/                      # source owns journal, payloads, cache and its lock
  receipts/
    anchor                   # AEAD generation + exact checkpoint digest
    header                   # complete frozen source Header, AEAD protected
    checkpoint.0 OR .1       # current opaque checkpoint, AEAD protected
    anchor.next              # only present during CAS / retained on failure
```

Key derivation calls `operation_mac_existing` with separate purpose domains:

- `QuickSave/native-retry-journal-key/v1`
- `QuickSave/native-retry-checkpoint-key/v1`
- `QuickSave/native-retry-anchor-key/v1`
- `QuickSave/native-retry-prepared-boundary-key/v1` (bounded start-ticket MAC;
  separate from checkpoint encryption and no per-ticket vault I/O)

All cover the operation, original selection/revision binding and native identities
of the operation/data/receipt directories and operation lock. The core additionally
applies `JournalKey::from_native_secret`. Device-derived secrets are held in
zero-on-drop `MasterKey` containers used as secret buffers; these are **not** the
repository master key. No plaintext device secret is written to settings or disk.
Only installation/reopen uses the existing-only signer; chunk/frame methods do
not query the workspace or vault.

The complete first header is accepted only from the trusted in-process source
capture producer, under the approved lease and exact provider/repository/key,
operation/revision, codec and resource policy. It is authenticated and pinned
before capture; subsequent headers must match **all** fields, including original
scope/ranges, native-authority digest and parent digests. The opaque header
scope/range digests are not independently recomputed from source jobs in this
bridge; producing those remains the Unix capture adapter's responsibility.

## Checkpoint CAS and crash behavior

The initial authenticated anchor is generation zero with no checkpoint. Missing
anchor/lock/directories on an existing owner is corruption, not permission to
initialize another owner. Plaintext checkpoint length is capped at **16 MiB**;
ciphertext/header/anchor lengths are bounded before allocating read buffers.

Each CAS, serialized by an in-process mutex and held exclusive operation lock:

1. Revalidate the retained lease, held native identities/stamps and expected
   previous plaintext digest. A stale writer is rejected before mutation.
2. Mark the owner poisoned until the entire sequence succeeds.
3. Create the alternate checkpoint slot exclusively, encrypt under the
   device-derived checkpoint key with generation/binding AAD, sync file and
   directory, and verify ciphertext readback with a bounded 64 KiB buffer.
4. Create and sync `anchor.next`, authenticate its generation/checkpoint digest,
   then atomically replace `anchor` via `renameat` on a held no-follow directory.
   Validate the new held identity/readback and sync the directory.
5. Retire only the exact previous owned checkpoint slot, close its handle and
   sync its directory. Only then acknowledge success and allow another CAS.

A crash between the anchor commit and previous-slot retirement leaves both
slots: reopen deliberately blocks instead of guessing or sweeping. Partial
creation, extra files, missing objects, changed links/identities/stamps, unknown
headers and ambiguous sync failures similarly require explicit native recovery.
There is no salvage/truncate/reset API here. Checkpoint CAS failure cannot be
converted into an acknowledged source journal transition.

The allocation reservation includes **both maximum-size checkpoint slots**, both
anchors, header, lock and owner-directory overhead. Observed allocation uses
`st_blocks * 512`, including staging and still-held unlinked files after errors.
The source adapter separately charges `data/` and its lock/artifact inventory.
The shared parent directory is conservatively charged to each owner. Larger
filesystem allocation is observed and must remain charged by the source ledger;
there is no success-on-ENOSPC fallback or history accumulation.

### Rollback boundary

Restoring an older journal or checkpoint while keeping the current native anchor
fails. Reopening authenticates the current checkpoint against the independently
persisted anchor, not against a tail discovered in the journal. Old checkpoint
slots are not retained after a successful CAS.

A privileged attacker/full-filesystem snapshot that rolls back **the complete
operation directory, anchor, checkpoints and native inode identities together**
is not detected by this filesystem-local design. No OS keychain counter, TPM,
remote witness or new credential boundary has been added. If the required threat
model includes whole-authority-store rollback, a separately trusted durable
monotonic anchor is still a blocker and requires coordinated state/platform work.
Do not describe this implementation as hardware anti-rollback protection.

## Synthetic fixtures and validation

Added bridge fixtures (filter `retry_authority_`):

- device-authenticated CAS, stale-writer refusal, durable reopen without any
  journal, ciphertext privacy and no per-frame vault access;
- old checkpoint replay, missing current anchor and missing existing device key;
- wrong operation/revision/scope/root-authority/provider/repository/key/parent/
  codec/policy bindings, lease revocation and nonblocking concurrent-owner denial;
- injected failure after durable checkpoint creation, retained staging allocation,
  poisoned ownership and blocked restart;
- hardlink, oversize file, symlink/root-replacement rejection;
- actual `NativeEngine` + injected `MemoryVault` workspace composition, missing
  consent refusal, owner installation/reopen, changed selection rejection and
  drained shutdown release.

These use isolated temporary directories, the real workspace signer against
`MemoryVault`, real native descriptors and filesystem barriers. The lease is
explicitly synthetic. The engine fixture exercises composition/registration and
persistence, **not** `StartBackup`, service consent UI, source-to-COMMITTED replay,
provider execution, or physical power-loss behavior. No real vault/network/provider
or live No Land state is used.

Additional service fixtures (executed successfully):

- `actual_retry_authority_hot_lease_binds_original_scope_without_vault_reads`:
  actual original Tracker work/service lease, binding substitution refusal,
  no hot-path vault reads, mutation-epoch race refusal and revocation without
  deleting native files;
- `actual_retry_authority_capture_commit_and_download`: actual production approval
  and device persistence, source backup through COMMITTED/receipt verification,
  nonempty authoritative checkpoint, and decrypted LocalStorage payload equality;
- `native_retry_policy_is_signed_and_legacy_absence_preserves_serialization`:
  new signed policy, unsupported limits rejection and legacy serialization;
- bridge engine fixture additionally holds a real operation-manager worker while
  cancelling and proves owner release is refused until it drains.

The existing service capture integration fixture now installs the production
service lease and checkpoint adapter for fresh v4 captures. Its provider is real
isolated LocalStorage, not a live cloud account; binding digests match that actual
provider. All ten capture integration tests passed, including their existing
optimization/integrity assertions; none were weakened.

The first broader bridge native run exposed six fixture failures: direct source
fixtures lacked the now-required native retry authority (including a publication
callback assertion that was never reached). One focused test-only fix installs
the production device persistence with explicit synthetic approval bound to the
actual operation, registered roots/selection, and LocalStorage identity. No
production fallback or checkpoint stub was introduced. The rerun passed all 57
non-ignored native tests.

Validation also includes Rustfmt parsing and scoped `git diff --check`.

Commands used (bounded to 10 seconds):

```sh
target/host-validation-tools/rust/bin/rustfmt --edition 2021 --config skip_children=true crates/quicksave-service/src/retry_authority.rs crates/quicksave-noland/src/retry_control.rs crates/quicksave-noland/src/retry_control_tests.rs
target/host-validation-tools/rust/bin/rustfmt --edition 2021 --config skip_children=true --emit stdout crates/quicksave-service/src/lib.rs crates/quicksave-service/src/interfaces.rs crates/quicksave-service/src/native.rs crates/quicksave-service/src/batch.rs crates/quicksave-service/src/batch_tests.rs crates/quicksave-service/src/native_plans.rs crates/quicksave-service/src/provider_control.rs crates/quicksave-service/src/native/capture_integration_tests.rs crates/quicksave-noland/src/native.rs crates/quicksave-noland/src/batch_control.rs > /dev/null
git --no-pager diff --check -- crates/quicksave-noland/Cargo.toml crates/quicksave-noland/src/native.rs crates/quicksave-noland/src/batch_control.rs crates/quicksave-noland/src/lib.rs crates/quicksave-noland/src/retry_control.rs crates/quicksave-noland/src/retry_control_tests.rs crates/quicksave-service docs/RETRY-STORAGE-AUTHORITY.md
```

The earlier authority-only work did not edit Windows, `operation_control.rs`,
state-agent, storage, upstream or `quicksave-state` files. The later assigned
restart work edits only `native_capture.rs` and `native_capture_resume.rs` in
state-agent; the separate Unix owner installed the `backup.rs` hook. The only manifest change is the
authorized Unix `noland-cas` dependency. No Docker, servers, remote actions,
real vault access or live-state validation was performed.

### Earlier coordinated offline validation (signed-batch streaming restart)

Working directory: `/home/macm/Documents/QuickSave`. Every invocation was bounded
to **180 seconds**, serial (no concurrent Cargo), offline/locked, one job, debug
info disabled, incremental disabled, and reused the same target. Exact prefix:

```sh
env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
```

Append these exact commands to that prefix (in execution order):

| Command | Result | Build / test duration |
| --- | --- | --- |
| `cargo test --offline --locked -p quicksave-service --lib native::capture_integration_tests --jobs 1 -- --test-threads=1` | Initial restart run: 12 passed | 43.72s / 45.90s |
| `cargo test --offline --locked -p quicksave-service --lib diagnostic_tests --jobs 1 -- --test-threads=1` | 18 enrollment diagnostics passed; this was not the requested bridge diagnostic filter | 0.19s / 0.16s |
| `cargo test --offline --locked -p quicksave-noland --lib retry_control --jobs 1 -- --test-threads=1` | 8 passed, including original 32 MiB checkpoint reopen | 34.40s / 0.97s |
| `cargo test --offline --locked -p quicksave-noland --lib operation_control::diagnostic_tests --jobs 1 -- --test-threads=1` | Requested diagnostics: 8 passed | 0.20s / 0.01s |
| `cargo test --offline --locked -p noland-storage --lib retry_storage --jobs 1 -- --test-threads=1` | Cargo refused: dependency with dev-dependencies is not a member of the application workspace; no tests ran | N/A |
| `cargo test --offline --locked --manifest-path shared-storage/Cargo.toml -p noland-storage --lib retry_storage --jobs 1 -- --test-threads=1` | Correct workspace: 19 passed | 21.94s / 0.13s |
| `cargo test --offline --locked -p quicksave-noland --lib native:: --jobs 1 -- --test-threads=1` | 59 passed, 2 existing rclone-dependent tests ignored | 0.16s / 24.00s |
| `cargo test --offline --locked -p quicksave-service --lib native::capture_integration_tests --jobs 1 -- --test-threads=1` | Final code after compatibility fix: 13 passed | 35.97s / 56.44s |
| `cargo test --offline --locked -p quicksave-service --lib native_retry_policy_is_signed_and_legacy_absence_preserves_serialization --jobs 1 -- --test-threads=1` | 1 passed | 0.23s / 0.17s |

No compilation errors or failing assertions in these runs; no command timed out.
Existing deprecation/unused-code/workspace warnings remain. The source core's
separate-workspace invocation failure was corrected with `--manifest-path`, not
by changing manifests, dependencies or tests. No edits to `operation_control.rs`,
Windows or storage sources were made by this agent.

#### Bounded disk cleanup

Start available: **218,628,096 bytes**. Only completed test executables proven to
have been created by these runs were removed, after checking regular type,
link count 1, device/inode, byte size and modification timestamp:

| Exact target-relative path | Logical / allocated bytes | Available before → after removal |
| --- | --- | --- |
| `debug/build/quicksave-service/a00ce9a4dc3b1737/out/quicksave_service-a00ce9a4dc3b1737` | 110,012,312 / 109,015,040 | 107,610,112 → 216,625,152 |
| `debug/build/quicksave-noland/f8199ace4da401e1/out/quicksave_noland-f8199ace4da401e1` | 75,319,136 / 74,629,120 | 140,505,088 → 215,134,208 |

Target root: `target/diagnostics-ui-validation`. No dependency, older executable,
fingerprint, directory or other agent artifact was deleted. The final service
executable was recreated and retained: **110,032,320 logical / 109,035,520
allocated bytes**, inode **6431768**, device **64512**, modification time
**1796664599051397226 ns**, at the same service path above. Final available-space
reading: **106,004,480 bytes (~101.1 MiB)**. This executable is a precise candidate
for later parent-authorized cleanup; it has not been removed.

#### Remaining boundaries at the time of this validation

- This run predates the ordinary-operation locator and the new independently
  authenticated pre-checkpoint and post-streaming/pre-first-receipt boundaries.
  See the current restart section above. Older metadata captures without their
  required producer provenance are not upgraded or recaptured.
- These component/service fixtures do not exercise a complete signed batch SDK
  run, Tracker final acknowledgement, physical process-kill crash matrix, live
  provider or Windows/macOS acceptance.
- The two earlier service enrollment failures below were not rerun in this pass;
  all suites requested for this pass completed successfully with the corrected
  storage-workspace invocation.

### Earlier coordinated offline run (before pre-receipt restart)

Working directory: `/home/macm/Documents/QuickSave`. Each Cargo invocation used
this exact environment prefix (expanded literally, not a shell variable):

```sh
env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
```

Append each command below to that prefix:

| Command | Result | Build / test duration |
| --- | --- | --- |
| `cargo test --offline --locked -p quicksave-noland --lib retry_control --jobs 1` | 6 passed | 52.26s / 0.35s |
| `cargo test --offline --locked -p quicksave-service --lib native::capture_integration_tests --jobs 1 -- --test-threads=1` | 10 passed | 62s / 40.77s |
| `cargo test --offline --locked -p quicksave-service --lib native:: --jobs 1 -- --test-threads=1` | 23 passed, 2 failed; exit 101 | 26.78s / 63.18s |
| `cargo test --offline --locked -p quicksave-noland --lib native:: --jobs 1 -- --test-threads=1` (initial) | 51 passed, 6 missing-authority fixture failures, 2 ignored; exit 101 | 12.54s / 11.70s |
| Same bridge native command after fixture fix | 57 passed, 2 ignored | 14.29s / 23.31s |
| `cargo test --offline --locked -p quicksave-service --lib native_retry_policy_is_signed_and_legacy_absence_preserves_serialization --jobs 1 -- --test-threads=1` | 1 passed | 34.97s / 0.18s |
| `cargo test --offline --locked -p quicksave-service --lib native::tests:: --jobs 1 -- --test-threads=1` | 6 passed, same 2 failures; exit 101 | 0.23s / 11.65s |

Every run was bounded to 180 seconds, except the final narrower service run
bounded to 90 seconds. No command timed out; compilation had no errors. Existing
upstream warnings remain. The two ignored bridge tests require separately
installed/verified rclone and were not enabled.

Remaining service failures (reproduced without the capture integration tests):

- `native::tests::native_enrollment_persists_real_index_and_polling_never_hashes_app_data`:
  `native.rs:2913`, the fixture's 10-second initial metadata audit wait times out.
- `native::tests::producer_platform_wire_value_enforces_data_only_container_policy`:
  `native.rs:2478`, enrollment materialization returns
  `legacy credential is deferred; explicit credential import is required`.

These directly exercise enrollment/Tracker and do not invoke the retry adapter;
no unrelated enrollment or state-store code was changed to make them pass.

Available disk (`df -B1 .`): start **282,148,864 bytes**, after focused bridge
**195,252,224**, after capture suite **88,469,504**, final validation reading
**88,199,168 bytes (~84.1 MiB)**. No build artifacts or other agents' files were
removed. The reused target is ready for parent-coordinated work, but headroom is
very low.

Limitations recorded at that earlier test run (the pre-receipt item is superseded
by the latest validated restart section above):

- Whole-authority-directory rollback is outside the local anchor threat model.
- The first complete source header's opaque scope/range/parent digests come from
  the trusted source producer; this bridge does not recompute its job layout.
- External revocation detection is bounded by audit validity, not instantaneous.
- In-session partial retry requires its retained original Tracker/source owners.
  After restart, the existing original-receipt recovery path still requires an
  accepted receipt and prepared manifest; pre-receipt restart recovery is not
  added here. Such operations retain artifacts and require explicit recovery,
  never recapture/reset. Ordinary service retry history remains in-session;
  signed batch recovery is the existing durable history path.
- Ambiguous CAS/crash staging or unknown artifacts block automatic reopen. No
  salvage, automatic sweep, migration, or recovery UI is added.
- Full service scheduling/cancellation stress, physical crash matrix, macOS/APFS
  acceptance, broader Linux native acceptance, provider permissions and throughput
  benchmarks remain outstanding. The new direct-source service fixture
  is not a complete WorkspaceService RPC/cloud-provider acceptance test.
