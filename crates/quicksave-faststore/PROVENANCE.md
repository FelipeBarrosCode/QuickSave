# QuickSave FastStore staging port

Derived from the local No Land checkout at `d333875a4d4eeaefcd00c067e411ec5e21e44a11`, not the older QuickSave snapshot. Paths below are relative to No Land's `src-tauri/src/services/`. New code is GPL-3.0-only pending owner/license review.

- `quicksave_account.rs` → `src/protocol/`, `src/native/`, `src/lib.rs`: staging endpoints, browser PKCE, callback, token validation, device registration, account binding, serialized session, vault rotation, bounded HTTP and synthetic tests.
- `shared_storage/faststore.rs` → `src/lib.rs`, `src/protocol/`: historical pilot identity and lease checks, superseded by the managed contract below. Rental/agent renewal and profile/key persistence are outside this native API.
- `secure_store.rs` → `src/native/vault.rs`: OS keyring, per-entry storage and read-back verification. No Land's shared document, cache and legacy import are deliberately excluded. QuickSave uses `quicksave.faststore.staging` only, with the native backends used by `quicksave-state` (including Secret Service on Linux). The refresh item includes the non-secret binding for exact comparison on restart. The installation ID survives sign-out.

## Integration constraints

- Only debug-assertion builds with `staging` on macOS, Windows or Linux enable I/O. `available()` is a build check, not a readiness check. `Binding` is camelCase on the wire; `accountId` is the FastStore user ID. Validate it after loading. The R2 tenant is part of `endpoint`, checked exactly against the protected binding and each grant.
- The synchronous API runs each operation on its own thread with a private current-thread Tokio runtime. Call from a blocking worker to avoid stalling the UI/executor. The native opener must return promptly, not depend on the blocked thread, log the URL or reenter the API.
- As in No Land, one application process owns this single sign-in. The mutex is process-local, **not** cross-process exclusion. Do not run competing clients against this vault. Refresh requires verified local deletion before one POST. A lost response or failed rotation requires a fresh sign-in. A failed vault operation is an error, not proof of sign-out. Disconnect does not revoke issued grants or the remote device.
- No OAuth secrets in public DTOs. `Grant` is native-only and zeroizes its owned fields on drop; this does not erase caller copies or library/OS buffers. Callers must request another grant before expiry. Tests use only synthetic data, in-memory duplex streams and a fake vault. No live platform, browser or service acceptance is implied.

## Managed contract adaptation

Source: local `quicksave-managed-api` working tree (base `1731edb0a6b998cc89ea1f0ec4ec908d287b1ce0`, including uncommitted SDK changes), not a runtime dependency. New adaptations GPL-3.0-only pending license review.

- `native/quicksave-client/src/grant.rs`, `grant/time.rs` → `src/lib.rs`, `src/protocol/`, `src/freshness.rs`, `src/native/http.rs`: canonical R2 target and signer validation, config sandwich, UTC parsing, sticky wall/monotonic deadlines and tests. QuickSave retains a conservative 60-second margin. Session lifetime and individual operation checks guard lending.
- `native/quicksave-client/src/vault.rs`, `vault/{macos,windows}.rs` → `Binding::master_slot`, `../quicksave-platform/src/managed_{macos,windows}.rs`: device-only local unlock and create-or-confirm, no replacement or legacy lookup. Randomized Mac staging profiles further scope the slot by their unique service name.
- `apps/api/src/auth/protocol.ts`, `apps/api/src/storage/{state,grants}.ts`, `packages/contracts/src/dtos.ts`, `packages/policy/src/grants.ts`: scoped OAuth subset, config/usage DTOs, backup operations and TTL. The reference SDK itself only supports read grants.
- No managed signer credentials are placed in rclone sessions. The native engine explicitly refuses that handoff pending a compliant in-process provider. No live interoperability or cross-platform acceptance is implied.

- `native/quicksave-envelope/src/{lib,crypto,workflow,workflow/tests}.rs` and `packages/contracts/fixtures/envelope-recovery-v2.json` → `src/native/envelope/`: v2 SDK workflow and synthetic vectors, with object-only KDF parameters, native probe access and no replacement entry point.
- `native/quicksave-client/src/{lib,transport}.rs`, `apps/api/src/storage/{envelope,envelope-proof,state}.ts`, `packages/policy/src/{grants,usage}.ts` → `src/native/{http,enrollment}.rs` and `src/protocol/`: typed absence, current target and verified usage checks, single create-only PUT and exact GET reconciliation. Backup permission is **denied** before initialization. The API exposes no fresh-provisioning receipt or atomic namespace lock: the operator must independently confirm fresh provisioning and exclusive access, in addition to the engine inventory. Never infer either from a 404.

`src/native/read_lease.rs` is QuickSave's macOS debug reader adaptation of the above grant/time and serialized account flows. Each reader renews only GET/HEAD/LIST, before dispatch, through the same checked credential route. No temporary credentials are written to disk. OAuth refresh retains the existing native vault rotation protocol. A replacement sign-in cannot revive a revoked reader.

native/execution.rs and the guarded HTTP POST path implement the supplied staging JSON contract (QuickSave original, GPL-3.0-only). Receipts use opaque string versions and Unix seconds. The server must enforce authenticated scope, generation, quota, lease ownership and atomic conditional writes. Only the macOS debug queued native worker supplies the opaque execution proof. The permit binds that proof to the enrolled key, exact profile and reader lease; enrollment and browsing alone cannot issue it.
