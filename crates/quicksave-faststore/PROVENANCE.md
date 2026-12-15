# QuickSave FastStore staging port

Derived from the local No Land checkout at `d333875a4d4eeaefcd00c067e411ec5e21e44a11`, not the older QuickSave snapshot. Paths below are relative to No Land's `src-tauri/src/services/`. New code is GPL-3.0-only pending owner/license review.

- `quicksave_account.rs` → `src/protocol/`, `src/native/`, `src/lib.rs`: staging endpoints, browser PKCE, callback, token validation, device registration, account binding, serialized session, vault rotation, bounded HTTP and synthetic tests.
- `shared_storage/faststore.rs` → `src/lib.rs`, `src/protocol/`: repository and profile identity, credential wire format, intent, clock and lease checks, and repository tests. Rental/agent renewal and profile/key persistence are outside this native API.
- `secure_store.rs` → `src/native/vault.rs`: OS keyring, per-entry storage and read-back verification. No Land's shared document, cache and legacy import are deliberately excluded. QuickSave uses `quicksave.faststore.staging` only, with the native backends used by `quicksave-state` (including Secret Service on Linux). The refresh item includes the non-secret binding for exact comparison on restart. The installation ID survives sign-out.

## Integration constraints

- Only debug-assertion builds with `staging` on macOS, Windows or Linux enable I/O. `available()` is a build check, not a readiness check. `Binding` is camelCase on the wire; `accountId` is the FastStore user ID. Validate it after loading. The R2 tenant is part of `endpoint`, checked exactly against the protected binding and each grant.
- The synchronous API runs each operation on its own thread with a private current-thread Tokio runtime. Call from a blocking worker to avoid stalling the UI/executor. The native opener must return promptly, not depend on the blocked thread, log the URL or reenter the API.
- As in No Land, one application process owns this single sign-in. The mutex is process-local, **not** cross-process exclusion. Do not run competing clients against this vault. Refresh requires verified local deletion before one POST. A lost response or failed rotation requires a fresh sign-in. A failed vault operation is an error, not proof of sign-out. Disconnect does not revoke issued grants or the remote device.
- No OAuth secrets in public DTOs. `Grant` is native-only and zeroizes its owned fields on drop; this does not erase caller copies or library/OS buffers. Callers must request another grant before expiry. Tests use only synthetic data, in-memory duplex streams and a fake vault. No live platform, browser or service acceptance is implied.
