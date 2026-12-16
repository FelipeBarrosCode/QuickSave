# Provenance and licensing

New code in this crate is GPL-3.0-only pending owner/license review.
The source-root GPLv3 and original No Land engine manifest MIT notices are
preserved; no claim is made that the whole upstream snapshot is MIT.

Read-only source references, inspected solely for the requested interoperable
storage-provider/credential formats and import policy:

- `no_land/src-tauri/src/models/application_bundle.rs`: 14 provider identifiers
  and tagged `StorageCredential` (`type`/`value`, snake_case payload fields).
- No Land `services/shared_storage` portable JWE v1 contract: `src/connection_token.rs`.
  `src/import.rs` normalizes token fields for QuickSave provider sessions.
- `no_land/src-tauri/tauri.conf.json`: `com.noland.connect` remains excluded
  as a recovery-key export destination.
- `no_land/src-tauri/src/services/shared_storage/oauth_flow.rs` and the
  refresh section of `shared_storage_manager.rs`: concrete OneDrive fields,
  user-supplied registrations and refresh-token rotation semantics. New CAS,
  checked finalization and domain-separated native device MACs are original
  QuickSave code, not the source's stale-credential/error fallback.
- Native FastStore: No Land checkout `13a0a9178acde5901533d26f5483dc47b6091343`,
  `src-tauri/src/services/shared_storage/faststore.rs` (`connect`, `authorize`)
  and `rclone_adapter.rs` (`mint_ephemeral_session`, `map_provider`, R2 transfer
  profile test) → `src/faststore.rs`, `src/provider.rs`, `src/lib.rs` and
  `src/faststore_tests.rs`. QuickSave delegates account identity, repository
  validation and scoped grant issuance to `quicksave-faststore`. Its desktop
  vault holds the binding instead of exposing routing in workspace metadata;
  grant acquisition releases the native workspace locks and revalidates the
  authority before returning a session. The shared adapter owns multipart
  defaults; the fixture checks R2 selection and the 64 MiB per-object part
  budget, not a separate FastStore override. No rental or provisioning code is used.

Those original notices remain in their original files. No actual No Land state,
native-vault entries, provider account, bucket, credentials, remote machine,
provisioning, or lifecycle code is used by development/tests.

Production session creation calls the active audited
`shared-storage/crates/noland-rclone-adapter` path dependency, not the unmodified
`upstream/no-land` snapshot. This crate does not reimplement storage encryption
or bundle/pack formats.

The synchronous thread-local metadata frame, exact-Inner/RAII lifetime handling
and existing-key-only MAC entry points are original GPL-3.0-only additions.
They neither cache revocation results nor change grant/MAC domains or byte
canonicalization. `state_file.rs` and its owner's native stamp API were not
modified by this agent.
