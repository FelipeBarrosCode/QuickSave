# QuickSave and No Land: provider connections

Comparison source: local No Land commit `b08eeba911591aa07c43853d7d4c74c2afd99e4b`, especially `src/features/shared-storage/SharedStorageSettingsV2.tsx`, `src-tauri/src/commands/shared_storage.rs`, `src-tauri/src/services/shared_storage/{object_storage,provider_profiles,oauth_flow}.rs`, and `state-agent/crates/noland-rclone-adapter/src/providers.rs`. For destination setup, the live No Land checkout at `6054cdf4d6223488f19a9a07ad10557b0b102b9f` supplies the directory layout in `state-agent/crates/noland-storage/src/rclone.rs::ensure_root`. The immutable No Land reference is unchanged. QuickSave uses the separately audited `shared-storage/` library fork, not No Land's remote provider preparation script.

| Provider | QuickSave native connection contract |
| --- | --- |
| Amazon S3 | Access key and secret, exact bucket name, optional prefix and session token. Region defaults to `us-east-1` for access. Missing-bucket creation requires an explicit region, and `us-east-1` buckets must be created with AWS first because S3 creation there can reset the ACL of an existing bucket. |
| Backblaze B2 | Application Key ID and Application Key, exact bucket name, optional prefix. Uses the B2 backend, not an S3 fallback. The form checks the bucket name as entered. |
| Cloudflare R2 | S3 keys, 32-digit hex Cloudflare account ID, exact bucket name, optional prefix and session token. Uses the standard account endpoint with region `auto`. Jurisdiction-specific endpoints are not exposed here. |
| Wasabi | S3 keys and exact bucket name; optional prefix and region. Uses No Land's default or regional Wasabi endpoint unless an explicit HTTPS endpoint is configured. |
| DigitalOcean Spaces | S3 keys, region, exact space name, optional prefix. Resolves the region's HTTPS Spaces endpoint. |
| Generic S3 | S3 keys, HTTPS endpoint and exact bucket name; optional prefix, region, path-style setting, and session token. |
| Google Cloud Storage | Service account JSON and exact bucket name, optional prefix. The Google Cloud project number is optional for access and required for creating a missing bucket. |
| Azure Blob | Storage account name and key, exact container name, optional prefix. |
| SFTP | Host, username/password and pinned public host key(s); optional port and exact remote path. The adapter also accepts private-key credentials through its native schema, but the desktop connect form is password-based. A fingerprint alone is not a public host key. |
| WebDAV | HTTPS URL and username/password, optional prefix and vendor. It defaults to generic WebDAV; choosing Nextcloud enables its transfer settings. |
| Google Drive | Registered Desktop OAuth client and durable token. Defaults to the `QuickSave` folder. |
| OneDrive | Registered public OAuth client and durable token. A bounded, read-only Graph `/me/drives` listing binds one concrete drive ID/type. Zero/multiple drives fail explicitly; no alternative drive or multi-drive chooser. |
| Dropbox | Registered public PKCE client and durable token, optional folder relative to the registered application's accessible root. |
| Box | Registered confidential client ID and secret, durable token, optional folder. |

## FastStore managed staging (native authorization and macOS transfers)

Debug `faststore-staging` uses browser PKCE with `account:read account:write storage:read storage:write encryption:manage offline_access`. The managed deployment needs the native client registration and managed storage routes (`STAGING_IDENTITY_ONLY=false`). The old pilot route, prefix and grants are not accepted. Existing pilot connections need explicit disconnect and sign-in; there is no automatic migration.

Sign-in pins a dedicated R2 bucket and starts read-only. It never creates a key or infers empty storage. Access requires an already-enrolled local key for this issuer/account/bucket ID/generation on macOS or Windows. Linux and isolated staging have no fallback. Import consent and authenticated nonempty repository evidence are still required to bind an imported key, which must also match enrollment. On macOS debug staging, native `managed_key_setup` supports first enrollment with explicit fresh-empty attestation, observed zero usage, empty inventory and offline QS2 code confirmation, or recovery with the saved code. Neither enables uploads. After an uncertain creation, keep the code and use recovery; do not repeat creation.

The server's managed native registration must contain its full `NATIVE_SCOPES` array; PKCE requests use the six scopes above. Both sign-in and refresh require that exact set. Older five-scope tokens require a new sign-in. The client verifies `/storage/config` around each `/storage/credentials` POST. `intent: read` requires `storage:read` and requests exactly `get`, `head`, `list`. No recovery or cleanup grant is requested.

On macOS the staging reader uses system libcurl (8.7+ with TLS and AWS SigV4), region `auto`, the exact path-style bucket and all three temporary credential values in process. No rclone, redirects, ambient credentials, automatic grant retries or provider writes. The reader supports repository health, authenticated catalog and file browsing, create-only restore preview and encrypted pack download. Buffered reads are capped at 128 MiB. Streaming restores accept up to No Land's 1 GiB pack ceiling; without `rangeGet` the planner uses whole streams and direct range requests fail. The reader rejects incomplete or oversized inventories (128 pages of at most 1,000 entries, 2 MiB per page). Missing catalog evidence is not a verified key.

Each macOS staging reader serializes renewal when at most 45 usable seconds remain (after the 60-second grant margin). Renewal rechecks the protected workspace, enrolled key, OAuth session and server config. The request retains its own grant through completion. No expired grant, failed renewal or 401/403 is retried. One stream must finish within its grant; there is no mid-stream credential substitution. Managed range planning uses a fixed round-trip cost and reader-local concurrency, not an external speed test or shared provider history.

On macOS debug builds, `QUICKSAVE_DEV_MAC_FASTSTORE_STAGING=1` selects a fresh staging profile; `persistent` reuses a separate staging workspace and vault namespace. Explicit single-app backup and approved create-only restore use the No Land queue only with `conditionalWrites=true`. Backup also needs verified matching imported key evidence, separate write consent, upload entitlement and current observed quota. No managed batch, automatic backup, retry or deletion.

Bearer-authenticated POST `/api/v1/storage/execution` must acquire, check, renew and release D1 claims (opaque version, Unix-second expiry); no R2 claim objects or mixed writers. POST `/api/v1/storage/publication` must atomically fence generation, ownership, expiry, quota and immutable creation, with strong ETag comparison for existing `catalog/LATEST` from the same signed GET. The decoded publication limit is 8 MiB per object. No fallback or live acceptance claim.

## Importing No Land connections

Encrypted connection tokens are the only way to import keys. QuickSave does not scan for No Land, open its state or vault, or accept raw key files. Existing legacy profiles remain usable but cannot supply a new FastStore binding.

Use **Settings → Cloud Storage → Copy token** in No Land or **Connect providers → Copy token** in QuickSave. Choose a new passphrase and approve the native prompt. In QuickSave choose **Connect providers → Import token** and
enter the passphrase separately. Anyone with both can recover account credentials
and backup keys. The provider's own permission limits still apply.
The token is reusable. Rotated or expired provider credentials may need sign-in again.

`crates/quicksave-state/src/connection_token.rs` is the identical v1 wire contract
from No Land `src-tauri/src/services/shared_storage/connection_token.rs`, developed
in tandem. It uses compact JWE (`PBES2-HS512+A256KW`, `A256GCM`), at most 256
profiles and a 192 KiB token. It carries only standalone storage profiles and
their effective keys. Both apps exclude FastStore. Neither app exports local vault
anchors, unrelated accounts, pending OAuth sessions or device permissions.
Imported profile identities survive re-export. FastStore requires separate sign-in.
A FastStore-only account cannot transfer its key with v1: a standalone profile must carry that same key.

Native token import authorizes read/write access for new profiles. Use **Check connection** before uploading or restoring. Existing read-only profiles still need **Enable uploads**. Previously verified profiles marked `verifyOnUse` appear as connected on restart; an explicit check or actual use can report a new failure. Newly imported, unverified profiles do not count as connected.

## Connection vs. remote write permission

Connect preflights the native helper before opening a browser or storing a profile. On Linux, OAuth uses the desktop’s default HTTPS handler through the verified system `gio` opener and a limited graphical-session environment. After saving, the same operation checks the exact root with private, operation-bound credentials. A connected result requires authenticated catalog/committed-bundle evidence or a verified empty repository namespace. When no authenticated history exists, health uses one bounded recursive inventory of the exact destination to check all reserved namespaces, rather than a separate listing per namespace. An unreadable, ambiguous, or oversized listing never proves emptiness. A probe failure leaves the saved profile unverified and does not itself require signing in again.

The existing native confirmation for a fresh manual or OAuth connection can authorize setup of that exact destination. **Check connection** can include the same narrowly scoped approval for an eligible saved, unverified, writable QuickSave connection. Imported and read-only connections do not get setup authority. No separate setup control or renderer-supplied approval flag is used.

The native approval scope includes `providerSetup: { kind, bucket, prefix }` only when setup is eligible. `kind` is the canonical provider ID, `bucket` is the exact object-storage bucket, space, or container name (otherwise `null`), and `prefix` is the effective adapter path (possibly empty). SFTP retains an absolute path’s leading slash. The action and native destination must match this scope before the ticket can be issued.

- For folder-based providers, setup can create only the configured folder path (including missing parents) after the provider confirms it is missing. An omitted path defaults to `QuickSave`; an explicitly empty native path denotes the provider root. For a named destination verified empty, setup also creates the missing fixed `catalog`, `bundles`, `packs`, `checkpoints`, and `instances` folders. Root-only checks do not create folders.
- For object storage, setup can create only the named bucket, space, or container, after the provider confirms that it is missing and only with sufficient permission. Amazon S3, Wasabi, Spaces, and Generic S3 require an explicit region for creation, and GCS requires a project number. The AWS `us-east-1` exception above still applies. Provider charges may apply. Setup never creates virtual prefixes; they appear only with a separately authorized backup upload.
- Setup never writes placeholders, uploads test data, creates a catalog, modifies existing backups, or grants authorization for future uploads. No Land's instance-side create/write/read/delete preparation flow is not ported here. Imports retain their exact destination and start read-only; a duplicate form field is ignored only when it agrees with the typed credential or destination.

Operation-scoped sessions match No Land’s `no_check_bucket` setting for S3-compatible providers and Google Cloud Storage, and `no_check_container` for Azure Blob. These avoid the helper’s extra bucket/container existence and creation step for an existing destination. They do not grant write permissions or apply to the native B2 backend.

Before taking a repository claim, a native upload lists the configured destination with its own guarded session. It does not issue the legacy `mkdir` sequence. If the helper reports that a virtual prefix directory is absent, setup inventory, connection health, and upload admission accept that result only after a fresh successful listing of the exact bucket or container with the same session. A missing or denied bucket, file-not-found response, or unverified listing is not evidence of an empty prefix. Listing does not prove write access or pin an endpoint against concurrent changes. Existing backup objects without a verified catalog must be recovered separately; a different empty folder or prefix is an explicit fresh destination, not a repair. A failed native upload never acknowledges a saved baseline. On Unix, its local diagnostic log identifies the provider type and failed I/O step without exposing credentials, remotely supplied text, or paths.

## Disconnect and local state

Disconnect does not contact the provider or delete backup data. It durably removes the saved credential, revokes the affected autosave grants, and marks the profile disconnected. Encrypted vaults apply those credential and nonce changes in one anchor-selected mutation before committing metadata; legacy credential stores still use their native operations. Tracker updates only the affected entries in memory, without saving or revalidating each app. The desktop updates the provider row and affected autosave controls from the committed result without waiting for a dashboard refresh. Local workspace locks and the system vault remain part of the operation.

## Local build and verification

Use the pinned helper build (`npm run build` then `npm run build:native:local` from `apps/desktop`) for a provider-capable normal-mode debug executable. Do not infer transport availability from a bare Cargo build. Native schema/session, import, and OAuth tests use synthetic credentials and isolated fixtures. These checks do not certify live access to any provider or establish multi-drive OneDrive support.
