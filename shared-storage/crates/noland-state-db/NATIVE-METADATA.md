# Frozen Windows metadata import v1

## Bridge/service contract

Public exports: `NativeMetadataBatch`, `NativeMetadataEntry`,
`NativeWindowsStamp`, `native_metadata_logical_root`, `MAX_NATIVE_METADATA_ENTRIES`,
`MAX_NATIVE_METADATA_PATH_BYTES`, `NativeMetadataStageBuilder`, `NativeMetadataStage`,
and `NativeMetadataImportBatch`.

```rust
use noland_state_core::{AppId, AppIdentity, FileType};
use noland_state_db::{StateDb, NativeMetadataEntry, NativeWindowsStamp,
    native_metadata_logical_root};

let db = StateDb::open_in_memory()?; // Fixtures only; production uses open_native.
let app = AppIdentity::new(AppId::steam(42), "Example");
db.import_native_metadata(&app, vec![NativeMetadataEntry {
    app_id: app.app_id.to_string(),
    instance_id: "installation-uuid".into(),
    revision: "frozen-revision-uuid".into(),
    path: r"C:\Games\Example\save.dat".into(),
    logical_root: "save-root".into(),
    relative_path: "save.dat".into(),
    file_type: FileType::File,
    stamp: NativeWindowsStamp {
        volume: u64::MAX, file_id: [u64::MAX, 0x8000_0000_0000_0001],
        size: 123, modified_seconds: 1234, modified_nanoseconds: 567,
        changed_seconds: 1234, changed_nanoseconds: 890,
    },
}])?;
let root = native_metadata_logical_root(
    "installation-uuid", "frozen-revision-uuid", "save-root");
let state = db.get_file_state(&app.app_id, &root, "save.dat")?;
let stamp = db.get_native_metadata_stamp(&app.app_id,
    "installation-uuid", "frozen-revision-uuid", "save-root", "save.dat")?;
# Ok::<(), noland_state_core::StateError>(())
```

### Checked bridge entry point

```rust,ignore
db.import_native_metadata_batches_checked(vec![
    NativeMetadataBatch { app, entries },
], || validate_all_frozen_current_authority())?;
```

Exact callback bound: `F: FnOnce() -> noland_state_core::Result<()>`, i.e.
`std::result::Result<(), noland_state_core::StateError>`. Return, for example,
`StateError::Invalid("frozen authority changed".into())` on rejection; that error
is returned unchanged. The callback executes exactly once after successful
validation and all transactional writes, immediately before commit. Failure
rolls back app updates, paths, associations, states, stamps and generations.
It is not invoked if input validation or a preceding database operation fails.
It holds the writer mutex: do not call back into this StateDb from the closure.
The bridge must serialize import and authority mutations for the entire call,
including commit after the closure returns (otherwise a check/commit race remains).
The original single-app `import_native_metadata` and
`import_native_metadata_checked` APIs are compatibility wrappers over the same
batch transaction; the former uses a no-op callback and is not an authority
check. No entry point permits content reuse.

For one app/instance/revision, `NativeMetadataStageBuilder::new(app, instance,
revision)` and `push(path, logical_root, relative_path, file_type, stamp)`
validate and pack rows as they arrive, without touching SQLite. `seal()` yields
an opaque `NativeMetadataStage` and drops the duplicate-check indexes. Use
`import_native_metadata_staged_checked` with `NativeMetadataImportBatch::Compact`
and/or `Owned` members. Compact stages charge the same expanded byte budget as
owned rows, including repeated scope and derived roots. The DB still checks
aggregate bounds, unique applications and conflicts across nonempty app stages
before acquiring its writer. A single nonempty compact stage needs no retained
per-row validation scan before SQLite staging. `observations()` exposes only
borrowed exact path/type/stamp observations for a caller that must check overlaps
with a reused app omitted from the transaction. Neither building nor sealing
establishes authority; the same precommit callback and external guards are required.

For a reopened Windows workspace, `reconcile_native_metadata_staged_checked`
can reuse a nonempty owned batch for one exact app, installation and revision.
It compares freshly validated observations against the committed native rows,
including their stamps, canonical paths, app links and untrusted file states.
Those rows are the durable proof of registration; no separate schema migration
or receipt backfill is needed. If all candidates match, no rows are staged or
rewritten. Misses use the usual checked import and invalidation. The final
native callback runs in both cases. This does not skip filesystem verification,
confirm complete coverage or establish that a backup was saved.

`DbContentionSnapshot` counts committed compact rows staged and compact rows
examined in cross-app validation, separately from total staged rows, lock timing,
transaction staging time and final commit time. The compact format changes no
SQL schema, invalidation, durability or publication semantics.

Map platform `FileStamp.device` to `NativeWindowsStamp.volume`; copy both
`file_id` words, size, modified seconds/nanoseconds, changed seconds/nanoseconds
verbatim. No inode/mount casts. The typed stamp contains all platform stamp fields.
`FileType` supplies the entry kind; Unix mode/uid/gid are deliberately absent.

The caller supplies one or more complete bounded per-app vectors, each with a
stable installation identity and frozen revision. App IDs are unique in a batch;
shared physical paths must carry identical type and full 56-byte observations. Do not derive installation identity from app/root
alone. The helper length-frames instance, revision and original logical root;
use its result in existing file-state queries. Actual paths are inserted into
`paths` and `path_associations`, reachable through existing association queries.
Those legacy tables are current projections (one row per actual path and one
association per app/path), not installation/revision history. New physical path
rows have NULL logical_root/relative_path; imports preserve those columns on
existing paths so another app's legacy mapping is never overwritten. Only the
scoped file states/native table carry installation/revision/root mappings. Scoped stamp rows
and file-state rows retain older revisions. Reimporting the same scoped key
updates its observation; this is not an immutable content history receipt.

Metadata NEVER permits content reuse, even if every stamp field matches. Imports
force `VERIFY_REQUIRED`, clear content hashes and hash times, and leave legacy
inode/mount columns NULL for positively identified Windows paths. Previously
trusted states at the same actual path OR full native identity, including other
applications and installations, are invalidated; capture generations are bumped
to prevent an in-flight older capture from acknowledging the import. This
includes apps connected only through path_associations, without file-state rows. No saved
states, predicted hashes, CAS receipts or cloud changes are produced. Existing
classification associations are retained; new ones are UNKNOWN with confidence
0, so source metadata alone does not pass the legacy likely-backup confidence
threshold. Explicit existing classification/policy remains separate. No rows are deleted, including omitted entries/older revisions.

This is persistence, not filesystem admission: callers must provide canonical
paths from their approved scanner. It does not open source paths, establish
root confinement, or prove app consistency. Production `open_native` and writer
lock VFS/identity/DACL checks are unchanged. In-memory tests need no elevation,
live state, accounts, credentials or native filesystem fixtures.

## Alias invalidation and global current-trust barrier (schema v9)

Each nonempty import resolves the entire batch against the pre-import database,
BEFORE upserting any scoped stamp/path links. It matches exact input paths and
all stored aliases with the same **volume u64 + file_id[0] u64 + file_id[1] u64**.
The identity key is the first 24 little-endian bytes of the validated-width
stamp, not a hash, integer cast, low-word ID, or full-stamp comparison. Changed
size/timestamps therefore do not evade invalidation. Case, separator and DOS
short-name spellings need not match if both observations have the same identity.
All matched physical path hashes and file-state hashes/hash times are cleared;
file states become VERIFY_REQUIRED. App/installation/revision/root keys are
preserved. Every app reached through either file states or path associations
gets a capture-generation barrier, including association-only apps.

**Global current-trust barrier:** historical stamps are NOT current bindings.
Ordinary scan/file-state writers may replace A/X with A/Y and reestablish trust
without updating native history. A later B/Y import must invalidate A even though
A has a historical X observation. Therefore EVERY nonempty import clears ALL
current physical path hashes and ALL file-state hashes/hash timestamps and sets
ALL file states to VERIFY_REQUIRED, across ALL apps. Historical stamps NEVER
exempt a row, even when their identities differ from every imported identity.
Unregistered and NULL canonical paths are included. Every app represented by a
path association or file state receives exactly one generation bump per batch,
including currently untrusted rows to block in-flight captures. Every imported
app is included, including an empty app batch. Historical observations and scope
keys are preserved; no attempt is made to rewrite X history to Y.

This deliberately invalidates unrelated native/legacy/Unix current trust on every
nonempty import, even after native history has been populated. Narrowing it safely
would require a separate current binding maintained atomically by ALL writers;
that is not implemented. Exact-path/historical-identity matches still clear the
legacy inode/mount columns, but historical matches provide no current-identity
or reuse authority. Other legacy inode/mount values are left unchanged. Empty
imports do not perform this global invalidation.

**Bridge requirements and limits:** supply full identities from admitted native
handles, never synthesized IDs or Unix casts, and use the checked API while
serializing frozen authority changes through commit. Prefer consistent canonical
path spelling, but do not treat canonicalization alone as an identity check.
Existing mapped paths are matched against their recorded observations, which
are historical, not proof of the filesystem's current identity. If a path was
replaced, remounted, or changed while unobserved, the bridge/capture pipeline must
re-open/revalidate it and honor its watcher-gap/generation verification barriers;
this DB cannot discover unreported filesystem changes. Old/recycled identity
matches can conservatively over-invalidate, never establish content authority.
No metadata observation (including a successful callback) authorizes reuse.

Batch inputs retain the existing count/byte ceilings. Alias expansion and the
global barrier run once per checked multi-app transaction in SQLite
transaction-local indexed work tables, not once per app or file. Already-invalid
states and NULL path hashes are not rewritten. Every nonempty batch still scans
the database-wide current paths/file-state projection and bumps each represented
or imported app once. This increases writer-lock hold time and subsequent
verification/rehashing for unrelated apps; there is no claimed constant-time or
import-size-only performance bound.
Work/temp storage scales with existing persisted paths/states and alias fan-out;
the input byte ceiling is NOT a database-wide work/storage ceiling. No aliases
are dropped to meet a limit. SQLite/resource failures roll back the whole import,
including generation increments. Temp tables are transactionally removed, and
rollback/retry is covered by tests. There are no configuration writes.

## Bounds and atomicity

- At most 4,096 distinct app batches and 250,000 entries total; empty batches
  atomically upsert and generation-barrier their app without global invalidation.
- At most 64 MiB retained UTF-8/derived import metadata across all entries;
  at most 32,768 bytes per individual string.
- AppIdentity is independently bounded before serialization/writes: at most
  1,024 aliases, 32,768 UTF-8 bytes per string/path, and 1 MiB total app ID,
  display name, desktop entry ID, aliases, executable and icon path bytes.
  Reject NUL, non-Unicode paths and non-finite/out-of-range confidence (0..=1).
  JSON escaping may expand the bounded alias text by at most sixfold.
- Callers must enforce these budgets incrementally while reading/constructing
  the app and entries (including count, aggregate bytes and individual strings),
  before allocating an unbounded Vec/string. The accepting API cannot undo
  allocations already made by its caller. Scope strings count for every entry.
- Reject NUL, empty scope/path, relative-path traversal/absolute forms, duplicate
  scoped keys and duplicate actual paths within a batch, and mismatched app IDs.
- Nanoseconds must be below one billion. Size and modified time must fit the
  existing signed SQLite size/nanosecond projection; unrepresentable values fail
  rather than clamp/wrap. Full changed seconds remain signed 64-bit.
- Validation occurs before writes. App upsert, transaction-local staging, paths,
  associations, scoped stamps, verification states and capture barriers commit
  in one IMMEDIATE transaction; any SQL/final-authority failure rolls everything
  back. One bounded staging insert is performed per entry, followed by set-based
  upserts. There are no per-file transactions or configuration writes.

## Migration and encoding

Schema version 8 adds only `native_metadata_v1` and its composite primary key
(app, instance, revision, original root, relative path). Existing tables are not
rewritten. Schema version 9 adds only the full-identity expression index
`idx_native_metadata_identity` and the path lookup index `idx_native_metadata_path`.
Both migrations are idempotent and registered by the normal migration path;
v8-to-v9 reopen tests preserve existing stamps, data and migration receipts.

Stamp v1 is exactly 56 bytes, little-endian, in this order:
volume u64, file_id[0] u64, file_id[1] u64, size u64, modified_seconds i64,
modified_nanoseconds u32, changed_seconds i64, changed_nanoseconds u32.
SQLite checks BLOB type and exact width; a SQL CASE checks type and length
before returning any payload to Rust/allocating a Vec. Malformed stored values
return an error rather than being mistaken for missing metadata. Typed decoding
also validates width and numeric ranges. Any future incompatible encoding requires a new versioned table/API.

Tests in `src/native_metadata_tests.rs` exercise high-bit volumes and both ID
words, distinct high-word identities, existing queries, instance separation,
prior-trust invalidation, history retention, injected mid-batch SQL rollback,
bounds, malformed widths, and additive/idempotent migration. Alias tests cover
trusted A followed by B with case/separator/DOS spellings, changed timestamps,
association-only apps, independent high-bit differences in all three identity
words, unstamped legacy rows, NULL/unregistered paths, and callback rollback/retry.

## Active-fork provenance

This crate is the active `shared-storage` fork derived from the unmodified
No Land snapshot at commit `e81238a7536aae201540956ce76981364fd36595`
(`upstream/no-land/state-agent/crates/noland-state-db`). Upstream is untouched.
This change adds `src/native_metadata.rs`, `src/native_metadata_tests.rs`, this
contract, schema v8/v9 in `src/schema.rs`, exports/version in `src/lib.rs`, and a
transaction-compatible app-upsert helper/migration wiring in `src/store.rs`.
Review fixes also separate the migration-7-only fixture from latest-schema opens
in `src/verification_index_tests.rs`, with production v7-to-latest and v8-to-v9
reopen tests. Blocker C adds full-identity alias invalidation and the conservative
global current-trust barrier without changing core types or bridge code.
The follow-up stale-history regression uses ordinary scanned-path and file-state
writers (including trusted-preserving reconciliation), then imports replacement
identity Y via alias B; it checks invalidation, all app generations, unchanged X
history, and precommit-error rollback/retry.
The compact handoff adds `src/native_metadata_compact.rs` and uses the same SQL
transaction as the owned-row APIs. Existing native VFS and core types are unchanged. New code is
GPL-3.0-only pending the repository's source/manifest license review; original
notices are preserved and no blanket MIT claim is made.
