# Operation-scoped rclone transport

No Land and QuickSave share `noland-storage/src/rclone/persistent.rs` and
`upload_attempt.rs`. This restores the persistent data phase previously
removed during consolidation. Unix backup entry points select
`with_upload_session()` on a guarded `RcloneStorage`. Windows retains the
existing pinned command transport.

## Data phase

One authenticated `rclone rcd` serves a private Unix socket for the current
config generation. Rust sends requests directly. A job uses `sync/copy`
against a staged tree, with its own transfers, checkers, immutable policy
and statistics group. Backend option strings carry the admitted part width
without mutating another job's options. The existing supervisor controls
admission, progress, watchdogs, retry and completion.

`operations/list` and `operations/stat` share the daemon. Exact metadata
reads use authenticated `--rc-serve` GETs with a byte limit and an oversize
probe. The restore pack reader has an independent read-only lifetime.

Job status and `core/transferred` distinguish successful copies from reuse.
Byte counts alone never acknowledge an upload. The supervisor stops a
timed-out job and checks termination before retry. An ambiguous submission
or cancellation that drops the future retires the process; other outstanding
jobs on that generation can consequently require retry.

## Credentials and publication

New requests check the config identity. Replacement rotates the daemon
while already admitted jobs retain their original generation. QuickSave
checks temporary R2 authorization before dispatch and retains a native
credential attempt for the lifetime of the process. Its publication barrier
retires the pool before checkpointing OAuth changes. Setup, publication,
cleanup and deletion can still launch independent commands.

## Local verification

With the packaged rclone directory on `PATH`, run from `shared-storage`:

```sh
cargo test --locked --offline -p noland-storage --lib persistent -- --include-ignored
```

The real-rclone tests use temporary local files. They exercise concurrent
copies, unchanged objects, conflicts, binary metadata, listing, stat,
credential-file replacement, process counts and cancellation. Live provider
throughput requires a separate benchmark.
