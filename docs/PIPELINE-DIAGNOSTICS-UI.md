# Pipeline diagnostics UI contract and handoff

## Integration status

The engine projection, service boundary and desktop renderer are integrated for actual Unix streaming and Windows local capture progress. `crates/quicksave-service/src/boundary.rs::activity` re-sanitizes the projected envelope using the shared numeric and exact-literal allowlists. `WorkspaceService::activities` and operation status preserve these diagnostics through that boundary without exposing raw engine details.

The public service API is:

```rust
quicksave_noland::operation_control::sanitize_operation_diagnostics(
    value: &serde_json::Value,
) -> Option<serde_json::Value>
```

Pass only the already-projected envelope, e.g. `sanitize_operation_diagnostics(&activity["diagnostics"])`, and attach the result if `Some`. It accepts `{capture, restore, retry_storage}`, shares the engine's numeric and exact-literal allowlists, drops invalid/unknown fields and empty groups, and is idempotent. It does **not** extract `local_capture`, `streaming_pipeline`, `pipeline.io`, or nested `detail_json`. Do not use the private raw-source `operation_diagnostics(detail)` at the service boundary. Never copy the diagnostics object wholesale.

The service test verifies repeated activity projection, explicit zero, private/invalid-field rejection and omitted empty groups. Actual phases `capturing_and_uploading`, `verifying_packs`, `publishing_manifest`, `publishing_catalog`, `snapshotting`, `packing_and_uploading` and `syncing` are admitted explicitly. Unknown phase strings remain excluded.

Final integration validation: service `boundary::tests` **8 passed**; service capture integrations **8 passed** after correcting the retained-watch handoff; desktop `npm run build` **passed**. These use isolated fixtures and existing offline dependencies; no desktop server or live account was launched.

## Wire shape

The owned Unix and Windows engine adapters call the same typed `operation_control::operation_diagnostics` projection on their existing progress `detail_json`. They do not fetch credentials, scan files, or add polling requests. The output activity has optional `diagnostics`:

```json
{
  "diagnostics": {
    "capture": { "read_bytes": 1024, "retained_bytes": 512 },
    "restore": { "file_syncs": 2, "readback_bytes": 0 }
  }
}
```

Each counter is an integer in `0..=9007199254740991` (exact JavaScript integer range). The only nonnumeric leaves are the exact retry policy/format/wait-stage literals and strict boolean fields listed below. Missing, null, negative, fractional, string, boolean and out-of-range values are omitted, not coerced, clamped or replaced by zero. Empty groups and the empty diagnostics envelope are omitted. The shape is fixed-size; arbitrary source strings, paths, errors, identifiers, arrays, nested commit metadata and unknown fields are never copied. Desktop normalization repeats this allowlist.

### Capture

Producer selection is explicit: if `detail_json.local_capture` is an object, use it exclusively (Windows precedence), even if empty or containing only invalid counters. Otherwise use the actual Unix `detail_json.streaming_pipeline` document emitted by `backup/capture_pipeline/streaming.rs`. Do not merge the documents or fill missing Windows fields from a potentially different Unix snapshot. A null/non-object `local_capture` permits streaming extraction. Output keys retain source spelling; no aliases, derived totals or guessed counters are used.

Windows `local_capture` fields:

- `read_bytes`
- `retained_bytes`
- `inherited_chunk_bytes`
- `completed_receipt_bytes`
- `hash_reuse_bytes`

Unix `streaming_pipeline` fields:

| Key | UI meaning |
| --- | --- |
| `read_bytes` | Source bytes read |
| `replay_read_bytes` | Capture replay bytes read; separate from fresh reads |
| `completed_receipt_bytes` | Completed receipt bytes replayed, not newly read bytes |
| `durable_bytes` | **Staged capture bytes**, not network bytes or committed backup bytes |
| `active_readers`, `reader_limit` | Reported active capture readers and reader ceiling |
| `active_codecs`, `codec_limit` | Reported active capture codecs and codec ceiling |
| `ready_packs` | Packs ready for upload |
| `inflight_uploads`, `upload_limit` | Reported in-flight uploads and concurrency ceiling |
| `reserved_bytes`, `reserved_byte_limit` | Pipeline byte reservations and reservation ceiling, not transfer totals |

The capture allowlist is the union of these keys. Byte counters are not chunk counts, rates, physical allocation or saved-time claims. Active counts and queue depths are snapshots, not cumulative completed work. The Unix final snapshot can report zero active workers/reservations while preserving budgets and staged byte totals during metadata commit; that does not mark the operation completed.

### Retry storage

Source: `detail_json.retry_storage`; output: `diagnostics.retry_storage`. The existing Unix/Windows engine projection and service `boundary::activity` sanitizer carry this group without a new API or raw-document passthrough. Retry storage uses the same group name in raw and projected envelopes, so the public sanitizer validates that group directly; it never searches inside `detail_json`. This is a presentation projection, not proof of execution authority or retry permission.

Inspected producer implementations:

- Unix: `shared-storage/crates/noland-state-agent/src/backup/capture_pipeline/streaming/retry/diagnostics.rs::Reporter` emits initial/final and periodic 500 ms samples around recovery, capture/replay/upload and publication verification. See `docs/RETRY-STORAGE-UNIX.md`, “Periodic diagnostics and parent/UI key handoff”, for reset/durability semantics. Synchronous barriers can delay samples.
- Windows: `crates/quicksave-noland/src/windows/retry_storage.rs::{capture, progress_snapshot}` emits initial, periodic and final snapshots with the actual frozen `rs::Limits` nested under `limits`. Periodic samples add `fresh_source_bytes`; the initial sample can omit it. A busy inventory lock can skip a sample rather than delay provider polling.
- Windows `retry_pipeline.rs` calls the progress callback during its scheduler loop. It still emits **no resource-wait boolean or reason**. Do not infer a blocked state from its limits, current disk charge or a skipped sample.

Exact literal allowlists (no coercion, case folding, substring matching or default):

| Key | Accepted values |
| --- | --- |
| `policy` | `verified_remote_prefix` (Unix spelling) |
| `replay_policy` | `verified_remote_prefix` (Windows spelling) |
| `format` | `quicksave-unix-capture-v4`, `retry_storage_v4`, `retry_storage_v5` |
| `waiting_on` | `upload_capacity`, `retained_disk`, `pack_capacity`, `retry_recovery`, `capture`, `remote_replay`, `compression`, `provider_completion`, `publication_verification`, `manifest_commit` |

Only an explicitly reported accepted policy produces “verified remote-prefix replay” and the warning that **remote requests and provider egress charges may occur**. A format, replay byte count, failed state, `canRetry`, or legacy capture group never implies that policy. Counters without policy remain visible with “Retry policy not reported.” Format-only reports do not manufacture counters. Missing retry diagnostics produce no retry section.

The fixed numeric allowlist preserves the actual producer spellings (no aliases, cross-platform filling, derived totals or quota comparisons):

| Producer | Keys | Meaning |
| --- | --- | --- |
| Both | `replay_local_bytes`, `replay_remote_bytes` | Local replay bytes read versus remote replay bytes received; not fresh source reads or billed egress totals |
| Both | `cache_hits` | Replay cache hits |
| Both | `fresh_source_bytes` | Fresh source bytes read; absent in the initial Windows snapshot |
| Unix | `retained_disk_bytes`, `retained_disk_peak` | Current/peak retained disk accounting charges, not physical filesystem allocation |
| Unix | `peak_uploads`, `chunks_during_upload` | Peak concurrent retry uploads and chunks captured while uploads were in flight |
| Unix | `pack_target_requested`, `pack_target_admitted` | Requested/admitted retry pack target bytes; **not quota limits** |
| Both | `downloads` | Replay downloads started, not successful downloads or every provider request |
| Windows | `disk_charged_bytes`, `disk_peak_bytes` | Current/peak retained disk accounting charges |
| Windows | `disk_reserved_unwritten_bytes` | Reserved, unwritten disk bytes |
| Windows | `remote_reserved_bytes` | Conservative remote replay network reservation, not observed transfer or billing |

Additional Unix periodic numeric keys are explicitly allowlisted:

| Group | Keys and meaning |
| --- | --- |
| Frozen limits | `disk_limit_bytes`, `cache_limit_bytes`, `cache_pack_limit`, `remote_limit_bytes`, `core_memory_limit_bytes`, `replay_worker_limit`, `replay_queue_limit`: exact reported frozen ceilings, never substituted from current defaults |
| Persistent network reservation | `remote_reserved`: cumulative native checkpoint reservation across reopen; not successful transfer bytes. The emitter reports null when checkpoint persistence is poisoned; normalization omits it rather than substituting zero |
| Disk ledger | `retained_disk_allocated_bytes`, `reserved_unwritten_bytes`, `retained_objects`, `retained_payload_objects`, `retained_pack_objects`: ledger accounting, not physical filesystem allocation |
| Cache | `cache_objects`, `cache_reservation_bytes`: retained inventory objects and their reservation bounds |
| Working disk admission | `replay_headroom_bytes`: disk headroom set aside for replay (the emitter reports the frozen cache-byte limit); `working_disk_limit_bytes`: reported non-cache working allowance; `working_disk_reserved_bytes`: metadata reservations plus non-retired, non-cache inventory bounds. All are byte counters copied exactly, never computed from other UI values or used to infer resource blockage |
| Capture | `selected_files`, `source_total_bytes`, `completed_files`, `durable_prefix_bytes`, `pending_payload_bytes`, `retained_payload_bytes`: frozen jobs, recorded capture progress and logical retained unique payload bytes; none proves publication |
| Live download | `download_bytes`: observed stream bytes this execution, including failed attempts, not every provider request or overhead; `download_reservations`: count of initial/restart reservations this execution (including conservative duplicate initial callbacks); `active_downloads`: current downloads |
| Workers | `active_readers`, `reader_limit`, `peak_readers`, `active_codecs`, `codec_limit`: reported active/peak worker counts and admitted ceilings |
| Scheduler | `inflight_uploads`, `active_upload_bytes`, `upload_limit`, `upload_byte_limit`, `queued_messages`, `capture_queue_limit`: actual scheduler snapshot, not completed work |
| Time | `elapsed_ms`: elapsed retry execution time in milliseconds, not a rate |

Windows `limits` is a **separately sanitized fixed-size object**, not passed through wholesale:

- Byte ceilings: `disk_bytes`, `memory_bytes` (core envelope), `cache_bytes`, `remote_bytes` (includes retries/restarts).
- Count ceilings: `cache_packs`, `workers`, `queued_requests`, `max_references`, `max_artifacts` (includes retired artifact identities).

Each nested limit uses the same exact nonnegative safe-integer bound as other counters. Empty/malformed `limits` objects are omitted. No Windows key is flattened into a Unix alias or filled from the other schema. Partial limits remain partial; zero is not treated as “unlimited.”

Strict boolean leaves are `resource_waiting`, `capture_complete`, and `checkpoint_healthy`. Only JSON `true` and `false` survive; `0`, `1`, strings, null and objects do not. Explicit false is retained and displayed, not treated as missing.

#### Resource waiting and unknown values

- Only `resource_waiting: true` shows “Yes — some work is waiting; other stages may continue.” False shows “No resource wait reported in this sample.” An absent/invalid boolean produces no row, **not** a claim that nothing is waiting.
- `waiting_on` is displayed using fixed human-readable labels as “Reported pending work.” The stage alone never establishes resource blockage. Unix emits true only for actual scheduler admission predicates: `upload_capacity`, `retained_disk`, or `pack_capacity`. The other accepted tokens describe pending/active work. A true boolean with an absent/unknown stage still reports waiting without inventing its reason.
- Do not infer disk-full, network starvation, cache blockage, provider revocation or quota failure from an operation failure, equality/overflow against a displayed limit, arbitrary quota flags or raw errors. Windows has no explicit wait signal, so its resource-wait state remains unknown.
- Capture completion is explicitly labeled as capture only; publication/finalization may still be pending. Checkpoint health is a reported diagnostic, not authorization. `checkpoint_healthy: false` can accompany an omitted persistent reservation; it does not create a numeric zero.
- Live replay/download counters reset on reopen; the Unix persistent `remote_reserved` does not. Core replay counters are sampled after serviced replay requests, whereas `download_bytes` can update during a long transfer. Do not sum these into a derived traffic total.

Explicit zero renders as zero. Null/missing values remain unknown. Missing samples are not evidence that replay/network activity did not occur. The sanitizer drops arbitrary stage strings, quota flags, raw errors, file/provider/operation identifiers, paths and nested checkpoint/header documents. The component repeats normalization defensively before rendering. No service API signature change is needed: the existing service sanitizer uses the updated shared projection. No emitter files were modified by this UI change.

### Restore

Source: `detail_json.pipeline.io`:

- `effective_parallel_packs`
- `verification_pool_workers`, `durability_pool_workers`
- `peak_decode_workers`, `peak_verification_workers`, `peak_durability_workers`
- `effective_buffered_chunks`
- `estimated_working_set_bytes`, `queued_chunk_memory_bytes`
- `assembly_queue_wait_us`, `verification_queue_wait_us`, `durability_queue_wait_us`
- `file_syncs`, `directory_syncs`
- `file_sync_syscall_us`, `file_sync_max_us`, `directory_sync_us`
- `publication_batches`
- `readback_bytes`, `readback_out_of_order_bytes`, `readback_hash_eviction_bytes`, `readback_missing_hash_bytes`
- `inline_verified_bytes`, `reorder_budget_bytes`, `reorder_peak_bytes`, `reorder_peak_chunks`, `reorder_recovered_bytes`, `reorder_budget_exhaustions`, `reorder_gap_us`
- `first_byte_us`, `last_byte_us`, `delivery_span_us`, `stream_active_us`, `stream_worker_us`, `delivered_bytes`, `stream_restarts`
- `initial_download_limit`, `adaptive_download_limit`, `download_limit_reductions`, `download_limit_increases`
- `packs_started`, `packs_decoded`, `packs_assembled`, `max_stream_us`, `max_assembly_tail_us`, `stream_idle_us`, `post_delivery_us`
- `sequential_bytes`, `gap_closures`, `reorder_current_bytes`, `reorder_file_limit_hits`, `reorder_pool_limit_hits`
- `scheduling_peak_active_files`, `scheduling_peak_blocked_files`, `scheduling_redirects`, `scheduling_speculative`, `scheduling_gap_dispatches`, `scheduling_pressure_events`
- `scheduling_build_us`, `scheduling_decision_us`, `scheduling_feedback_us`
- `assembly_input_wait_us`, `assembly_write_wait_us`, `assembly_deferrals`, `assembly_bypasses`, `overlapped_publications`
- `pipeline_setup_us`, `pipeline_transfer_us`, `pipeline_finalize_us`, `commit_database_us`
- `write_us`, `inline_hash_us`, `pack_decode_us`, `publication_capacity_wait_us`, `publication_drain_wait_us`, `publication_join_us`

On completion the three `pipeline_*_us` intervals separate planning, rolling
transfer with concurrent local work, and the remaining drain through commit.
They exclude agent discovery and metadata fetch before pipeline admission.
`commit_database_us` comes from `io.commit.database_us`; it includes the
destination identity recheck inside the publication transaction. Worker and
queue totals can overlap and are not additional wall time. Deferrals borrow
idle placement credits. A bypass means independent work used a credit while
another file was busy.

Streaming capture also projects `records_during_plan_sync`, `first_upload_ms`,
`capture_wait_us`, `capture_durability_us`, `plan_persist_duration_ms`,
`ready_wait_us`, `codec_admission_backpressure_us`, `upload_backpressure_us`
and `upload_slot_starvation_ms` when emitted. First upload is admission,
not a provider acknowledgement.

The active and blocked peaks describe the multi-pack file planner, not all
destination handles. Blocked means the planner prefers a different file.
`packs_assembled` measures drained placement work, not durable publication.
`stream_idle_us` excludes the final tail; `post_delivery_us` is time since
the last byte and only describes the full tail on the final sample.
Streaming capture may also report `pack_file_switches` and
`dedicated_file_records` for newly packed data. Older or native retry
reports that omit these counters leave them absent.

Retained chunks have already been written. When an earlier gap closes, the
engine hashes them in file order. Memory charges include spare capacity and
metadata. Budget exhaustion falls back to verified readback. Gap time sums
file intervals. Stream timestamps start at the first stream creation, include
consumer backpressure and measure provider delivery rather than pure network
time. Active time counts overlapping streams once; worker time sums them.
Delivered bytes include retries. The adaptive limit only affects new requests
and cannot exceed the original admission ceiling.

Pool widths are not current active workers. Queue and syscall times are cumulative native measurements (microseconds), may overlap, and are not wall time or transfer rates. A final report may arrive only when the producer persists it. Status polling cannot create absent live samples.

## Presentation

Existing Overview / Backup / Restore navigation and activity structure are preserved. Active activities use human-readable allowlisted phase labels. A native `completed` phase with a still-running worker is shown as finishing worker teardown, not durable completion. Byte totals do not control completion claims. Terminal lifecycle remains authoritative.

Activity details contain an optional native `<details>` / `<summary>` diagnostics disclosure with labeled capture, retry storage and restore sections. Existing polling supplies updates without a new check/refresh button. Missing metrics do not produce rows; explicit zero remains visible. Group history reads committed operation and progress rows in one StateDb query per page. It does not aggregate child diagnostic counters.

On Unix and Windows, an ordinary completed upload or autosave with `canRetry: true` may also carry `completionOnly: true`. The service emits this hint only for a completed native source row with an authenticated locator and matching pending Tracker reference; upstream activity cannot supply it. Activity shows **Verification needed** and offers **Verify completed backup** instead of the generic retry label. It sends the same native-confirmed `retry` action with only the original operation ID. The native dialog describes completion-only verification without uploads, and the ticket binds that mode. The action verifies the existing publication and acknowledges the original capture locally. Neither the hint nor full progress counters indicate that the source is saved.

## Completion-only Activity validation

- Desktop: all **290 frontend tests** passed offline; TypeScript and the production build passed.
- Linux: `cargo test --offline --locked --jobs 1 --target-dir target/diagnostics-ui-validation -p quicksave-service --lib native::capture_integration_tests` with debug info disabled passed **18/18**. This includes the ordinary completion-only case: lookup by original ID, matching status and Activity projections, refusal of the wrong approval mode, and no provider writes during verification.

## Prior retry-storage diagnostics validation

Synthetic/in-memory fixtures only for this earlier diagnostics pass. No npm install, network, server, credentials, vault, live app state, Docker or Rust build. Existing dirty files were edited in place; no staged work was reset.

From `apps/desktop`, using the existing absolute Node executable:

```sh
/home/macm/Documents/QuickSave/target/host-validation-tools/node-v22.16.0-linux-x64/bin/node node_modules/vitest/vitest.mjs run src/OperationDetails.test.tsx src/api.test.ts --maxWorkers=1 --minWorkers=1
/home/macm/Documents/QuickSave/target/host-validation-tools/node-v22.16.0-linux-x64/bin/node node_modules/typescript/bin/tsc --noEmit
```

- Focused frontend after working-disk metric additions: **89 tests passed**, 2 files, **3.32 s**.
- TypeScript: **passed**.
- Read-only schema comparison: Rust/TypeScript allowlists match for **54 retry counters and 9 nested limits**; all **56 Unix emitted fields** are covered and Windows nested limit keys match `rs::Limits`.
- Scoped `git diff --check`: **passed**.
- Rust diagnostics tests cover actual Unix/Windows shapes, periodic flat counters, nested frozen limits, strict boolean tokens and wait-stage literals, every numeric key's bounds, nullable reservations, privacy, legacy absence and repeated service sanitization. **Not executed**: the Windows agent owns the Rust build slot.
- Cached host `rustfmt --edition 2021 crates/quicksave-noland/src/operation_control.rs` completed; formatting is not Rust compilation or test validation.

No native Windows runtime, provider-cost, performance or service end-to-end acceptance is claimed by these frontend fixtures.

## Prior validation (before retry-storage additions)

The following records are historical and do not validate the new retry-storage Rust code.

Synthetic/in-memory fixtures only; no server, credentials, vault, live app state or Docker.

With `target/host-validation-tools/node-v22.16.0-linux-x64/bin` prepended to PATH, from `apps/desktop`:

- `npm run typecheck` — passed.
- `npm test -- src/OperationDetails.test.tsx src/api.test.ts src/App.test.tsx` — 205 tests passed.
- `npm test` — full frontend suite passed after Unix contract additions: 271 tests across 7 files.
- Scoped `git diff --check` — passed; the new Rust projection was formatted with the cached host `rustfmt`.

Backend command from the repository root:

```sh
env PATH=/home/macm/Documents/QuickSave/target/host-validation-tools/rust/bin:/usr/bin:/bin CARGO_HOME=/home/macm/Documents/QuickSave/target/host-validation-tools/cargo-cache CARGO_TARGET_DIR=/home/macm/Documents/QuickSave/target/diagnostics-ui-validation CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test --offline -j 2 -p quicksave-noland diagnostic_tests --lib
```

Passed after the capture agent's intermediate compile fix: **3 diagnostics tests passed**, 83 filtered out. Tests cover exact Unix extraction, explicit Windows precedence without mixing, invalid/unknown-field rejection, zero preservation, empty omission, public sanitizer idempotence and separation of raw/projected inputs. The initial attempt's parent-owned `noland-cas` compile error is no longer blocking this test run; no source-library files were changed here.

Disk was checked first (647 MiB available); the test command ran under a process-group guard with a 256 MiB minimum free-space reserve and a 165-second runtime bound. It completed in 39 seconds without triggering either guard. No Windows runtime, service-boundary end-to-end or performance acceptance is claimed by these tests.
