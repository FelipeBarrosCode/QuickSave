// SPDX-License-Identifier: GPL-3.0-only
// Fixed contract with quicksave-noland::operation_control; never enumerate source keys.
export const captureCounters = {
  read_bytes: ['Source bytes read', 'bytes'],
  retained_bytes: ['Capture bytes retained', 'bytes'],
  inherited_chunk_bytes: ['Inherited chunk bytes reused', 'bytes'],
  completed_receipt_bytes: ['Completed receipt bytes replayed', 'bytes'],
  hash_reuse_bytes: ['Hash-matched bytes reused', 'bytes'],
  replay_read_bytes: ['Capture replay bytes read', 'bytes'],
  durable_bytes: ['Staged capture bytes', 'bytes'],
  active_readers: ['Active capture readers', 'count'],
  reader_limit: ['Capture reader limit', 'count'],
  active_codecs: ['Active capture codecs', 'count'],
  codec_limit: ['Capture codec limit', 'count'],
  ready_packs: ['Packs ready for upload', 'count'],
  inflight_uploads: ['In-flight uploads', 'count'],
  upload_limit: ['Upload concurrency limit', 'count'],
  reserved_bytes: ['Reserved pipeline bytes', 'bytes'],
  reserved_byte_limit: ['Pipeline byte reservation limit', 'bytes'],
  pack_file_switches: ['File changes within new packs', 'count'],
  records_during_plan_sync: ['Records prepared during plan sync', 'count'],
  first_upload_ms: ['Time to first upload admission', 'ms'],
  capture_wait_us: ['Capture queue wait', 'us'],
  capture_durability_us: ['Capture durability time', 'us'],
  plan_persist_duration_ms: ['Pack plan persistence', 'ms'],
  ready_wait_us: ['Sealed pack queue wait', 'us'],
  codec_admission_backpressure_us: ['Compression admission wait', 'us'],
  upload_backpressure_us: ['Upload admission wait', 'us'],
  upload_slot_starvation_ms: ['Upload slots awaiting packs', 'ms'],
  dedicated_file_records: ['Large-file lane records', 'count'],
} as const
export const deletionCounters = {
  validated_packs: ['Validated packs', 'count'],
  completed_objects: ['Processed objects', 'count'],
  total_objects: ['Planned objects', 'count'],
  verified_objects: ['Objects verified absent', 'count'],
  completed_packs: ['Processed packs', 'count'],
  total_packs: ['Planned packs', 'count'],
  verified_absent_bytes: ['Bytes verified absent', 'bytes'],
  total_bytes: ['Planned bytes', 'bytes'],
  elapsed_ms: ['Elapsed deletion time', 'ms'],
} as const
export const restoreCounters = {
  effective_parallel_packs: ['Admitted parallel packs', 'count'],
  verification_pool_workers: ['Verification pool workers', 'count'],
  durability_pool_workers: ['Durability pool workers', 'count'],
  peak_decode_workers: ['Peak decode workers', 'count'],
  peak_verification_workers: ['Peak verification workers', 'count'],
  peak_durability_workers: ['Peak durability workers', 'count'],
  effective_buffered_chunks: ['Admitted buffered chunks', 'count'],
  estimated_working_set_bytes: ['Estimated working set', 'bytes'],
  queued_chunk_memory_bytes: ['Queued chunk memory', 'bytes'],
  assembly_queue_wait_us: ['Assembly queue wait', 'us'],
  assembly_input_wait_us: ['Assembly waiting for data', 'us'],
  assembly_write_wait_us: ['Assembly waiting for writes', 'us'],
  assembly_deferrals: ['Busy-file records deferred', 'count'],
  assembly_bypasses: ['Independent writes advanced', 'count'],
  overlapped_publications: ['Asynchronous publication batches', 'count'],
  pipeline_setup_us: ['Restore pipeline setup', 'us'],
  pipeline_transfer_us: ['Transfer and concurrent processing', 'us'],
  pipeline_finalize_us: ['Final drain and commit', 'us'],
  write_us: ['Cumulative placement time', 'us'],
  inline_hash_us: ['Cumulative inline hashing time', 'us'],
  pack_decode_us: ['Cumulative decode time', 'us'],
  publication_capacity_wait_us: ['Waiting for publication capacity', 'us'],
  publication_drain_wait_us: ['Waiting for verification drain', 'us'],
  publication_join_us: ['Waiting for renames', 'us'],
  commit_database_us: ['Restore database commit', 'us'],
  verification_queue_wait_us: ['Verification queue wait', 'us'],
  durability_queue_wait_us: ['Durability queue wait', 'us'],
  file_syncs: ['File syncs', 'count'],
  directory_syncs: ['Directory syncs', 'count'],
  file_sync_syscall_us: ['File sync syscall time', 'us'],
  file_sync_max_us: ['Maximum file sync time', 'us'],
  directory_sync_us: ['Directory sync time', 'us'],
  publication_batches: ['Publication batches', 'count'],
  readback_bytes: ['Verification readback bytes', 'bytes'],
  readback_out_of_order_bytes: ['Readback: out-of-order bytes', 'bytes'],
  readback_hash_eviction_bytes: ['Readback: hash eviction bytes', 'bytes'],
  readback_missing_hash_bytes: ['Readback: missing hash bytes', 'bytes'],
  inline_verified_bytes: ['Bytes verified inline', 'bytes'],
  reorder_budget_bytes: ['Reorder memory limit', 'bytes'],
  reorder_peak_bytes: ['Peak reorder memory charge', 'bytes'],
  reorder_peak_chunks: ['Peak retained chunks', 'count'],
  reorder_recovered_bytes: ['Out-of-order bytes hashed from memory', 'bytes'],
  reorder_budget_exhaustions: ['Reorder budget fallbacks', 'count'],
  reorder_gap_us: ['Cumulative file gap time', 'us'],
  reorder_file_limit_hits: ['Per-file retention limit hits', 'count'],
  reorder_pool_limit_hits: ['Shared retention limit hits', 'count'],
  reorder_current_bytes: ['Current reorder memory charge', 'bytes'],
  sequential_bytes: ['Bytes placed in order', 'bytes'],
  gap_closures: ['Fully drained file gaps', 'count'],
  packs_started: ['Pack streams started', 'count'],
  packs_decoded: ['Pack streams decoded', 'count'],
  packs_assembled: ['Packs fully placed', 'count'],
  max_stream_us: ['Longest stream through decode', 'us'],
  max_assembly_tail_us: ['Longest placement tail after decode', 'us'],
  stream_idle_us: ['Idle time between streams', 'us'],
  post_delivery_us: ['Time since last stream byte', 'us'],
  scheduling_peak_active_files: ['Peak active multi-pack files', 'count'],
  scheduling_peak_blocked_files: ['Peak files ahead of assembly', 'count'],
  scheduling_redirects: ['Independent file redirects', 'count'],
  scheduling_speculative: ['Speculative pack starts', 'count'],
  scheduling_gap_dispatches: ['Gap-closing packs started', 'count'],
  scheduling_pressure_events: ['Scheduling pressure events', 'count'],
  scheduling_decision_us: ['Scheduling decision time', 'us'],
  scheduling_feedback_us: ['Scheduling feedback time', 'us'],
  scheduling_build_us: ['Scheduling graph preparation', 'us'],
  first_byte_us: ['Time to first stream byte', 'us'],
  last_byte_us: ['Time to last stream byte', 'us'],
  delivery_span_us: ['First to last stream byte', 'us'],
  stream_active_us: ['Active stream wall time', 'us'],
  stream_worker_us: ['Cumulative stream time', 'us'],
  delivered_bytes: ['Stream bytes including retries', 'bytes'],
  stream_restarts: ['Stream restarts', 'count'],
  initial_download_limit: ['Initial download limit', 'count'],
  adaptive_download_limit: ['Adaptive download limit', 'count'],
  download_limit_reductions: ['Download limit reductions', 'count'],
  download_limit_increases: ['Download limit increases', 'count'],
} as const
export const retryStorageCounters = {
  fresh_source_bytes: ['Fresh source bytes read', 'bytes'],
  replay_local_bytes: ['Local replay bytes read', 'bytes'],
  replay_remote_bytes: ['Remote replay bytes received', 'bytes'],
  cache_hits: ['Replay cache hits', 'count'],
  downloads: ['Replay downloads started', 'count'],
  retained_disk_bytes: ['Retained disk bytes charged (Unix)', 'bytes'],
  retained_disk_peak: ['Peak retained disk charge (Unix)', 'bytes'],
  disk_charged_bytes: ['Retained disk bytes charged (Windows)', 'bytes'],
  disk_peak_bytes: ['Peak retained disk charge (Windows)', 'bytes'],
  disk_reserved_unwritten_bytes: ['Disk bytes reserved but unwritten', 'bytes'],
  remote_reserved_bytes: ['Remote replay network bytes reserved', 'bytes'],
  peak_uploads: ['Peak in-flight retry uploads', 'count'],
  chunks_during_upload: ['Chunks captured during upload', 'count'],
  pack_target_requested: ['Requested retry pack target', 'bytes'],
  pack_target_admitted: ['Admitted retry pack target', 'bytes'],
  disk_limit_bytes: ['Frozen disk limit (Unix)', 'bytes'],
  replay_headroom_bytes: ['Replay disk headroom (Unix)', 'bytes'],
  working_disk_limit_bytes: ['Working disk limit (Unix)', 'bytes'],
  working_disk_reserved_bytes: ['Working disk bytes reserved (Unix)', 'bytes'],
  cache_limit_bytes: ['Frozen replay cache limit (Unix)', 'bytes'],
  cache_pack_limit: ['Frozen cached pack limit (Unix)', 'count'],
  remote_limit_bytes: ['Frozen remote replay limit (Unix)', 'bytes'],
  core_memory_limit_bytes: ['Frozen core memory limit (Unix)', 'bytes'],
  replay_worker_limit: ['Frozen replay worker limit (Unix)', 'count'],
  replay_queue_limit: ['Frozen replay queue limit (Unix)', 'count'],
  remote_reserved: ['Persistent remote replay bytes reserved (Unix)', 'bytes'],
  retained_disk_allocated_bytes: ['Retained disk ledger allocated bytes', 'bytes'],
  reserved_unwritten_bytes: ['Disk bytes reserved but unwritten (Unix)', 'bytes'],
  retained_objects: ['Retained disk ledger objects', 'count'],
  retained_payload_objects: ['Retained payload objects', 'count'],
  retained_pack_objects: ['Retained pack objects', 'count'],
  cache_objects: ['Retained replay cache objects', 'count'],
  cache_reservation_bytes: ['Replay cache reservation bytes', 'bytes'],
  selected_files: ['Frozen capture files', 'count'],
  source_total_bytes: ['Frozen capture source bytes', 'bytes'],
  completed_files: ['Capture files completed', 'count'],
  durable_prefix_bytes: ['Durable capture prefix bytes', 'bytes'],
  captured_prefix_bytes: ['Captured prefix bytes', 'bytes'],
  checkpoint_saves: ['Durable checkpoint writes', 'count'],
  checkpoint_deferred: ['Checkpoint writes avoided', 'count'],
  checkpoint_size_walks: ['Full checkpoint encodings and size checks', 'count'],
  checkpoint_serialized_bytes: ['Checkpoint bytes serialized for storage', 'bytes'],
  checkpoint_serialize_us: ['Checkpoint encoding and size-validation time', 'us'],
  checkpoint_store_us: ['Checkpoint storage time', 'us'],
  download_bytes: ['Observed download stream bytes this execution', 'bytes'],
  download_reservations: ['Download reservations this execution', 'count'],
  active_downloads: ['Active replay downloads', 'count'],
  active_readers: ['Active retry capture readers', 'count'],
  reader_limit: ['Admitted retry capture reader limit', 'count'],
  peak_readers: ['Peak retry capture readers', 'count'],
  active_codecs: ['Active retry codecs', 'count'],
  codec_limit: ['Retry codec limit', 'count'],
  inflight_uploads: ['In-flight retry uploads', 'count'],
  active_upload_bytes: ['Active retry upload bytes', 'bytes'],
  upload_limit: ['Retry upload concurrency limit', 'count'],
  upload_byte_limit: ['Retry upload byte limit', 'bytes'],
  pending_payload_bytes: ['Pending retry payload bytes', 'bytes'],
  retained_payload_bytes: ['Retained unique payload bytes', 'bytes'],
  queued_messages: ['Queued capture messages', 'count'],
  capture_queue_limit: ['Capture message queue limit', 'count'],
  elapsed_ms: ['Retry execution elapsed time', 'ms'],
} as const
export const retryStorageLimitCounters = {
  disk_bytes: ['Frozen disk limit (Windows)', 'bytes'],
  memory_bytes: ['Frozen admitted memory limit (Windows)', 'bytes'],
  cache_bytes: ['Frozen replay cache limit (Windows)', 'bytes'],
  cache_packs: ['Frozen cached pack limit (Windows)', 'count'],
  workers: ['Frozen replay worker limit (Windows)', 'count'],
  queued_requests: ['Frozen replay queue limit (Windows)', 'count'],
  max_references: ['Frozen replay reference limit (Windows)', 'count'],
  max_artifacts: ['Frozen artifact identity limit (Windows)', 'count'],
  remote_bytes: ['Frozen remote replay limit (Windows)', 'bytes'],
} as const
export const retryWaitingStages = {
  upload_capacity: 'Upload capacity',
  retained_disk: 'Retained disk admission',
  pack_capacity: 'Sealed-pack capacity',
  retry_recovery: 'Retry recovery',
  capture: 'Capture',
  checkpoint: 'Checkpoint work',
  remote_replay: 'Remote replay',
  compression: 'Compression',
  provider_completion: 'Provider completion',
  publication_verification: 'Publication verification',
  manifest_commit: 'Manifest commit',
} as const
const retryStorageFormats = ['quicksave-unix-capture-v4', 'retry_storage_v4', 'retry_storage_v5'] as const
type RetryStorageDiagnostics = Partial<Record<keyof typeof retryStorageCounters, number>> & {
  policy?: 'verified_remote_prefix'
  replay_policy?: 'verified_remote_prefix'
  format?: typeof retryStorageFormats[number]
  limits?: Partial<Record<keyof typeof retryStorageLimitCounters, number>>
  resource_waiting?: boolean
  capture_complete?: boolean
  checkpoint_healthy?: boolean
  restart_only?: boolean
  waiting_on?: keyof typeof retryWaitingStages
}
export type OperationDiagnostics = {
  readiness?: 'files_only' | 'reconstruction_unverified'
  deletion?: Partial<Record<keyof typeof deletionCounters, number>>
  capture?: Partial<Record<keyof typeof captureCounters, number>>
  restore?: Partial<Record<keyof typeof restoreCounters, number>>
  retry_storage?: RetryStorageDiagnostics
}
function counters<K extends string>(value: unknown, fields: Record<K, unknown>): Partial<Record<K, number>> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
  const source = value as Record<string, unknown>
  const result: Partial<Record<K, number>> = {}
  for (const key of Object.keys(fields) as K[]) {
    const count = source[key]
    if (typeof count === 'number' && Number.isSafeInteger(count) && count >= 0) result[key] = count
  }
  return Object.keys(result).length ? result : undefined
}
function retryStorage(value: unknown): RetryStorageDiagnostics | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
  const source = value as Record<string, unknown>
  const result: RetryStorageDiagnostics = { ...counters(source, retryStorageCounters) }
  if (source.policy === 'verified_remote_prefix') result.policy = 'verified_remote_prefix'
  if (source.replay_policy === 'verified_remote_prefix') result.replay_policy = 'verified_remote_prefix'
  for (const format of retryStorageFormats) {
    if (source.format === format) result.format = format
  }
  const limits = counters(source.limits, retryStorageLimitCounters)
  if (limits) result.limits = limits
  for (const key of ['resource_waiting', 'capture_complete', 'checkpoint_healthy', 'restart_only'] as const) {
    if (typeof source[key] === 'boolean') result[key] = source[key]
  }
  for (const stage of Object.keys(retryWaitingStages) as (keyof typeof retryWaitingStages)[]) {
    if (source.waiting_on === stage) result.waiting_on = stage
  }
  return Object.keys(result).length ? result : undefined
}
export function normalizeOperationDiagnostics(value: unknown): OperationDiagnostics | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
  const source = value as Record<string, unknown>
  const capture = counters(source.capture, captureCounters)
  const restore = counters(source.restore, restoreCounters)
  const retry_storage = retryStorage(source.retry_storage)
  const deletion = counters(source.deletion, deletionCounters)
  const readiness = source.readiness === 'files_only' || source.readiness === 'reconstruction_unverified'
    ? source.readiness : undefined
  return capture || restore || retry_storage || deletion || readiness ? {
    ...(readiness && { readiness }),
    ...(deletion && { deletion }),
    ...(capture && { capture }), ...(restore && { restore }), ...(retry_storage && { retry_storage }),
  } : undefined
}
