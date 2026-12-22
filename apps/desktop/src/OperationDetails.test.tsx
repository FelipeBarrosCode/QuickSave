// SPDX-License-Identifier: GPL-3.0-only
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { normalizeActivity, type Activity } from './api'
import { OperationDetails, operationPhase } from './OperationDetails'
import { captureCounters, retryStorageCounters, retryStorageLimitCounters, retryWaitingStages } from './operationDiagnostics'

const activity: Activity = { id: 'fixture-operation', kind: 'upload', name: 'Fixture', state: 'running' }
afterEach(cleanup)
describe('bounded operation diagnostics', () => {
  it('drops private fields and invalid counters without substituting zero', () => {
    const item = normalizeActivity({ ...activity, detail_json: { secret: 'private' }, diagnostics: {
      capture: { read_bytes: 0, retained_bytes: 12, hash_reuse_bytes: -1,
        completed_receipt_bytes: '12', inherited_chunk_bytes: Number.MAX_SAFE_INTEGER + 1, path: 'private' },
      restore: { readback_bytes: 7, file_syncs: 3, durability_pool_workers: 2,
        file_sync_max_us: 1.5, workload: 'private' }, secret: 'private',
    } })
    expect(item.diagnostics).toEqual({ capture: { read_bytes: 0, retained_bytes: 12 },
      restore: { readback_bytes: 7, file_syncs: 3, durability_pool_workers: 2 } })
    expect(JSON.stringify(item)).not.toContain('private')
    for (const diagnostics of [null, {}, [], { capture: { read_bytes: NaN } },
      { restore: { file_syncs: Infinity, readback_bytes: true } }]) {
      expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toBeUndefined()
    }
  })
  it('renders Unix streaming counters without treating staged capture as committed or network bytes', () => {
    const capture = { read_bytes: 1024, replay_read_bytes: 256, completed_receipt_bytes: 512,
      durable_bytes: 768, active_readers: 1, reader_limit: 4, active_codecs: 2, codec_limit: 3,
      ready_packs: 5, inflight_uploads: 2, upload_limit: 6, reserved_bytes: 2048, reserved_byte_limit: 4096 }
    const item = normalizeActivity({ ...activity, phase: 'capture_and_upload', diagnostics: { capture } })
    expect(item.diagnostics).toEqual({ capture })
    expect(normalizeActivity(item).diagnostics).toEqual({ capture })
    const { rerender } = render(<OperationDetails item={item} />)
    fireEvent.click(screen.getByText('Pipeline diagnostics'))
    for (const key of Object.keys(capture) as (keyof typeof capture)[]) {
      expect(screen.getByText(captureCounters[key][0])).toBeTruthy()
    }
    expect(screen.getByText(/Staged capture bytes do not mean the backup is committed/)).toBeTruthy()
    expect(screen.queryByText('Native operation completed after finalization.')).toBeNull()
    expect(screen.queryByText('Capture bytes retained')).toBeNull()
    expect(screen.queryByText('Inherited chunk bytes reused')).toBeNull()
    rerender(<OperationDetails item={normalizeActivity({ ...activity, phase: 'committing', diagnostics: {
      capture: { ...capture, active_readers: 0, active_codecs: 0, inflight_uploads: 0, ready_packs: 0, reserved_bytes: 0 },
    } })} />)
    expect(screen.getByText('Active capture readers').nextElementSibling?.textContent).toBe('0')
    expect(screen.getByText('Capture reader limit').nextElementSibling?.textContent).toBe('4')
    expect(screen.getByText(/not durable completion/)).toBeTruthy()
    expect(screen.queryByRole('button')).toBeNull()
  })
  it('omits invalid Unix counters individually and never extracts raw streaming documents', () => {
    for (const invalid of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1, '3', true, null, [], {}]) {
      const capture = Object.fromEntries(Object.keys(captureCounters).map((key) => [key, invalid]))
      expect(normalizeActivity({ ...activity, diagnostics: { capture } }).diagnostics).toBeUndefined()
    }
    expect(normalizeActivity({ ...activity, diagnostics: {
      streaming_pipeline: { read_bytes: 9, durable_bytes: 8 }, local_capture: { read_bytes: 7 },
    } }).diagnostics).toBeUndefined()
  })
  it('renders expandable labeled counters and accepts subsequent polling values without a refresh action', () => {
    const first = normalizeActivity({ ...activity, diagnostics: { capture: { read_bytes: 0 } } })
    const { rerender } = render(<OperationDetails item={first} />)
    const details = screen.getByText('Pipeline diagnostics').closest('details')!
    expect(details.open).toBe(false)
    fireEvent.click(screen.getByText('Pipeline diagnostics'))
    expect(details.open).toBe(true)
    expect(screen.getByText('Source bytes read')).toBeTruthy()
    expect(screen.queryByText('Capture bytes retained')).toBeNull()
    rerender(<OperationDetails item={normalizeActivity({ ...activity, kind: 'download', diagnostics: {
      restore: { readback_bytes: 7, file_syncs: 3, verification_queue_wait_us: 25,
        reorder_recovered_bytes: 8192, stream_restarts: 0, adaptive_download_limit: 4 },
    } })} />)
    expect(details.open).toBe(true)
    expect(screen.getByRole('region', { name: 'Restore diagnostics' })).toBeTruthy()
    expect(screen.getByText('25 µs')).toBeTruthy()
    expect(screen.getByText('Out-of-order bytes hashed from memory')).toBeTruthy()
    expect(screen.getByText('Stream restarts')).toBeTruthy()
    expect(screen.getByText('Adaptive download limit')).toBeTruthy()
    expect(screen.queryByText('Source bytes read')).toBeNull()
    expect(screen.queryByRole('button')).toBeNull()
  })
  it('explains fresh-start capture without claiming a resumable durable prefix', () => {
    const item = normalizeActivity({ ...activity, diagnostics: { retry_storage: {
      restart_only: true, checkpoint_saves: 44, checkpoint_deferred: 160,
      captured_prefix_bytes: 1024, durable_prefix_bytes: null, waiting_on: 'checkpoint',
    } } })
    render(<OperationDetails item={item} />)
    fireEvent.click(screen.getByText('Pipeline diagnostics'))
    expect(screen.getByText('Fresh-start capture storage')).toBeTruthy()
    expect(screen.getByText(/After failure, start a new Upload from the current selection/)).toBeTruthy()
    expect(screen.getByText('Durable checkpoint writes')).toBeTruthy()
    expect(screen.getByText('Checkpoint writes avoided')).toBeTruthy()
    expect(screen.queryByText('Durable capture prefix bytes')).toBeNull()
    expect(screen.getByText('Checkpoint work')).toBeTruthy()
  })
  it.each([
    { format: 'quicksave-unix-capture-v4', policy: 'verified_remote_prefix', fresh_source_bytes: 1024,
      replay_local_bytes: 256, replay_remote_bytes: 0, cache_hits: 1, retained_disk_bytes: 512,
      retained_disk_peak: 2048, peak_uploads: 2, chunks_during_upload: 3,
      pack_target_requested: 4096, pack_target_admitted: 2048 },
    { format: 'retry_storage_v4', replay_policy: 'verified_remote_prefix', replay_local_bytes: 0,
      replay_remote_bytes: 512, cache_hits: 0, downloads: 1, disk_charged_bytes: 1024,
      disk_peak_bytes: 2048, disk_reserved_unwritten_bytes: 0, remote_reserved_bytes: 4096 },
    { format: 'retry_storage_v5', replay_policy: 'verified_remote_prefix', replay_local_bytes: 0,
      replay_remote_bytes: 0, disk_charged_bytes: 0, remote_reserved_bytes: 0 },
  ])('renders actual retry fields and remote cost caveats for $format', (retry_storage) => {
    const item = normalizeActivity({ ...activity, diagnostics: { retry_storage } })
    expect(item.diagnostics).toEqual({ retry_storage })
    const { rerender } = render(<OperationDetails item={item} />)
    fireEvent.click(screen.getByText('Pipeline diagnostics'))
    expect(screen.getByRole('region', { name: 'Retry storage diagnostics' })).toBeTruthy()
    expect(screen.getByText(/Reported retry policy: verified remote-prefix replay/)).toBeTruthy()
    expect(screen.getByText(/Remote requests and provider egress charges may occur/)).toBeTruthy()
    expect(screen.getByText(retry_storage.format)).toBeTruthy()
    for (const key of Object.keys(retryStorageCounters) as (keyof typeof retryStorageCounters)[]) {
      const row = screen.queryByText(retryStorageCounters[key][0])
      if (key in retry_storage) expect(row).toBeTruthy()
      else expect(row).toBeNull()
    }
    expect(screen.getByText(/Pack targets are not quota limits/)).toBeTruthy()
    expect(screen.getByText(/not durable completion/)).toBeTruthy()
    expect(screen.queryByRole('alert')).toBeNull()
    rerender(<OperationDetails item={normalizeActivity({ ...activity, diagnostics: {
      retry_storage: { replay_local_bytes: 0, replay_remote_bytes: 0, remote_reserved_bytes: 0 },
    } })} />)
    expect(screen.getByText('Pipeline diagnostics').closest('details')?.open).toBe(true)
    for (const label of ['Local replay bytes read', 'Remote replay bytes received', 'Remote replay network bytes reserved']) {
      expect(screen.getByText(label).nextElementSibling?.textContent).toBe('0 B')
    }
    expect(screen.queryByText(/Reported retry policy:/)).toBeNull()
    expect(screen.getByText(/Retry policy not reported/)).toBeTruthy()
    expect(screen.queryByText('Replay downloads started')).toBeNull()
    expect(screen.queryByRole('button')).toBeNull()
  })
  it('renders every periodic numeric field and nested limit using only its reported schema', () => {
    const retry_storage = Object.fromEntries(Object.keys(retryStorageCounters).map((key) => [key, 0]))
    const { rerender } = render(<OperationDetails item={normalizeActivity({ ...activity, diagnostics: { retry_storage } })} />)
    for (const [label, unit] of Object.values(retryStorageCounters)) {
      expect(screen.getByText(label).nextElementSibling?.textContent).toBe(
        unit === 'bytes' ? '0 B' : unit === 'ms' ? '0 ms' : unit === 'us' ? '0 µs' : '0',
      )
    }
    expect(screen.queryByText('Reported resource waiting')).toBeNull()
    expect(screen.queryByText('Frozen disk limit (Windows)')).toBeNull()
    const limits = Object.fromEntries(Object.keys(retryStorageLimitCounters).map((key) => [key, 0]))
    rerender(<OperationDetails item={normalizeActivity({ ...activity, diagnostics: { retry_storage: { limits } } })} />)
    for (const [label, unit] of Object.values(retryStorageLimitCounters)) {
      expect(screen.getByText(label).nextElementSibling?.textContent).toBe(unit === 'bytes' ? '0 B' : '0')
    }
    expect(screen.queryByText('Frozen disk limit (Unix)')).toBeNull()
    expect(screen.queryByText('Persistent remote replay bytes reserved (Unix)')).toBeNull()
    expect(screen.queryByText('Reported resource waiting')).toBeNull()
  })
  it('renders exact reported replay headroom and working disk metrics without inferring values or blockage', () => {
    const retry_storage = { replay_headroom_bytes: 32, working_disk_limit_bytes: 96, working_disk_reserved_bytes: 64 }
    const item = normalizeActivity({ ...activity, diagnostics: { retry_storage: {
      ...retry_storage, path: '/private/path', error: 'private error', inventory: { id: 'private' },
    } } })
    expect(item.diagnostics).toEqual({ retry_storage })
    const { rerender, container } = render(<OperationDetails item={item} />)
    expect(screen.getByText('Replay disk headroom (Unix)').nextElementSibling?.textContent).toBe('32 B')
    expect(screen.getByText('Working disk limit (Unix)').nextElementSibling?.textContent).toBe('96 B')
    expect(screen.getByText('Working disk bytes reserved (Unix)').nextElementSibling?.textContent).toBe('64 B')
    expect(container.textContent).not.toContain('private')
    expect(screen.queryByText('Reported resource waiting')).toBeNull()
    rerender(<OperationDetails item={normalizeActivity({ ...activity, diagnostics: { retry_storage: {
      replay_headroom_bytes: null, working_disk_limit_bytes: 0, working_disk_reserved_bytes: 0,
    } } })} />)
    expect(screen.queryByText('Replay disk headroom (Unix)')).toBeNull()
    expect(screen.getByText('Working disk limit (Unix)').nextElementSibling?.textContent).toBe('0 B')
    expect(screen.getByText('Working disk bytes reserved (Unix)').nextElementSibling?.textContent).toBe('0 B')
    expect(screen.queryByText('Reported resource waiting')).toBeNull()
  })
  it('shows resource waiting only for an explicit boolean, not a stage, quota comparison or failed state', () => {
    const { rerender } = render(<OperationDetails item={activity} />)
    const sample = (resource_waiting: unknown, waiting_on: unknown) => normalizeActivity({ ...activity, state: 'failed',
      diagnostics: { retry_storage: { resource_waiting, waiting_on, retained_disk_bytes: 4096,
        disk_limit_bytes: 4096, remote_reserved: 8192, remote_limit_bytes: 8192 } } })
    for (const stage of Object.keys(retryWaitingStages) as (keyof typeof retryWaitingStages)[]) {
      rerender(<OperationDetails item={sample(undefined, stage)} />)
      expect(screen.getByText('Reported pending work').nextElementSibling?.textContent).toBe(retryWaitingStages[stage])
      expect(screen.queryByText('Reported resource waiting')).toBeNull()
    }
    for (const resource_waiting of [undefined, null, 0, 1, 'true', 'false']) {
      rerender(<OperationDetails item={sample(resource_waiting, 'retained_disk')} />)
      expect(screen.queryByText('Reported resource waiting')).toBeNull()
    }
    for (const stage of ['retained_disk', 'upload_capacity', 'pack_capacity', '/private/unknown']) {
      rerender(<OperationDetails item={sample(true, stage)} />)
      expect(screen.getByText('Reported resource waiting').nextElementSibling?.textContent).toBe('Yes — some work is waiting; other stages may continue.')
      expect(screen.queryByText('/private/unknown')).toBeNull()
    }
    rerender(<OperationDetails item={sample(false, 'retained_disk')} />)
    expect(screen.getByText('Reported resource waiting').nextElementSibling?.textContent).toBe('No resource wait reported in this sample.')
    expect(screen.queryByRole('alert')).toBeNull()
  })
  it('keeps nullable persistent reservations unknown and capture completion separate from publication', () => {
    const { rerender } = render(<OperationDetails item={normalizeActivity({ ...activity, diagnostics: { retry_storage: {
      remote_reserved: null, checkpoint_healthy: false, capture_complete: true, waiting_on: 'manifest_commit',
    } } })} />)
    expect(screen.queryByText('Persistent remote replay bytes reserved (Unix)')).toBeNull()
    expect(screen.getByText('Reported checkpoint health').nextElementSibling?.textContent).toMatch(/^Unhealthy/)
    expect(screen.getByText('Reported capture complete').nextElementSibling?.textContent).toMatch(/publication and finalization may still be pending/)
    expect(screen.getByText(/not durable completion/)).toBeTruthy()
    expect(screen.queryByText('Native operation completed after finalization.')).toBeNull()
    rerender(<OperationDetails item={normalizeActivity({ ...activity, diagnostics: { retry_storage: {
      remote_reserved: 0, checkpoint_healthy: true, capture_complete: false,
    } } })} />)
    expect(screen.getByText('Persistent remote replay bytes reserved (Unix)').nextElementSibling?.textContent).toBe('0 B')
    expect(screen.getByText('Reported capture complete').nextElementSibling?.textContent).toBe('No')
    expect(screen.getByText('Reported checkpoint health').nextElementSibling?.textContent).toBe('Healthy')
    expect(screen.queryByText('Reported pending work')).toBeNull()
  })
  it('never infers a policy from legacy capture, retry capability, format, counters or failure', () => {
    const { rerender } = render(<OperationDetails item={activity} />)
    for (const diagnostics of [undefined, { capture: { read_bytes: 0 } },
      { retry_storage: { format: 'retry_storage_v5' } }, { retry_storage: { replay_remote_bytes: 100 } }]) {
      rerender(<OperationDetails item={normalizeActivity({ ...activity, state: 'failed', canRetry: true, diagnostics })} />)
      expect(screen.queryByText(/Reported retry policy:/)).toBeNull()
      expect(screen.queryByText(/Remote requests and provider egress charges may occur/)).toBeNull()
      expect(screen.queryByRole('alert')).toBeNull()
    }
  })
  it('defensively sanitizes direct UI input and never displays paths, errors, identifiers or quota guesses', () => {
    const secret = '/private/credential-and-operation-id'
    const diagnostics = { retry_storage: { format: secret, policy: secret, replay_policy: secret,
      error: secret, path: secret, operation_id: secret, quota_blocked: true, blocked_on: 'disk',
      disk_limit: 1, remote_reserved_bytes: 42, replay_local_bytes: 0,
            limits: { disk_bytes: 0, memory_bytes: secret, path: secret, header: { secret } },
            waiting_on: secret, resource_waiting: 1, checkpoint_healthy: 'true', capture_complete: 'false' } }
    const { container } = render(<OperationDetails item={{ ...activity, diagnostics } as unknown as Activity} />)
    expect(container.textContent).not.toContain(secret)
    expect(screen.queryByText('Retry storage format')).toBeNull()
    expect(screen.getByText('Remote replay network bytes reserved').nextElementSibling?.textContent).toBe('42 B')
    expect(screen.getByText(/Retry policy not reported/)).toBeTruthy()
    expect(screen.getByText('Frozen disk limit (Windows)').nextElementSibling?.textContent).toBe('0 B')
    expect(screen.queryByText('Frozen admitted memory limit (Windows)')).toBeNull()
    expect(screen.queryByText('Reported resource waiting')).toBeNull()
    expect(screen.queryByText('Reported pending work')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
  })
  it('does not warn about counters for a submission failure with no transfer evidence', () => {
    render(<OperationDetails item={normalizeActivity({ ...activity, state: 'failed', completedBytes: 0 })} />)
    expect(screen.queryByText(/counters do not prove durable completion/)).toBeNull()
  })
  it('does not equate transfer totals or completed phase with durable completion', () => {
    const item = { ...activity, phase: 'completed', completedBytes: 100, totalBytes: 100 }
    expect(operationPhase(item)).toBe('Finishing worker teardown')
    const { rerender } = render(<OperationDetails item={item} />)
    expect(screen.getByText(/not durable completion/)).toBeTruthy()
    expect(screen.queryByText('Pipeline diagnostics')).toBeNull()
    rerender(<OperationDetails item={{ ...item, state: 'completed' }} />)
    expect(screen.getByText('Native operation completed after finalization.')).toBeTruthy()
    rerender(<OperationDetails item={{ ...item, state: 'failed' }} />)
    expect(screen.getByText(/counters do not prove durable completion/)).toBeTruthy()
    expect(operationPhase({ ...activity, phase: '/private/token' })).toBe('Native work in progress')
    expect(operationPhase({ ...activity, phase: 'capturing_and_uploading' })).toBe('Capturing and transferring')
  })
})
