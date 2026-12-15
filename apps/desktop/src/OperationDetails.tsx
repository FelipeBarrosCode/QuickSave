// SPDX-License-Identifier: GPL-3.0-only
import type { Activity } from './api'
import { bytes, number } from './format'
import { captureCounters, deletionCounters, normalizeOperationDiagnostics, restoreCounters, retryStorageCounters,
  retryStorageLimitCounters, retryWaitingStages } from './operationDiagnostics'

const phases: Record<string, string> = {
  queued: 'Queued', snapshotting: 'Capturing stable files', hashing: 'Hashing files',
  capture_and_upload: 'Capturing and transferring', capturing_and_uploading: 'Capturing and transferring',
  packing: 'Packing', packing_and_uploading: 'Packing and transferring', uploading: 'Transferring',
  downloading: 'Downloading', restoring: 'Restoring', verifying: 'Verifying',
  verifying_packs: 'Verifying uploaded packs', publishing_manifest: 'Publishing manifest',
  publishing_catalog: 'Publishing catalog', committing: 'Committing',
  syncing: 'Syncing files', finalizing: 'Finalizing', completed: 'Finishing worker teardown',
  preparing: 'Preparing', scanning: 'Scanning', capturing: 'Capturing stable files',
  publishing: 'Publishing', releasing_repository: 'Releasing repository',
  reconciling: 'Reconciling', durable_finalization_required: 'Durable finalization required',
  native_status_unavailable: 'Native status unavailable', finalized: 'Finishing worker teardown',
  unpublishing: 'Removing backups from the remote catalog',
  inventory: 'Reading repository inventory',
  validating: 'Validating the deletion plan',
  publishing_deletions: 'Publishing deletion records',
  deleting_metadata: 'Deleting remote backup metadata',
  deleting_packs: 'Deleting reclaimable remote payloads',
}
export function operationPhase(item: Activity): string | undefined {
  if (item.state !== 'running' && item.state !== 'queued') return undefined
  return item.phase ? phases[item.phase] ?? 'Native work in progress' : undefined
}

function Counters({ values, fields }: {
  values: Record<string, unknown>
  fields: Record<string, readonly [string, string]>
}) {
  return <dl>{Object.entries(fields).map(([key, [label, unit]]) => {
    const value = values[key]
    if (typeof value !== 'number') return null
    return <div key={key}><dt>{label}</dt><dd>{unit === 'bytes' ? bytes(value)
      : unit === 'us' ? `${number(value)} µs` : unit === 'ms' ? `${number(value)} ms` : number(value)}</dd></div>
  })}</dl>
}
export function OperationDetails({ item }: { item: Activity }) {
  const diagnostics = normalizeOperationDiagnostics(item.diagnostics)
  const retry = diagnostics?.retry_storage
  const storage = item.kind === 'upload' || item.kind === 'download' || item.kind === 'autosave'
  const hasCounters = diagnostics !== undefined ||
    [item.completedBytes, item.totalBytes, item.completedFiles, item.totalFiles].some((value) => (value ?? 0) > 0)
  return <>
    {storage && (item.state === 'completed' || item.state === 'running' || item.state === 'queued' || hasCounters) && <p className="muted">{item.state === 'completed'
      ? 'Native operation completed after finalization.'
      : item.state === 'running' || item.state === 'queued'
        ? 'Transferred or processed bytes are not durable completion. Verification, publication and worker finalization may still be pending.'
        : 'Operation stopped; reported counters do not prove durable completion.'}</p>}
    {item.kind === 'download' && item.state === 'completed' && diagnostics?.readiness &&
      <p>{diagnostics.readiness === 'files_only'
        ? 'Files restored. This backup does not establish a complete application.'
        : 'Application layout restored. Signatures and dependencies have not been verified for launch.'}</p>}
    {diagnostics && <details className="operation-diagnostics">
      <summary>Pipeline diagnostics</summary>
      <p className="muted">Reported native diagnostics only. Missing measurements are not zero. Stage times may overlap and are not transfer rates.</p>
      {diagnostics.capture && <section aria-label="Capture diagnostics">
        <h4>Local capture</h4>
        <Counters values={diagnostics.capture} fields={captureCounters} />
        <p className="muted">Capture and reuse bytes are not network bytes or chunk counts. Staged capture bytes do not mean the backup is committed. Worker and queue counts describe the reported snapshot, not completion.</p>
      </section>}
      {retry && <section aria-label="Retry storage diagnostics">
        <h4>{retry.restart_only ? 'Fresh-start capture storage' : 'Retry storage'}</h4>
        <p className="muted">{retry.restart_only
          ? 'Fresh-start capture: intermediate progress stays in memory. After failure, start a new Upload from the current selection. Ownership and publication records remain durable.'
          : retry.policy === 'verified_remote_prefix' || retry.replay_policy === 'verified_remote_prefix'
          ? 'Reported retry policy: verified remote-prefix replay. Remote requests and provider egress charges may occur when replaying previously uploaded data.'
          : 'Retry policy not reported. Replay counters or format alone do not establish a remote-prefix policy.'}</p>
        {retry.format && <dl><div><dt>Retry storage format</dt><dd>{retry.format}</dd></div></dl>}
        <Counters values={retry} fields={retryStorageCounters} />
        {retry.limits && <Counters values={retry.limits} fields={retryStorageLimitCounters} />}
        <dl>
          {retry.resource_waiting !== undefined && <div><dt>Reported resource waiting</dt><dd>{retry.resource_waiting
            ? 'Yes — some work is waiting; other stages may continue.'
            : 'No resource wait reported in this sample.'}</dd></div>}
          {retry.waiting_on && <div><dt>Reported pending work</dt><dd>{retryWaitingStages[retry.waiting_on]}</dd></div>}
          {retry.capture_complete !== undefined && <div><dt>Reported capture complete</dt><dd>{retry.capture_complete
            ? 'Yes — publication and finalization may still be pending.' : 'No'}</dd></div>}
          {retry.checkpoint_healthy !== undefined && <div><dt>Reported checkpoint health</dt><dd>{retry.checkpoint_healthy
            ? 'Healthy' : 'Unhealthy — persistent reservation accounting may be unavailable.'}</dd></div>}
        </dl>
        <p className="muted">Local replay and remote replay are separate measurements, not new source reads. Disk ledger values and network reservations are accounting values, not physical disk usage or billed egress totals. Pack targets are not quota limits. Only reported limits are shown; missing limits are unknown. Resource waiting requires an explicit native boolean, not a pending-work label or usage reaching a limit. It does not establish disk-full, network starvation or provider revocation.</p>
        <p className="muted">Persistent remote reservations survive reopen; live replay and download measurements reset. Observed download stream bytes can include failed attempts, not all provider traffic. A missing persistent reservation is not zero. Capture completion and durable prefix bytes do not prove publication or operation completion.</p>
      </section>}
      {diagnostics.deletion && <section aria-label="Deletion diagnostics">
        <h4>Cloud deletion</h4>
        <Counters values={diagnostics.deletion} fields={deletionCounters} />
      </section>}
      {diagnostics.restore && <section aria-label="Restore diagnostics">
        <h4>Restore pipeline</h4>
        <Counters values={diagnostics.restore} fields={restoreCounters} />
      </section>}
    </details>}
  </>
}
