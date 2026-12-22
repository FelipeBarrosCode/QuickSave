// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useRef, useState } from 'react'
import {
  api, normalizeUploadBatchPreview, safeError,
  type BatchReference, type BatchStatus, type Provider, type UploadBatchPlan, type UploadBatchPreview,
} from './api'
import { bytes, number } from './format'
import { Icon } from './Icon'
import { Button, Dialog, InlineError } from './ui'
import { POLL_INTERVAL_MS, type QuickSave } from './useQuickSave'

type SelectedApp = { id: string; name: string }
const inventoryBlockNotes = {
  scanning: 'Group uploads will be available when the scan finishes.',
  reconciliation: 'Refresh app tracking before uploading a group.',
  partial: 'Choose apps individually while some apps need attention.',
  unverified: 'Group uploads are paused until the app list is ready.',
}
const usable = (model: QuickSave) => model.ready && !model.busy

function UploadBatchDialog({ preview, providerName, selected, model, blocked, onClose, onUploaded }: {
  preview: UploadBatchPreview; providerName: string; selected: SelectedApp[] | null
  model: QuickSave; blocked: boolean; onClose: () => void; onUploaded: () => void
}) {
  const [consumed, setConsumed] = useState(false)
  async function upload() {
    if (consumed || blocked) return
    setConsumed(true)
    const result = await model.run('upload_all', { planSetId: preview.planSetId })
    if (result !== undefined) { onUploaded(); onClose() }
  }
  const names = preview.sampleNames ?? selected?.slice(0, 16).map((item) => item.name)
  return <Dialog title="Review batch upload" busy={!!model.busy} onClose={onClose}>
    <div className="delete-summary"><strong>{number(preview.softwareCount)} {preview.softwareCount === 1 ? 'item' : 'items'} · {selected ? 'Your selection' : 'All items assigned to this provider'}</strong>
      <span className="truncate" title={providerName}>Upload to {providerName}</span>
      {preview.fileCount !== undefined && <span>{number(preview.fileCount)} files</span>}
      {preview.logicalBytes !== undefined && <span>{bytes(preview.logicalBytes)}</span>}
    </div>
    <p className="preview-metric muted">QuickSave checks each item when its upload starts. Your local files stay on this device.</p>
    {!!names?.length && <details className="dependency-list" open><summary>Included items ({names.length})</summary>
      <ul>{names.map((name, index) => <li key={index} className="truncate" title={name}>{name}</li>)}</ul>
      {preview.softwareCount > names.length && <p className="muted">Showing {number(names.length)} of {number(preview.softwareCount)} items.</p>}
    </details>}
    {consumed && !model.busy && <p className="error-text">This plan has been submitted. Close and create a fresh preview before trying again.</p>}
    {blocked && <p className="muted">Some apps in this plan are no longer available for upload. Close and review the selection again.</p>}
    <div className="modal-actions"><Button variant="secondary" disabled={!!model.busy} onClick={onClose}>Cancel</Button>
      <Button icon="backup" disabled={!usable(model) || consumed || blocked} onClick={() => { void upload() }}>Start upload</Button></div>
  </Dialog>
}

export function UploadBatchControls({ model, selected, inventoryBlock, provider, chosenId, onChoose, onConnect, hasOtherDefaults, onUploaded, onClear }: {
  model: QuickSave; selected: SelectedApp[]; inventoryBlock: keyof typeof inventoryBlockNotes | null
  provider?: Provider; chosenId: string | null; onChoose: (id: string) => void; onConnect: () => void
  hasOtherDefaults: boolean
  onUploaded: () => void; onClear: () => void
}) {
  // Only the native preview knows the full set assigned to this provider.
  const allBlocked = inventoryBlock !== null
  const selectedBlocked = allBlocked && inventoryBlock !== 'partial'
  const { connectedProviders: providers, writableProviders: writable } = model
  const [review, setReview] = useState<{
    preview: UploadBatchPreview; providerName: string; selected: SelectedApp[] | null
  } | null>(null)
  async function previewUpload(all: boolean) {
    if (!usable(model) || !provider || provider.kind === 'faststore' || provider.readOnly || (all ? allBlocked : selectedBlocked || !selected.length)) return
    const requested = all ? null : selected.map((item) => ({ ...item }))
    const plan: UploadBatchPlan = {
      providerId: provider.id, ...(requested ? { softwareIds: requested.map((item) => item.id) } : {}),
    }
    const providerName = provider.name
    const response = await model.run('preview_upload_all', plan)
    if (response === undefined) return
    try {
      const preview = normalizeUploadBatchPreview(response, plan)
      if (preview.selection && preview.selection !== (all ? 'all_approved_apps' : 'selected_apps')) {
        throw new Error('The native frozen app selection does not match this batch.')
      }
      setReview({ preview, providerName, selected: requested })
    } catch (reason) { model.reportError(reason) }
  }
  const disabled = !usable(model) || !provider || provider.kind === 'faststore' || provider.readOnly
  return <section className="card batch-controls" aria-label="Batch upload">
    <div className="section-heading">
      <label className="batch-provider"><Icon name="cloud" size={22} /><span>Upload to</span>
        <select value={provider?.id ?? chosenId ?? ''} disabled={!usable(model) || !writable.length}
          onChange={(event) => { onChoose(event.target.value); onClear() }}>
          <option value="" disabled>Choose cloud storage</option>
          {chosenId && !provider && <option value={chosenId} disabled>Storage unavailable</option>}
          {writable.map((item) => <option value={item.id} key={item.id}>{item.name}</option>)}
        </select>
      </label>
      <div className="row-actions">
        {!writable.length && <Button variant="secondary" icon="plus" disabled={!usable(model) || model.dashboard?.cloudConnectionsDisabled} onClick={onConnect}>Connect providers</Button>}
        {!!selected.length && <button className="text-button" type="button" disabled={!usable(model)} onClick={onClear}>Clear selection</button>}
        <Button icon="backup" variant={selected.length ? 'secondary' : 'primary'} disabled={disabled || allBlocked}
          onClick={() => { void previewUpload(true) }}>Preview all uploads</Button>
        {selected.length > 0 && <Button icon="backup" disabled={disabled || selectedBlocked}
          onClick={() => { void previewUpload(false) }}>Preview selected ({number(selected.length)})</Button>}
      </div>
    </div>
    <p className="muted">{!writable.length ? providers.length
      ? providers.every(item => item.kind === 'faststore')
        ? 'FastStore uploads are unavailable. Connect another provider to upload.'
        : 'Your storage is read-only. Open Connect providers and choose Enable uploads.'
      : 'Connect cloud storage to start uploading.'
      : !provider ? 'Choose where you want to save your backups.'
      : provider.kind === 'faststore' ? 'Use Upload on an individual app or folder. Batch uploads and Autosave are unavailable.'
      : inventoryBlock ? inventoryBlockNotes[inventoryBlock]
      : 'The preview includes all eligible apps and folders assigned here, even outside your search.'}</p>
    {hasOtherDefaults && <p className="muted">Open an app to change its default for group uploads and Autosave.</p>}
    {review && <UploadBatchDialog key={review.preview.planSetId} preview={review.preview}
      providerName={review.providerName} selected={review.selected} model={model}
      blocked={provider?.id !== review.preview.providerId || (review.selected ? selectedBlocked || review.selected.some((app) => !selected.some((current) => current.id === app.id)) : allBlocked)}
      onClose={() => setReview(null)} onUploaded={onUploaded} />}
  </section>
}

function finished(status: BatchStatus): boolean {
  return ['completed', 'failed', 'cancelled', 'interrupted'].includes(status.state) && status.shutdownBlocked === false
}

export function useBatchStatus(reference: BatchReference) {
  const [status, setStatus] = useState<BatchStatus | null>(null)
  const [issue, setIssue] = useState<string | null>(null)
  const [round, setRound] = useState(0)
  const pending = useRef<{ key: string; request: Promise<BatchStatus> } | null>(null)
  useEffect(() => {
    let disposed = false
    let errors = 0
    let timer: ReturnType<typeof setTimeout> | undefined
    async function poll() {
      if (disposed) return
      try {
        const key = `${reference.planSetId}/${reference.operationId}`
        if (!pending.current || pending.current.key !== key) {
          const request = api.batchStatus(reference.planSetId, reference.operationId)
          pending.current = { key, request }
          void request.finally(() => {
            if (pending.current?.request === request) pending.current = null
          }).catch(() => {})
        }
        const next = await pending.current.request
        if (disposed) return
        errors = 0; setStatus(next); setIssue(null)
        if (finished(next)) return
      } catch (reason) {
        if (disposed) return
        errors += 1
        setIssue(`Batch status is unavailable. Native work may still be running. ${safeError(reason)}`)
        if (errors >= 3) return
      }
      if (!disposed) timer = setTimeout(() => { void poll() }, POLL_INTERVAL_MS)
    }
    void poll()
    return () => { disposed = true; if (timer !== undefined) clearTimeout(timer) }
  }, [reference.planSetId, reference.operationId, round])
  return { status, issue, refresh: () => { setIssue(null); setRound((value) => value + 1) } }
}

function BatchActivityRow({ reference, model }: { reference: BatchReference; model: QuickSave }) {
  const { status, issue, refresh } = useBatchStatus(reference)
  async function control(action: 'cancel') {
    const result = await model.run(action, { operationId: reference.operationId })
    if (result !== undefined) refresh()
  }
  return <li className="batch-activity-row">
    <details>
      <summary><strong>App batch upload</strong><span className="activity-state">{status?.state ?? 'Status unknown'}</span>
        {status && status.childCount !== undefined && <span className="muted">{number(status.completed ?? null)} / {number(status.childCount)} apps completed</span>}</summary>
      <div className="batch-activity-details">
        <dl className="backup-identities">
          <div><dt>Original operation</dt><dd className="truncate" title={reference.operationId}>{reference.operationId}</dd></div>
          <div><dt>Frozen plan set</dt><dd className="truncate" title={reference.planSetId}>{reference.planSetId}</dd></div>
        </dl>
        {status && <>
          {status.childCount !== undefined ? <p className="muted">{number(status.jobCount ?? null)} jobs · {number(status.active ?? null)} active · {number(status.notStarted ?? null)} not started · {number(status.failed ?? null)} failed · {number(status.cancelled ?? null)} cancelled · {number(status.interrupted ?? null)} interrupted · {number(status.unknown ?? null)} unknown · {number(status.awaitingFinalization ?? null)} awaiting finalization</p>
            : <p className="muted">Native job totals not reported yet.</p>}
          {status.progress.length > 0 && <ul className="batch-progress">{status.progress.map((progress, index) => <li key={index}>
            <span>{progress.phase}: {number(progress.completed)}{progress.total !== undefined ? ` / ${number(progress.total)}` : ''} {progress.unit}</span>
            <span className="muted"> · {number(progress.reportingChildren)} reporting apps</span>
          </li>)}</ul>}
          {status.cancelRequested && <p className="muted">Native cancellation requested; waiting for original workers to drain.</p>}
          {status.shutdownBlocked && <p className="muted">Native work has not drained. Keep QuickSave open.</p>}
        </>}
        {issue && <InlineError message={issue} onRetry={refresh} />}
        {status?.canCancel && !status.cancelRequested && <div className="row-actions">
          <Button variant="secondary" disabled={!usable(model)}
            onClick={() => { void control('cancel') }}>Cancel original app batch</Button>
        </div>}
      </div>
    </details>
  </li>
}

export function BatchActivityList({ model }: { model: QuickSave }) {
  const [showAll, setShowAll] = useState(false)
  if (!model.batches.length) return null
  return <section className="activity-section" aria-label="Batch uploads">
    <div className="section-heading"><h2>App batch activity</h2>
      {model.batches.length > 3 && <button className="text-button" type="button" onClick={() => setShowAll(!showAll)}>
        {showAll ? 'Show fewer batches' : `Show batches (${model.batches.length})`}</button>}
    </div>
    <ul className="activity-list card">{model.batches.slice(0, showAll ? 64 : 3).map((reference) =>
      <BatchActivityRow key={reference.planSetId} reference={reference} model={model} />)}</ul>
  </section>
}
