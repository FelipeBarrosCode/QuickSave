// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import {
  api, chooseFiles, chooseFolder, MAX_APP_SELECTION, normalizeDeletePreview, normalizeRestorePreview, record, safeError, terminal,
  type Activity, type AppTracking, type Bundle, type CatalogPage, type DeletePreview, type Provider, type RestoreMode,
  type RestorePlan, type RestorePreview, type Software,
} from './api'
import { bytes, date, number } from './format'
import { FileBrowser } from './FileBrowser'
import { OperationDetails, operationPhase } from './OperationDetails'
import { BatchActivityList, UploadBatchControls } from './BatchUpload'
import { backupScope, BundleCoverageNote, BundleIdentities, CatalogFreshnessNote, PendingDeletions } from './CatalogDetails'
import { Icon, type IconName } from './Icon'
import { ProviderDialog } from './ProviderDialog'
import { Button, Dialog, InlineError } from './ui'
import { useQuickSave, type QuickSave } from './useQuickSave'
import { VaultStartupGate } from './VaultStartupGate'

type Page = 'overview' | 'backup' | 'restore'
const pages: { id: Page; label: string; icon: IconName }[] = [
  { id: 'overview', label: 'Overview', icon: 'overview' },
  { id: 'backup', label: 'Backup', icon: 'backup' },
  { id: 'restore', label: 'Restore', icon: 'restore' },
]
const softwareStatus: Record<Software['status'], string> = {
  needs_backup: 'Needs backup', saved: 'Saved', checking: 'Checking',
  uploading: 'Uploading', error: 'Error', not_tracked: 'Not tracked',
}
const sourceActionsLocked = (software: Software) => software.verificationPending || software.startupReadOnly
const canSelectSource = (software: Software) => software.tracked && !sourceActionsLocked(software) && software.fullScopeCaptureBlocked !== true
const partialCaptureNote = 'Only individual files can be backed up. Open the app to choose files.'
const hasIndexedLabel = (software: Software) => software.startupReadOnly || (software.localIndexReady && software.status === 'checking')
const softwareStatusLabel = (software: Software) => hasIndexedLabel(software) ? 'Indexed' : softwareStatus[software.status]
const trackingPartiallyReady = (tracking: AppTracking | null) => tracking?.state === 'ready'
  && !tracking.scanning && tracking.incomplete === true && tracking.phase === 'reconciliation_required'
const trackingFailed = (tracking: AppTracking | null) => tracking?.state === 'error' || tracking?.state === 'failed'
  || (!!tracking?.error && !trackingPartiallyReady(tracking))
const inventoryNeedsReconciliation = (tracking: AppTracking | null) =>
  tracking?.scanning === false && (tracking.phase === 'reconciliation_required' || trackingFailed(tracking))
const canShowSource = (software: Software, scanning: boolean) => software.tracked && !sourceActionsLocked(software)
  && (!scanning || software.manualUploadReady === true || software.status === 'uploading')
const PAGE_SIZE = 20
const canUse = (model: QuickSave) => model.ready && !model.busy
const restoreModes: Record<RestoreMode, string> = { create_new: 'Create new files', merge: 'Merge folders', replace: 'Replace existing files' }
const restoreModeHints: Record<RestoreMode, string> = {
  create_new: 'Choose an empty folder to keep your existing files separate.',
  merge: 'Add missing files to existing folders. QuickSave stops if files conflict.',
  replace: 'Review which files will be overwritten before you restore.',
}
const trackingPhaseLabels: Record<NonNullable<AppTracking['phase']>, string> = {
  authorizing_policy: 'Checking permissions',
  discovering_verified_roots: 'Finding apps',
  validating_inventory: 'Checking apps',
  materializing_real_file_indices: 'Finding app files',
  verifying_saved_indices: 'Checking saved apps',
  registering_saved_indices: 'Updating your app list',
  saved_index_check_complete: 'Finished checking apps',
  inventory_ready: 'Your apps are ready',
  provider_diagnostics_only: 'App checks paused',
  indexed: 'App list updated',
  reconciliation_required: 'Some apps need attention',
}

function Brand() {
  return <div className="brand" aria-label="QuickSave">
    <span className="brand-mark" aria-hidden="true">
      <svg width="27" height="28" viewBox="0 0 27 28" fill="none">
        <path d="M5 3h7v7H5V3Zm10 0h7v7h-7V3ZM5 13h7v7H5v-7Z" fill="currentColor" />
        <path d="m15 13 9 9-5 5-9-9 5-5Z" fill="currentColor" />
      </svg>
    </span><span>QuickSave<span className="brand-period">.</span></span>
  </div>
}

function Hills() {
  return <svg aria-hidden="true" className="hills" viewBox="0 0 300 154" fill="none">
    <circle cx="194" cy="59" r="37" fill="#f6df99" />
    <path d="M55 60h85a14 14 0 0 0-17-13 22 22 0 0 0-41 3A20 20 0 0 0 55 60Zm171-23h56a11 11 0 0 0-13-9 15 15 0 0 0-29 2 14 14 0 0 0-14 7" fill="#fffef6" />
    <path d="M0 154c54-5 103-84 173-67 55 13 68-24 127-26v93" fill="#c4dbab" />
    <path d="M17 154c26-7 45-45 81-51 47-7 74 19 113 13 42-7 55-21 89-21v59" fill="#8aba91" />
    <path d="M85 154c31-25 83-15 125-38 38-21 66-15 90-27v65" fill="#568e72" />
    <path d="M111 154c28-13 63-10 82-19 14-7-7-9 18-19-10 10 13 9 4 19-9 9-45 11-53 19" fill="#f6f2cb" />
    <path d="m59 133 16-30h-7l13-25 14 25h-8l17 30zm18 0h8v11h-8zm163 2 20-37h-10l18-34 18 34h-10l20 37zm24 0h8v12h-8z" fill="#2b6451" />
    <path d="M0 154c31-3 54-31 106-19l57 19zm172 0c55-30 91-11 128-36v36" fill="#254f40" />
  </svg>
}

function Overview({ model, onConnect, navigate, destination }: {
  model: QuickSave; onConnect: () => void; navigate: (page: Page) => void; destination?: Provider
}) {
  const summary = model.dashboard?.summary
  const verificationPaused = model.tracking?.phase === 'provider_diagnostics_only'
  const needing = useMemo(() => verificationPaused ? [] : model.trackedSources.filter((software) =>
    canShowSource(software, !!model.tracking?.scanning) && software.status === 'needs_backup'
  ), [model.trackedSources, model.tracking?.scanning, verificationPaused])
  const connections = model.connectedProviders
  return <div className="page-stack">
    <div className="overview-grid">
      <section className="card backup-summary">
        <Hills />
        <div><span className="muted">{verificationPaused ? 'Backup status not checked' : 'Needs backup'}</span>
          <strong className="summary-count">{summary && !verificationPaused ? number(summary.needsBackup) : '—'}</strong>
          <Button icon="backup" onClick={() => navigate('backup')}>Go to backup</Button>
        </div>
      </section>
      <section className="card overview-providers">
        <div className="section-heading"><h2>Cloud providers</h2><Icon name="cloud" size={24} /></div>
        <p className="connection-total">{summary ? `${number(connections.length)} connected` : 'No connections loaded'}</p>
        <p className="muted truncate">{connections.map((provider) => provider.name).join(', ') || 'Connect cloud storage to save your backups.'}</p>
        <Button icon="plus" variant="secondary" disabled={!canUse(model) || model.dashboard?.cloudConnectionsDisabled === true} onClick={onConnect}>Connect providers</Button>
      </section>
    </div>
    {needing.length > 0 && <section><div className="section-heading overview-heading"><h2>Ready to back up</h2>
      <button type="button" className="text-button" onClick={() => navigate('backup')}>View all <Icon name="arrow" size={16} /></button></div>
      <ul className="overview-software card">{needing.slice(0, 5).map((software) => <li key={software.id}>
      <Icon name={software.attribution === 'unassigned' ? 'folder' : 'monitor'} size={20} />
      <strong className="truncate" title={software.name}>{software.name}</strong>
      <span className="status-label status-needs_backup">
        {softwareStatusLabel(software)}</span>
    </li>)}</ul></section>}
    {(!model.tracking?.enabled || model.tracking.scanning || model.trackingError || model.trackingPollIssue
      || trackingFailed(model.tracking) || model.tracking.refreshRecommended === true
      || (model.tracking.state === 'ready' && model.trackedSoftware.some((app) => app.refreshRecommended === true))
      || model.tracking.incomplete || !!model.tracking.diagnostics.length
      || (model.dashboard && model.trackedSoftware.length === 0)) && <TrackingPanel model={model} destination={destination} />}
  </div>
}

function ActivityRow({ item, model }: { item: Activity; model: QuickSave }) {
  const completionNote = useId()
  const metric = item.completedBytes !== undefined
    ? `${bytes(item.completedBytes)}${item.totalBytes !== undefined ? ` / ${bytes(item.totalBytes)}` : ''}`
    : item.completedFiles !== undefined
      ? `${number(item.completedFiles)}${item.totalFiles !== undefined ? ` / ${number(item.totalFiles)}` : ''} files`
      : null
  const hasProgress = !terminal(item.state) && item.totalBytes !== undefined && item.totalBytes > 0
    && item.completedBytes !== undefined && item.completedBytes <= item.totalBytes
  return <li className={`activity-row activity-${item.state}`}>
    <details>
      <summary>
        <Icon name={item.kind === 'download' ? 'download' : item.kind === 'delete' ? 'trash'
          : item.kind === 'connect' ? 'cloud' : 'backup'} size={18} />
        <strong className="truncate" title={item.name}>{item.name}</strong>
        <span className="activity-state">{item.completionOnly ? 'Verification needed' : operationPhase(item) ?? item.state}</span>
        {metric && <span className="activity-metric">{metric}</span>}
        <Icon name="chevron" size={15} />
      </summary>
      {hasProgress && <progress aria-label={`${item.name} bytes`} max={item.totalBytes} value={item.completedBytes} />}
      <div className="activity-details">
        <dl>
          <div><dt>Action</dt><dd>{item.kind}</dd></div>
          {operationPhase(item) && <div><dt>Phase</dt><dd>{operationPhase(item)}</dd></div>}
          {item.startedAt && <div><dt>Started</dt><dd>{date(item.startedAt)}</dd></div>}
          {item.completedFiles !== undefined && <div><dt>Files</dt>
            <dd>{number(item.completedFiles)}{item.totalFiles !== undefined ? ` / ${number(item.totalFiles)}` : ''}</dd></div>}
          <div><dt>Operation</dt><dd className="truncate" title={item.id}>{item.id}</dd></div>
        </dl>
        <OperationDetails item={item} />
        {item.error && <p className="error-text">{item.error}</p>}
        {item.completionOnly && <p className="muted" id={completionNote}>
          Verify the existing backup and update QuickSave’s local record. No files will be uploaded.
        </p>}
        <div className="row-actions">
          {item.canCancel && !terminal(item.state) && <Button variant="secondary" disabled={!canUse(model)}
            onClick={() => { void model.run('cancel', { operationId: item.id }) }}>Cancel operation</Button>}
          {item.canRetry && item.completionOnly && terminal(item.state) && <Button variant="secondary" disabled={!canUse(model)}
            aria-describedby={completionNote}
            onClick={() => { void model.run('retry', { operationId: item.id }) }}>
            Verify completed backup
          </Button>}
          {item.kind === 'download' && item.canRecover && (item.state === 'failed' || item.state === 'interrupted')
            && <Button variant="secondary" disabled={!canUse(model)}
              onClick={() => { void model.run('recover_restore', { operationId: item.id }) }}>Recover original restore</Button>}
        </div>
      </div>
    </details>
  </li>
}

function ActivityList({ model }: { model: QuickSave }) {
  const [showAll, setShowAll] = useState(false)
  const ordered = model.activity.filter((item) => !item.planSetId && !model.batches.some((batch) => batch.operationId === item.id))
    .sort((a, b) => Number(terminal(a.state)) - Number(terminal(b.state)))
  if (!ordered.length && !model.pollIssue) return null
  return <section className="activity-section" aria-label="Activity">
    <div className="section-heading"><h2>Activity</h2>
      {ordered.length > 3 && <button className="text-button" type="button" onClick={() => setShowAll(!showAll)}>
        {showAll ? 'Show less' : `Show all (${ordered.length})`}</button>}
    </div>
    {model.pollIssue && <InlineError message={model.pollIssue} onRetry={model.resumePolling} />}
    <ul className="activity-list card">{ordered.slice(0, showAll ? 128 : 3).map((item) => <ActivityRow key={item.id} item={item} model={model} />)}</ul>
  </section>
}

const unverifiedLauncherCodes = new Set([
  'desktop_metadata_unverified', 'desktop_executable_unverified', 'desktop_runtime_not_proven',
])

function TrackingDiagnosticList({ diagnostics }: { diagnostics: AppTracking['diagnostics'] }) {
  return <ul>{diagnostics.map((diagnostic, index) => <li key={index}>
    {(diagnostic.name || diagnostic.appId) && <strong className="truncate" title={diagnostic.name ?? diagnostic.appId}>
      {diagnostic.name ?? diagnostic.appId}</strong>}
    <p className="muted">{diagnostic.message}</p>
    {diagnostic.path && <span className="truncate muted" title={diagnostic.path}>{diagnostic.path}</span>}
  </li>)}</ul>
}

function TrackingDiagnostics({ diagnostics }: { diagnostics: AppTracking['diagnostics'] }) {
  const [open, setOpen] = useState(false)
  const [launchersOpen, setLaunchersOpen] = useState(false)
  if (!diagnostics.length) return null
  const launchers = diagnostics.filter(({ code }) => code && unverifiedLauncherCodes.has(code))
  const other = diagnostics.filter(({ code }) => !code || !unverifiedLauncherCodes.has(code))
  return <details className="dependency-list" onToggle={(event) => {
    if (event.target === event.currentTarget) setOpen(event.currentTarget.open)
  }}>
    <summary>Discovery diagnostics ({number(diagnostics.length)})</summary>
    {open && <>
      {other.length > 0 && <TrackingDiagnosticList diagnostics={other} />}
      {launchers.length > 0 && <details className="dependency-list" open={launchersOpen}
        onToggle={(event) => setLaunchersOpen(event.currentTarget.open)}>
        <summary>Unverified desktop launchers ({number(launchers.length)})</summary>
        {launchersOpen && <TrackingDiagnosticList diagnostics={launchers} />}
      </details>}
    </>}
  </details>
}

function PartialTrackingWarning({ message }: { message?: string }) {
  return <div className="notice" role="status"><p>
    Some apps couldn’t be checked. You can still back up the apps that are ready.
    {message && <span className="sr-only">{message}</span>}
  </p></div>
}

function TrackingPanel({ model, destination }: { model: QuickSave; destination?: Provider }) {
  const tracking = model.tracking
  if (tracking?.phase === 'provider_diagnostics_only') return <section className="card tracking-panel" aria-label="App tracking">
    <h2>App tracking</h2>
    <p className="muted">App checks are paused for this provider diagnostics launch. Existing indexes are read-only. You can check provider connections or restore existing backups. Restart normally to verify and upload local apps.</p>
  </section>
  const failed = trackingFailed(tracking)
  const partial = trackingPartiallyReady(tracking)
  const emptyScan = !!model.dashboard && model.trackedSoftware.length === 0 && tracking?.enabled && !tracking.scanning
  const defaultProviderId = destination?.id
  const phase = tracking?.phase ? trackingPhaseLabels[tracking.phase] : null
  const refreshRecommended = tracking?.refreshRecommended || model.trackedSoftware.some((app) => app.refreshRecommended)
  return <section className="card tracking-panel" aria-label="App tracking">
    <div className="section-heading">
      <div className="min-width-zero"><h2>App tracking</h2>
        <p className="muted">{!model.native ? 'Open QuickSave desktop to find apps.'
          : !tracking ? 'App tracking status is unavailable.'
            : failed ? 'QuickSave couldn’t finish checking your apps.'
              : !tracking.enabled ? 'Find apps and their files on this device. You choose what to upload.'
              : tracking.scanning ? tracking.totalApps > 0 && tracking.phase !== 'registering_saved_indices'
                ? `Checking apps: ${number(tracking.completedApps)} / ${number(tracking.totalApps)}`
                : `${phase ?? 'Finding apps'}…`
                : emptyScan ? 'No apps are ready yet. Try refreshing or add a folder.'
                : tracking.incomplete ? 'Some apps need attention.'
                : 'QuickSave checks for changes when you back up.'}</p>
      </div>
      {tracking?.enabled
        ? <Button variant="secondary" icon="refresh" disabled={!canUse(model) || tracking.scanning}
          onClick={() => { void model.run('refresh_app_tracking', {}) }}>Refresh app tracking</Button>
        : <Button icon="monitor" disabled={!canUse(model) || !tracking || tracking.scanning}
          onClick={() => { void model.run('enable_app_tracking', {
            enabled: true, ...(defaultProviderId ? { defaultProviderId } : {}),
            roles: tracking?.platform === 'windows' ? ['save', 'config'] : ['installation', 'save', 'config', 'runtime'],
          }) }}>Enable app tracking</Button>}
    </div>
    {tracking?.scanning && (tracking.totalApps > 0 && tracking.phase !== 'registering_saved_indices'
      ? <progress aria-label="Apps checked" max={tracking.totalApps} value={tracking.completedApps} />
      : <progress aria-label="App scan progress" />)}
    {tracking?.scanning && tracking.currentApp && <p className="muted truncate">Current app: {tracking.currentApp}</p>}
    {partial && <PartialTrackingWarning message={tracking?.error} />}
    {failed && <InlineError message={tracking?.error ?? 'Check your file permissions and refresh app tracking.'} />}
    {model.trackingError && <InlineError message={model.trackingError} onRetry={() => { void model.refreshTracking() }} />}
    {model.trackingPollIssue && <InlineError message={model.trackingPollIssue} onRetry={model.resumeTrackingPolling} />}
    {tracking?.enabled && (tracking.diagnostics.length > 0 || tracking.incomplete || failed || tracking.scanning || refreshRecommended)
      && <details className="dependency-list scan-details">
      <summary>Scan details</summary>
      {refreshRecommended && <p className="muted">Refresh app tracking to update the full list.</p>}
      {tracking.phase !== 'verifying_saved_indices' && tracking.phase !== 'registering_saved_indices' && tracking.phase !== 'saved_index_check_complete' && tracking.phase !== 'inventory_ready'
      && (tracking.scanning || tracking.state === 'ready' || failed) && <p className="muted">
        Apps checked: {number(tracking.completedApps)}{tracking.totalApps > 0 ? ` / ${number(tracking.totalApps)}` : ''} · Locally indexed: {tracking.indexedApplications === undefined ? 'Unknown' : number(tracking.indexedApplications)}
      </p>}
      {!tracking.scanning && tracking.state === 'ready' && tracking.phase !== 'inventory_ready' && tracking.discoveredApplications !== undefined
        && tracking.indexedApplications !== undefined && <p className="muted">
          Apps detected in this scan: {number(tracking.discoveredApplications)} · Without an indexed source: {number(tracking.discoveredApplications - tracking.indexedApplications)}
        </p>}
      {tracking.observation?.sourceGraph && <div aria-label="Source DB registration">
        <p className="muted">Source DB registration: {tracking.observation.sourceGraph.incomplete ? 'Incomplete — reconciliation required' : tracking.observation.sourceGraph.sourceIndexedInstances === 0 ? 'No instances registered' : 'Metadata registered'}</p>
        <p className="muted">Registered instances: {number(tracking.observation.sourceGraph.sourceIndexedInstances)} / {number(tracking.observation.sourceGraph.indexedBundles)} · Canonical apps: {number(tracking.observation.sourceGraph.sourceCanonicalApps)} · Metadata nodes: {number(tracking.observation.sourceGraph.sourceIndexedNodes)}</p>
        <p className="muted">Metadata registration is not verified file content, complete coverage, or a saved backup.</p>
        {tracking.observation.sourceGraph.omittedDiagnostics > 0 && <p className="muted">Additional source DB diagnostics omitted: {number(tracking.observation.sourceGraph.omittedDiagnostics)}</p>}
      </div>}
      {tracking.observation?.state === 'unsupported' && <p className="muted">Process observation is unsupported on this platform; source DB registration is independent.</p>}
      {tracking.observation?.state === 'reconciliation_required' && <p className="muted">Native source DB registration or process observation requires reconciliation.</p>}
      {phase && <p className="muted">Scan phase: {phase}</p>}
      <TrackingDiagnostics diagnostics={tracking.diagnostics} />
    </details>}
    {model.ready && !tracking?.scanning && model.trackedSources.some(sourceActionsLocked)
      && <Button variant="ghost" onClick={() => { void model.refresh() }}>Refresh app status</Button>}
  </section>
}

function SourceRow({ software, model, destination, expanded, onExpand, selected, selectionFull, onSelect }: {
  software: Software; model: QuickSave; expanded: boolean; onExpand: () => void
  destination?: Provider
  selected: boolean; selectionFull: boolean; onSelect: (checked: boolean) => void
}) {
  const [preparingUpload, setPreparingUpload] = useState(false)
  const unassigned = software.attribution === 'unassigned'
  const kind = unassigned ? 'source' : 'app'
  const assigned = model.dashboard?.providers.find((item) => item.id === software.providerId)
  const matchesDestination = !!destination && destination.id === software.providerId
  const inProgress = model.activity.some((item) => item.softwareId === software.id && !terminal(item.state))
  const canBrowse = model.ready && software.tracked && !sourceActionsLocked(software)
  const disabled = !canUse(model) || !canBrowse || inProgress || software.status === 'uploading'
  const scanning = model.tracking?.scanning === true
  const statusStyle = hasIndexedLabel(software) ? 'indexed' : software.status
  const mutationDisabled = disabled || scanning
  const fullScopeBlocked = software.fullScopeCaptureBlocked === true
  const noteId = useId()
  const captureNoteId = fullScopeBlocked ? noteId : undefined
  const captureNote = fullScopeBlocked
    ? unassigned ? 'Full-source upload is unavailable. Browse and select files to make a partial backup.' : partialCaptureNote
    : undefined
  const checkingUpload = scanning && software.manualUploadReady !== true
  const manualUploadLocked = disabled || checkingUpload || preparingUpload
  const explicitUploadDisabled = manualUploadLocked || !destination
  const wholeSourceUploadDisabled = explicitUploadDisabled || fullScopeBlocked
  const batchSelectionDisabled = mutationDisabled || !matchesDestination || !canSelectSource(software) || (selectionFull && !selected)
  const autosaveDisabled = mutationDisabled || !assigned || (!software.autosave && (!matchesDestination || fullScopeBlocked))
  const bindingHint = !matchesDestination && destination ? `Set ${destination.name} as the default for group uploads and Autosave.` : undefined
  async function upload(fileIds?: string[]) {
    if (!destination || explicitUploadDisabled || (fileIds === undefined ? fullScopeBlocked : !fileIds.length)) return
    setPreparingUpload(true)
    try {
      await model.run('upload', { softwareId: software.id, providerId: destination.id, ...(fileIds ? { fileIds } : {}) })
    } finally {
      setPreparingUpload(false)
    }
  }
  return <li className="software-item">
    <div className="software-row">
      <div className="software-title">
        <input type="checkbox" aria-label={`Include ${kind} ${software.name} in batch`} checked={selected}
          title={captureNote ?? bindingHint} aria-describedby={captureNoteId} disabled={batchSelectionDisabled}
          onChange={(event) => { if (!batchSelectionDisabled) onSelect(event.target.checked) }} />
        <button className="software-name" type="button" aria-expanded={expanded} onClick={onExpand}
          aria-label={`${expanded && canBrowse ? 'Hide' : 'Browse'} files for ${software.name}`}
          aria-describedby={captureNoteId} disabled={!canBrowse}>
          <Icon name="chevron" size={16} /><Icon name={unassigned ? 'folder' : 'monitor'} size={20} />
          <strong className="truncate" title={software.name}>{software.name}</strong>
        </button>
      </div>
      <span className={`status-label status-${statusStyle}`} title={software.error ?? undefined}>{softwareStatusLabel(software)}</span>
      <span className="source-size">{bytes(software.logicalBytes ?? null)}</span>
      <label className="autosave-control">
        <input type="checkbox" role="switch" aria-label={`Autosave for ${software.name}`}
          checked={software.autosave} disabled={autosaveDisabled}
          title={software.autosave ? `Saving to ${assigned?.name ?? 'your default provider'}` : captureNote ?? bindingHint}
          onChange={(event) => {
            const enabled = event.target.checked
            if (!autosaveDisabled && assigned && (!enabled || !fullScopeBlocked)) void model.run('set_autosave', {
              softwareId: software.id, providerId: assigned.id, enabled,
            })
          }} /><span className="mobile-label">Autosave</span>
      </label>
      <Button variant="secondary" icon="backup" title={captureNote ?? (destination ? `Upload to ${destination.name}` : 'Choose cloud storage first')}
        aria-describedby={captureNoteId}
        disabled={wholeSourceUploadDisabled} onClick={() => { void upload() }}>Upload</Button>
    </div>
    {!matchesDestination && software.autosave && assigned && <p className="software-error muted truncate">
      Autosave is on for {assigned.name}.</p>}
    {preparingUpload && !inProgress && <p className="software-error muted" role="status">
      Preparing upload… Confirm the upload when prompted.
    </p>}
    {captureNote && <p id={captureNoteId} className="software-error muted">{captureNote}</p>}
    {software.error && <p className="software-error error-text">{software.error}</p>}
    {expanded && canBrowse && <>
      <section className="local-inventory" aria-label={`Local inventory for ${software.name}`}>
        {destination && !matchesDestination && !fullScopeBlocked && <div className="default-action">
          <p className="muted">For group uploads and Autosave{assigned ? `, this ${kind} uses ${assigned.name}` : ', choose a default'}.
            {software.autosave && ' Changing it turns off Autosave.'}</p>
          <Button variant="secondary" disabled={mutationDisabled} onClick={() => { void model.run('set_provider', {
            softwareId: software.id, providerId: destination.id,
          }) }}>Use {destination.name} as default</Button>
        </div>}
        <p className="muted">{number(software.fileCount ?? null)} files · {bytes(software.logicalBytes ?? null)}</p>
        {!!software.roots?.length && <ul className="root-list">{software.roots.map((root) => <li key={root.id}>
          <span className="truncate" title={root.path}>{root.path}</span>
          {(root.roles?.length || root.role) && <span className="muted">{root.roles?.join(', ') || root.role}</span>}
          {root.fileCount !== undefined && <span className="muted">{number(root.fileCount)} files</span>}
        </li>)}</ul>}
      </section>
      <FileBrowser key={software.id} label={`Files for ${software.name}`}
        load={(cursor) => api.softwareFiles(software.id, cursor)} disabled={explicitUploadDisabled}
        roots={software.roots} transferLabel="Upload" onTransfer={upload} />
    </>}
  </li>
}

function SourceList({ model, sources, unassigned = false, selected, selectionFull, onSelect, destination }: {
  model: QuickSave; sources: Software[]; unassigned?: boolean; selected: ReadonlyMap<string, string>
  destination?: Provider
  selectionFull: boolean; onSelect: (item: Software, checked: boolean) => void
}) {
  const [expanded, setExpanded] = useState<string | null>(null)
  const [page, setPage] = useState(0)
  const [filter, setFilter] = useState('')
  const list = useRef<HTMLElement>(null)
  function showPage(next: number) {
    setPage(next)
    setExpanded(null)
    if (list.current && list.current.getBoundingClientRect().top < 0) list.current.scrollIntoView({ block: 'start' })
  }
  const matches = useMemo(() => {
    const query = filter.trim().toLocaleLowerCase()
    return sources.filter((item) => item.name.toLocaleLowerCase().includes(query))
  }, [sources, filter])
  const visiblePage = Math.min(page, Math.max(0, Math.ceil(matches.length / PAGE_SIZE) - 1))
  const label = unassigned ? 'Files and folders' : 'Your apps'
  const searchLabel = unassigned ? 'Search files and folders' : 'Search apps'
  return <section className="card software-list" aria-label={label} ref={list}>
    <div className="card-heading source-list-heading">
      <div className="list-title"><h2>{label}</h2><span className="count" aria-live="polite">{number(matches.length)}</span></div>
      <label className="field search-field"><Icon name="search" size={18} />
        <input type="search" aria-label={searchLabel} placeholder={searchLabel} value={filter} maxLength={200}
          onChange={(event) => { setFilter(event.target.value); showPage(0) }} />
      </label>
    </div>
    {matches.length > 0 && <div className="software-columns" aria-hidden="true"><span>Name</span><span>Status</span>
      <span>Size</span><span>Autosave</span><span /></div>}
    {matches.length ? <ul>{matches.slice(visiblePage * PAGE_SIZE, (visiblePage + 1) * PAGE_SIZE).map((item) => <SourceRow
      key={item.id} software={item} model={model} destination={destination} expanded={expanded === item.id}
      selected={canSelectSource(item) && selected.has(item.id)} selectionFull={selectionFull}
      onSelect={(checked) => onSelect(item, checked)}
      onExpand={() => setExpanded(expanded === item.id ? null : item.id)} />)}</ul>
      : <p className="empty-line">{model.loading ? 'Loading…' : filter ? 'No matches. Try a different name.'
        : model.tracking?.scanning ? 'Apps will appear here as soon as they’re ready to upload.'
          : !model.tracking?.enabled ? 'Enable app tracking to find apps on this device.'
            : 'No apps are ready to back up yet.'}</p>}
    {matches.length > PAGE_SIZE && <div className="pagination">
      <span className="muted">Page {visiblePage + 1} of {Math.ceil(matches.length / PAGE_SIZE)}</span>
      <Button variant="ghost" aria-label={unassigned ? 'Previous unassigned sources page' : undefined} disabled={visiblePage === 0}
        onClick={() => showPage(visiblePage - 1)}>Previous</Button>
      <Button variant="ghost" aria-label={unassigned ? 'Next unassigned sources page' : undefined} disabled={(visiblePage + 1) * PAGE_SIZE >= matches.length}
        onClick={() => showPage(visiblePage + 1)}>Next</Button>
    </div>}
  </section>
}

function BackupPage({ model, destination, chosenId, onChoose, onConnect }: {
  model: QuickSave; destination?: Provider; chosenId: string | null; onChoose: (id: string) => void; onConnect: () => void
}) {
  const [selected, setSelected] = useState<Map<string, string>>(new Map())
  const sources = model.trackedSources
  const diagnosticsOnly = model.tracking?.phase === 'provider_diagnostics_only'
  const inventoryBlock = diagnosticsOnly ? 'unverified' : model.tracking?.scanning ? 'scanning'
    : trackingPartiallyReady(model.tracking) ? 'partial'
      : inventoryNeedsReconciliation(model.tracking) ? 'reconciliation'
        : sources.some(sourceActionsLocked) ? 'unverified' : null
  const defaultProvider = destination?.id
  const scanning = !!model.tracking?.scanning
  const visible = useMemo(() => diagnosticsOnly ? [] : sources.filter((item) => canShowSource(item, scanning)), [sources, scanning, diagnosticsOnly])
  const apps = visible.filter((item) => item.attribution !== 'unassigned')
  const folders = visible.filter((item) => item.attribution === 'unassigned')
  const selectableIds = useMemo(() => new Set(visible.filter((item) => canSelectSource(item)
    && defaultProvider && item.providerId === defaultProvider).map((item) => item.id)), [visible, defaultProvider])
  const selectedApps = useMemo(() => [...selected].filter(([id]) => selectableIds.has(id))
    .map(([id, name]) => ({ id, name })), [selected, selectableIds])
  useEffect(() => {
    setSelected((previous) => [...previous.keys()].every((id) => selectableIds.has(id)) ? previous
      : new Map([...previous].filter(([id]) => selectableIds.has(id))))
  }, [selectableIds])
  function select(item: Software, checked: boolean) {
    if (!selectableIds.has(item.id)) return
    setSelected((previous) => {
      const next = new Map([...previous].filter(([id]) => selectableIds.has(id)))
      if (checked && next.size < MAX_APP_SELECTION) next.set(item.id, item.name)
      else if (!checked) next.delete(item.id)
      return next
    })
  }
  async function addFiles() {
    const paths = await model.pick(chooseFiles)
    if (paths?.length) await model.run('add_files', { paths, ...(defaultProvider ? { providerId: defaultProvider } : {}) })
  }
  async function trackFolder() {
    const path = await model.pick(() => chooseFolder('Track folder in QuickSave'))
    if (path) await model.run('add_folder', { roots: [{ path }], ...(defaultProvider ? { providerId: defaultProvider } : {}) })
  }
  const selectionFull = selectedApps.length >= MAX_APP_SELECTION
  const showTrackingFirst = !model.tracking?.enabled || scanning || !!inventoryBlock
  const trackingPanel = <TrackingPanel key="tracking" model={model} destination={destination} />
  return <div className="page-stack">
    <UploadBatchControls model={model} selected={selectedApps} inventoryBlock={inventoryBlock} provider={destination}
      chosenId={chosenId} onChoose={onChoose} onConnect={onConnect}
      hasOtherDefaults={!!destination && visible.some((item) => canSelectSource(item) && item.providerId !== defaultProvider)}
      onClear={() => setSelected(new Map())} onUploaded={() => setSelected(new Map())} />
    {selectionFull && <p className="muted">You can select up to {number(MAX_APP_SELECTION)} apps at once.</p>}
    {showTrackingFirst && trackingPanel}
    <SourceList model={model} sources={apps} destination={destination} selected={selected} selectionFull={selectionFull} onSelect={select} />
    <div className="section-heading backup-heading"><p className="muted">Back up other files and folders on this device.</p>
      <div className="row-actions">
        <Button variant="secondary" icon="file" disabled={!canUse(model) || diagnosticsOnly} onClick={() => { void addFiles() }}>Add files</Button>
        <Button variant="secondary" icon="folder" disabled={!canUse(model) || diagnosticsOnly} onClick={() => { void trackFolder() }}>Track folder</Button>
      </div>
    </div>
    {model.busy === 'add_folder' && <p className="muted" role="status">Tracking folder… Review the confirmation when it appears.</p>}
    {folders.length > 0 && <SourceList model={model} sources={folders} unassigned destination={destination}
      selected={selected} selectionFull={selectionFull} onSelect={select} />}
    {!showTrackingFirst && trackingPanel}
  </div>
}

function DeleteDialog({ preview, bundle, model, onClose, onDeleted }: {
  preview: DeletePreview; bundle: Bundle; model: QuickSave; onClose: () => void; onDeleted: (id: string) => void
}) {
  const [acknowledged, setAcknowledged] = useState(false)
  const [consumed, setConsumed] = useState(false)
  async function confirmDelete() {
    if (consumed || (preview.requiresDependencyAcknowledgement && !acknowledged)) return
    setConsumed(true)
    const result = await model.run('delete_cloud', {
      providerId: bundle.providerId, previewId: preview.previewId, acknowledgeDependencies: acknowledged,
    })
    if (result !== undefined) {
      const id = record(result)?.operationId
      if (typeof id !== 'string' || !id || id.length > 4096 || /[\u0000-\u001f\u007f]/.test(id)) {
        model.reportError('Deletion was submitted without a valid operation ID. Check activity before requesting another deletion.')
        return
      }
      onClose(); onDeleted(id)
    }
  }
  return <Dialog title={preview.entireApplication ? 'Delete application backups' : 'Delete cloud backup'} onClose={onClose} busy={!!model.busy}>
    <p className="dialog-note">{preview.entireApplication
      ? 'Permanently delete all cloud backups for this application, including older history. Local files are kept.'
      : 'Permanently delete this backup from remote cloud storage. Local files are kept.'}</p>
    <div className="delete-summary"><strong className="truncate" title={bundle.name}>{bundle.name}</strong>
      <span>{model.dashboard?.providers.find((item) => item.id === bundle.providerId)?.name}</span>
      {!preview.entireApplication && bundle.createdAt && <span>{date(bundle.createdAt)}</span>}
      <span>{number(preview.items)} items · {bytes(preview.bytes)}</span></div>
    <details className="dependency-list"><summary>Deletion details</summary>
    <dl className="backup-identities">
      {preview.entireApplication
        ? <div><dt>Application ID</dt><dd className="truncate" title={bundle.appId}>{bundle.appId}</dd></div>
        : <div><dt>Backup ID</dt><dd className="truncate" title={bundle.id}>{bundle.id}</dd></div>}
    </dl>
    {preview.physicalBytes !== undefined && <p className="preview-metric muted">{bytes(preview.physicalBytes)} physical data
      {preview.packCount !== undefined ? ` · ${number(preview.packCount)} packs` : ''}</p>}
    </details>
    {preview.dependentBundles.length > 0 && <details className="dependency-list"><summary>Affected dependent backups ({preview.dependentBundleCount})</summary>
      <ul>{preview.dependentBundles.map((dependency) => <li className="truncate" title={dependency.name ?? dependency.id}
        key={dependency.id}>{dependency.name ?? dependency.id}</li>)}</ul>
    </details>}
    {preview.requiresDependencyAcknowledgement && <label className="acknowledgement">
      <input type="checkbox" checked={acknowledged} disabled={consumed || !!model.busy}
        onChange={(event) => setAcknowledged(event.target.checked)} />
      <span>I acknowledge that {number(preview.dependentBundleCount)} dependent backups in this preview are affected.</span>
    </label>}
    {consumed && !model.busy && <p className="error-text">This preview has been submitted. Close and request a fresh preview before trying again.</p>}
    <div className="modal-actions"><Button variant="secondary" disabled={!!model.busy} onClick={onClose}>Cancel</Button>
      <Button variant="danger" icon="trash" disabled={!canUse(model) || consumed || (preview.requiresDependencyAcknowledgement && !acknowledged)}
         onClick={() => { void confirmDelete() }}>Confirm deletion</Button></div>
  </Dialog>
}

function RestoreDialog({ preview, plan, bundle, model, onClose }: {
  preview: RestorePreview; plan: RestorePlan; bundle: Bundle; model: QuickSave; onClose: () => void
}) {
  const [acknowledged, setAcknowledged] = useState(false)
  const [consumed, setConsumed] = useState(false)
  const [removeAcknowledged, setRemoveAcknowledged] = useState(false)
  const removals = preview.removalCount ?? 0
  const replacements = preview.replacementCount ?? 0
  const settings = preview.metadataChangeCount ?? 0
  async function confirmRestore() {
    if (consumed || (preview.requiresOverwriteAcknowledgement && !acknowledged) || (removals && !removeAcknowledged)) return
    setConsumed(true)
    const result = await model.run('download', {
      restorePreviewId: preview.previewId, overwriteAcknowledgement: acknowledged,
      ...(removals && removeAcknowledged ? { deletionAcknowledgement: true as const } : {}),
    })
    if (result !== undefined) onClose()
  }
  return <Dialog title="Review restore" onClose={onClose} busy={!!model.busy}>
    <div className="delete-summary">
      <strong className="truncate" title={bundle.name}>{bundle.name}</strong>
      <span>{bundle.createdAt && `${date(bundle.createdAt)} · `}{number(preview.files)} files · {bytes(preview.bytes)}</span>
      <span className="restore-destination" title={plan.destination}><Icon name="folder" size={17} />{plan.destination}</span>
      <span>{restoreModes[plan.mode]}</span>
    </div>
    {plan.fileIds ? <p className="preview-metric muted">Only the files you selected will be restored.</p> : <BundleCoverageNote bundle={bundle} />}
    {replacements > 0 && <p className="preview-metric">Items to replace: {number(replacements)}</p>}
    {settings > 0 && <p className="preview-metric">Items with changes to file or folder settings: {number(settings)}</p>}
    {!preview.conflicts.length && !!preview.conflictCount && <p className="preview-metric">
      Existing items affected: {number(preview.conflictCount)}</p>}
    {preview.conflicts.length > 0 && <details className="dependency-list">
      <summary>Conflicts ({number(preview.conflictCount ?? preview.conflicts.length)})</summary>
      {preview.conflictCount !== undefined && preview.conflictCount > preview.conflicts.length && <p className="muted">
        Showing {number(preview.conflicts.length)} of {number(preview.conflictCount)} conflicts.</p>}
      <ul>{preview.conflicts.map((conflict, index) => <li key={index}>
        <span className="truncate" title={conflict.path}>{conflict.path}</span>
        {conflict.reason && <p className="muted">{conflict.reason}</p>}
      </li>)}</ul>
    </details>}
    {(preview.blockingConflicts ?? 0) > 0 && <p className="error-text">
      Can’t restore here because {number(preview.blockingConflicts!)} items conflict. Choose another folder.</p>}
    {preview.requiresOverwriteAcknowledgement && <label className="acknowledgement">
      <input type="checkbox" checked={acknowledged} disabled={consumed || !!model.busy}
        onChange={(event) => setAcknowledged(event.target.checked)} />
      <span>Replace the existing files and settings covered by this backup.</span>
    </label>}
    {removals > 0 && <label className="acknowledgement">
      <input type="checkbox" checked={removeAcknowledged} disabled={consumed || !!model.busy}
        onChange={(event) => setRemoveAcknowledged(event.target.checked)} />
      <span>Remove {number(removals)} {removals === 1 ? 'item' : 'items'} from this folder that the backup marks as deleted.</span>
    </label>}
    {consumed && !model.busy && <p className="error-text">This restore preview has been submitted. Close and request a fresh preview before trying again.</p>}
    <div className="modal-actions">
      <Button variant="secondary" disabled={!!model.busy} onClick={onClose}>Cancel</Button>
      <Button icon="download" disabled={!canUse(model) || consumed || (preview.blockingConflicts ?? 0) > 0 || (preview.requiresOverwriteAcknowledgement && !acknowledged) || (removals > 0 && !removeAcknowledged)}
         onClick={() => { void confirmRestore() }}>Restore files</Button>
    </div>
  </Dialog>
}

function BundleBrowser({ provider, model }: { provider: Provider; model: QuickSave }) {
  const [result, setResult] = useState<CatalogPage<Bundle> | null>(null)
  const [cursors, setCursors] = useState<(string | undefined)[]>([undefined])
  const [selected, setSelected] = useState<Bundle | null>(null)
  const [browseFiles, setBrowseFiles] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [preview, setPreview] = useState<DeletePreview | null>(null)
  const [restoreMode, setRestoreMode] = useState<RestoreMode>('create_new')
  const [applyDeletionState, setApplyDeletionState] = useState(false)
  const [restore, setRestore] = useState<{ preview: RestorePreview; plan: RestorePlan; bundle: Bundle } | null>(null)
  const [round, setRound] = useState(0)
  const [historyApp, setHistoryApp] = useState<{ id: string; name: string } | null>(null)
  const [pendingOpen, setPendingOpen] = useState(false)
  const [deleting, setDeleting] = useState<{ id: string; name: string } | null>(null)
  const deletion = model.activity.find((item) => item.id === deleting?.id && item.kind === 'delete'
    && item.providerId === provider.id)
  const deletionState = deletion?.state
  const cursor = cursors[cursors.length - 1]
  function refresh() { setCursors([undefined]); setRound((value) => value + 1) }
  useEffect(() => {
    // Submission isn't completion. Refresh catalog/pending plans only when the
    // exact native operation reaches a terminal state, including partial failure.
    if (!deletionState || !terminal(deletionState)) return
    setCursors([undefined]); setRound((value) => value + 1)
  }, [deleting?.id, deletionState])
  useEffect(() => {
    let disposed = false
    setLoading(true); setError(null); setResult(null); setSelected(null); setBrowseFiles(false); setPreview(null); setRestore(null)
    void (historyApp ? api.history(provider.id, historyApp.id, cursor) : api.bundles(provider.id, cursor)).then((next) => {
      if (disposed) return
      if (next.items.some((item) => item.providerId !== provider.id)) throw new Error('The native bundle provider does not match this connection.')
      setResult(next)
    }).catch((reason) => { if (!disposed) setError(safeError(reason)) })
      .finally(() => { if (!disposed) setLoading(false) })
    return () => { disposed = true }
  }, [provider.id, cursor, round, historyApp?.id])
  async function download(fileIds?: string[]) {
    if (!selected) return
    // Capture source, subset and mode before awaiting a native picker/consent.
    const source = selected
    const mode = restoreMode
    const selectedFileIds = fileIds ? [...fileIds] : undefined
    const destination = await model.pick(() => chooseFolder('Choose a restore destination'))
    if (!destination) return
    const plan: RestorePlan = {
      providerId: provider.id, bundleId: source.id, appId: source.appId, destination, mode,
      ...(!selectedFileIds && mode === 'replace' && applyDeletionState ? { applyDeletionState: true as const } : {}),
      ...(selectedFileIds ? { fileIds: selectedFileIds } : {}),
    }
    const result = await model.run('preview_restore', plan)
    if (result === undefined) return
    try { setRestore({ preview: normalizeRestorePreview(result, plan), plan, bundle: source }) }
    catch (reason) { model.reportError(reason) }
  }
  async function previewDelete(entireApplication = false) {
    if (!selected || provider.readOnly) return
    const scope = entireApplication
      ? { providerId: provider.id, appId: selected.appId, entireApplication: true as const }
      : { providerId: provider.id, appId: selected.appId, bundleId: selected.id }
    const value = await model.run('preview_delete', scope)
    if (value === undefined) return
    try {
      setPreview(normalizeDeletePreview(value, scope))
    } catch (reason) { model.reportError(reason) }
  }
  return <section className="card bundle-browser" aria-label={`Backups on ${provider.name}`}>
    <div className="card-heading"><h2 className="truncate" title={provider.name}>Backups on {provider.name}</h2>
      <Button icon="refresh" variant="ghost" disabled={loading || !canUse(model)}
        onClick={refresh}>Refresh</Button></div>
    <div className="catalog-toolbar">
      {historyApp && <div className="section-heading"><h3 className="truncate" title={historyApp.name}>App history: {historyApp.name}</h3>
        <Button variant="ghost" onClick={() => { setHistoryApp(null); setCursors([undefined]) }}>All backups</Button></div>}
    </div>
    {deleting && <section aria-label="Remote deletion status" aria-live="polite">
      <h3>Remote deletion: {deleting.name}</h3>
      <p>{deletionState === 'completed' ? 'Remote backup deletion completed. Local files were kept.'
        : deletionState && terminal(deletionState)
          ? 'Remote deletion did not complete. Some remote objects may already be removed. Review activity and pending deletion plans.'
          : deletion ? operationPhase(deletion) ?? 'Deleting remote backup…'
            : 'Deletion submitted. Waiting for native status; completion is not yet confirmed.'}</p>
      {deletion?.error && <p className="error-text">{deletion.error}</p>}
      <details className="dependency-list"><summary>Deletion details</summary>
        <p className="muted">Operation: {deleting.id}</p>
        {deletion && <OperationDetails item={deletion} />}
      </details>
      {model.pollIssue && <p className="error-text">{model.pollIssue}</p>}
    </section>}
    {loading && <p className="empty-line" role="status">Loading backups…</p>}
    {error && <InlineError message={error} onRetry={refresh} />}
    {result && (result.items.length ? <>
      <ul className="bundle-list">{result.items.map((bundle) => <li key={bundle.id}>
        <button type="button" className={`bundle-choice ${selected?.id === bundle.id ? 'selected' : ''}`}
          aria-expanded={selected?.id === bundle.id} disabled={!!model.busy} onClick={() => {
            setSelected(selected?.id === bundle.id ? null : bundle); setBrowseFiles(false); setPreview(null); setRestore(null); setRestoreMode('create_new'); setApplyDeletionState(false)
          }}>
          <Icon name="folder" size={21} />
          <span className="bundle-copy"><strong className="truncate" title={bundle.name}>{bundle.name}</strong>
            <span>{date(bundle.createdAt ?? null)} · {number(bundle.fileCount ?? null)} files{bundle.currentHead ? ' · Latest' : ''}</span></span>
          <span className="bundle-size">{bytes(bundle.logicalBytes ?? null)}</span><Icon name="chevron" size={17} />
        </button>
        {selected?.id === bundle.id && <div className="selected-bundle">
          <div className="section-heading">
            <div className="min-width-zero"><h3>{backupScope(selected)}</h3>
              <p className="muted">{restoreModeHints[restoreMode]}</p></div>
            <Button icon="download" disabled={!canUse(model)} onClick={() => { void download() }}>Choose restore folder</Button>
          </div>
          <BundleCoverageNote bundle={selected} />
          <div className="row-actions restore-links">
            <button type="button" className="text-button" aria-expanded={browseFiles}
              onClick={() => setBrowseFiles(!browseFiles)}><Icon name="folder" size={17} />{browseFiles ? 'Hide files' : 'Browse individual files'}</button>
            {!historyApp && <button type="button" className="text-button" onClick={() => {
              setHistoryApp({ id: selected.appId, name: selected.name }); setCursors([undefined])
            }}><Icon name="clock" size={17} />View app history</button>}
          </div>
          <details className="dependency-list">
            <summary>Restore options</summary>
            <label className="field">Restore mode
              <select value={restoreMode} disabled={!canUse(model)} onChange={(event) => { setRestoreMode(event.target.value as RestoreMode); setApplyDeletionState(false) }}>
                {Object.entries(restoreModes).map(([value, label]) => <option value={value} key={value}>{label}</option>)}
              </select>
            </label>
            {restoreMode === 'replace' && <label className="acknowledgement">
              <input type="checkbox" checked={applyDeletionState} disabled={!canUse(model)}
                onChange={(event) => setApplyDeletionState(event.target.checked)} />
              <span>Also remove items marked as deleted in the backup. This applies only when restoring the whole backup.</span>
            </label>}
          </details>
          <details className="dependency-list">
            <summary>Manage backup</summary>
            <div className="row-actions delete-actions">
              <Button icon="trash" variant="ghost" disabled={!canUse(model) || provider.readOnly}
                onClick={() => { void previewDelete() }}>Delete cloud backup</Button>
              <Button variant="ghost" disabled={!canUse(model) || provider.readOnly}
                onClick={() => { void previewDelete(true) }}>Delete all app backups</Button>
            </div>
            <details className="dependency-list"><summary>Technical details</summary>
              {selected.compatibility && <p className="muted">{selected.compatibility}</p>}
              <BundleIdentities bundle={selected} />
            </details>
          </details>
          {browseFiles && <FileBrowser key={selected.id} label={`Files in ${selected.name}`} disabled={!canUse(model)}
            load={(next) => api.bundleFiles(provider.id, selected.id, selected.appId, next)}
            transferLabel="Download" onTransfer={download} />}
          {preview && <DeleteDialog preview={preview} bundle={selected} model={model}
            onClose={() => setPreview(null)} onDeleted={(id) => {
              setDeleting({ id, name: selected.name }); setPendingOpen(true)
            }} />}
          {restore && <RestoreDialog key={restore.preview.previewId} preview={restore.preview} plan={restore.plan} bundle={restore.bundle}
            model={model} onClose={() => setRestore(null)} />}
        </div>}
      </li>)}</ul>
      {(cursors.length > 1 || result.nextCursor) && <div className="pagination"><span className="muted">Page {cursors.length}</span>
        <Button variant="ghost" disabled={loading || cursors.length === 1}
          onClick={() => setCursors((previous) => previous.slice(0, -1))}>Previous</Button>
        <Button variant="ghost" disabled={loading || !result.nextCursor || cursors.length >= 1_000}
          onClick={() => {
            if (result.nextCursor && !cursors.includes(result.nextCursor)) setCursors((previous) => [...previous, result.nextCursor!])
            else setError('Refresh to get the latest list of backups.')
          }}>Next</Button>
      </div>}
    </> : <p className="empty-line">No backups here yet.</p>)}
    <div className="catalog-footer">
      {result && <CatalogFreshnessNote page={result} />}
      <button type="button" className="text-button" aria-expanded={pendingOpen}
        onClick={() => setPendingOpen(!pendingOpen)}>{pendingOpen ? 'Hide pending deletions' : 'Show pending deletions'}</button>
    </div>
    {pendingOpen && <PendingDeletions key={`${provider.id}:${round}`} providerId={provider.id} />}
  </section>
}

function ConnectionTransfer({ model, onConnect }: { model: QuickSave; onConnect: () => void }) {
  const [mode, setMode] = useState<'copy' | 'import' | null>(null)
  const [message, setMessage] = useState('')
  const [review, setReview] = useState(false)
  const disabled = !canUse(model) || model.dashboard?.cloudConnectionsDisabled === true
  const saved = model.dashboard?.providers.some((provider) => provider.status !== 'disconnected')
  const importing = mode === 'import'

  async function submit(form: HTMLFormElement) {
    if (disabled || !mode) return
    const data = new FormData(form)
    const passphrase = String(data.get('passphrase') ?? '')
    const token = String(data.get('token') ?? '').trim()
    if (passphrase.trim().length < 12 || (importing && !token)) {
      setMessage('Use a passphrase of at least 12 characters and fill in all fields.')
      return
    }
    form.reset()
    setMessage('')
    const result = importing
      ? await model.run('import_connection_token', { token, passphrase })
      : await model.run('copy_connection_token', { passphrase })
    const count = record(result)?.count
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 0 || count > 256) return
    setMode(null)
    setReview(importing && count > 0)
    setMessage(!importing ? 'Encrypted token copied. Send the passphrase separately.'
      : count === 0 ? 'These connections are already saved.'
        : `Added ${count} read-only connection${count === 1 ? '' : 's'}. Check access before restoring.`)
  }

  return <section className="card connection-transfer" aria-label="Transfer connections">
    <div className="section-heading">
      <div><h3>Transfer connections</h3>
        <p className="muted">Copy cloud sign-ins and backup keys to another computer. Use the same app on both computers or switch between QuickSave and No Land.</p></div>
      {!mode && <div className="row-actions">
        <Button variant="secondary" disabled={disabled || !saved} onClick={() => { setMessage(''); setReview(false); setMode('copy') }}>Copy token</Button>
        <Button variant="secondary" disabled={disabled} onClick={() => { setMessage(''); setReview(false); setMode('import') }}>Import token</Button>
      </div>}
    </div>
    {mode && <form autoComplete="off" onSubmit={(event) => { event.preventDefault(); void submit(event.currentTarget) }}>
      <p className="muted">{importing
        ? 'Paste a trusted token. Each connection keeps its own key. Your main key and existing connections stay in place.'
        : 'Choose a new passphrase. Anyone with both the token and passphrase can access all included accounts and backups.'}</p>
      <div className="row-actions">
        {importing && <label className="field">Transfer token
          <input type="password" name="token" required autoComplete="off" spellCheck={false} placeholder="Paste encrypted token" /></label>}
        <label className="field">{importing ? 'Transfer passphrase' : 'New transfer passphrase'}
          <input type="password" required name="passphrase" minLength={12} maxLength={256} autoComplete="new-password" placeholder="At least 12 characters" /></label>
        <Button type="submit" disabled={disabled}>{importing ? 'Add connections' : 'Encrypt and copy'}</Button>
        <Button variant="ghost" disabled={disabled} onClick={() => { setMode(null); setMessage('') }}>Cancel</Button>
      </div>
    </form>}
    {message && <div className="row-actions" role="status">{message}
      {review && <Button variant="secondary" onClick={onConnect} disabled={disabled}>Review connections</Button>}
    </div>}
  </section>
}

function RestorePage({ model, onConnect }: { model: QuickSave; onConnect: () => void }) {
  const providers = model.connectedProviders
  const [providerId, setProviderId] = useState<string | null>(null)
  const selected = providers.find((provider) => provider.id === providerId)
  return <div className="page-stack">
    <div className="section-heading"><div><h2>Where did you save your backup?</h2>
      <p className="muted">Choose a connection to see your backups.</p></div>
      <Button variant="secondary" icon="plus" disabled={!canUse(model) || model.dashboard?.cloudConnectionsDisabled === true} onClick={onConnect}>Connect providers</Button></div>
    {providers.length ? <div className="provider-cards">{providers.map((provider) => <button type="button" key={provider.id}
      className={`provider-card ${selected?.id === provider.id ? 'selected' : ''}`} aria-pressed={selected?.id === provider.id}
      onClick={() => setProviderId(provider.id)}>
      <Icon name="cloud" size={24} /><span className="provider-copy">
        <strong className="truncate" title={provider.name}>{provider.name}</strong>
        <span>Connected{provider.readOnly ? ' · Read-only' : ''}</span></span><Icon name={selected?.id === provider.id ? 'check' : 'chevron'} size={16} />
    </button>)}</div> : <p className="empty-line card">Connect a provider to browse its backups.</p>}
    <ConnectionTransfer model={model} onConnect={onConnect} />
    {selected && <BundleBrowser key={selected.id} provider={selected} model={model} />}
  </div>
}

export default function App() {
  return <VaultStartupGate><WorkspaceApp /></VaultStartupGate>
}

function WorkspaceApp() {
  const model = useQuickSave()
  const [page, setPage] = useState<Page>('overview')
  const [providersOpen, setProvidersOpen] = useState(false)
  const [chosenId, setChosenId] = useState<string | null>(null)
  const { writableProviders, trackedSources } = model
  // Pin even an inferred destination: a refreshed list must never redirect an upload.
  useEffect(() => {
    if (chosenId !== null || !writableProviders.length) return
    const defaults = new Set(trackedSources.map((source) => source.providerId).filter(Boolean))
    const initial = defaults.size === 1 ? writableProviders.find((provider) => defaults.has(provider.id))
      : defaults.size === 0 && writableProviders.length === 1 ? writableProviders[0] : undefined
    if (initial) setChosenId(initial.id)
  }, [chosenId, writableProviders, trackedSources])
  const destination = writableProviders.find((provider) => provider.id === chosenId)
  const scroll = useRef<HTMLDivElement>(null)
  const current = pages.find((entry) => entry.id === page)!
  function navigate(next: Page) {
    setPage(next)
    if (scroll.current) scroll.current.scrollTop = 0
  }
  return <div className="app-shell">
    <a className="skip-link" href="#main-content">Skip to content</a>
    <aside className="sidebar">
      <Brand />
      <nav className="main-nav" aria-label="Main navigation">{pages.map((entry) => <button key={entry.id} type="button"
        className={page === entry.id ? 'active' : ''} aria-current={page === entry.id ? 'page' : undefined}
        onClick={() => navigate(entry.id)}>
        <Icon name={entry.icon} size={21} /><span>{entry.label}</span>
      </button>)}</nav>
      <div className="sidebar-bottom"><Icon name="lock" size={16} /><span>Your files stay yours.</span></div>
    </aside>
    <div className="main-shell">
      <header className="topbar"><span className="breadcrumb">Workspace / <strong>{current.label}</strong></span>
        <span className="runtime-label"><span className={`status-dot ${model.ready ? 'status-ready' : ''}`} />
          {model.native ? model.loading ? 'Connecting…' : model.ready ? 'Desktop' : 'Unavailable' : 'Browser preview'}</span></header>
      <div className="main-scroll" ref={scroll}>
        <main className="page-content" id="main-content" tabIndex={-1}>
          <div className="page-heading"><h1>{current.label}</h1></div>
          {!model.native && <p className="runtime-banner" role="status">Browser preview only. Open QuickSave desktop to connect providers or access files.</p>}
          {model.dashboard?.cloudConnectionsDisabled === true && <p className="runtime-banner" role="status">Cloud connections are disabled in this inspection window. Open QuickSave normally to connect storage.</p>}
          {model.error && <InlineError message={model.ready ? `Showing the last loaded workspace. ${model.error}` : model.error}
            onRetry={() => { void model.refresh() }} />}
          {model.notice && !providersOpen && <div className="notice" role="alert"><p>{model.notice}</p>
            <button className="icon-button" type="button" aria-label="Dismiss message" onClick={model.dismissNotice}><Icon name="close" size={18} /></button></div>}
          {model.loading && <p className="loading-status" role="status">Loading workspace…</p>}
          {page === 'overview' && <Overview model={model} destination={destination} onConnect={() => setProvidersOpen(true)} navigate={navigate} />}
          {page === 'backup' && <BackupPage model={model} destination={destination} chosenId={chosenId}
            onChoose={setChosenId} onConnect={() => setProvidersOpen(true)} />}
          {page === 'restore' && <RestorePage model={model} onConnect={() => setProvidersOpen(true)} />}
          <ActivityList model={model} />
          <BatchActivityList model={model} />
        </main>
      </div>
    </div>
    {providersOpen && model.dashboard?.cloudConnectionsDisabled !== true && <ProviderDialog model={model} onClose={() => setProvidersOpen(false)} />}
  </div>
}
