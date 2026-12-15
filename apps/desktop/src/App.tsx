// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import {
  api, chooseFiles, chooseFolder, MAX_APP_SELECTION, normalizeDeletePreview, normalizeRestorePreview, providerSelectable, record, safeError, terminal,
  type Activity, type AppTracking, type Bundle, type CatalogPage, type DeletePreview, type DetectedApp, type Provider, type RestoreMode,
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
const partialCaptureNote = 'Whole-app upload is unavailable. Browse and select files to make a partial backup. It cannot reinstall the app.'
const hasIndexedLabel = (software: Software) => software.startupReadOnly || (software.localIndexReady && software.status === 'checking')
const softwareStatusLabel = (software: Software) => hasIndexedLabel(software) ? 'Indexed' : softwareStatus[software.status]
const trackingPartiallyReady = (tracking: AppTracking | null) => tracking?.state === 'ready'
  && !tracking.scanning && tracking.incomplete === true && tracking.phase === 'reconciliation_required'
const trackingFailed = (tracking: AppTracking | null) => tracking?.state === 'error' || tracking?.state === 'failed'
  || (!!tracking?.error && !trackingPartiallyReady(tracking))
const inventoryNeedsReconciliation = (tracking: AppTracking | null) =>
  tracking?.scanning === false && (tracking.phase === 'reconciliation_required' || trackingFailed(tracking))
const startupInventoryNote = (tracking: AppTracking | null, software: Software) => {
  const label = software.attribution === 'unassigned' ? 'source' : 'app'
  return `Available for browsing. Uploads and ${label} settings are unavailable ${inventoryNeedsReconciliation(tracking) && !trackingPartiallyReady(tracking)
    ? 'while native inventory reconciliation is required.' : `for this ${label}.`}`
}
const PAGE_SIZE = 20
const DETECTED_PAGE_SIZE = 8
const detectedStatus: Record<DetectedApp['status'], string> = { detected: 'Detected', checking: 'Checking', indexed: 'Indexed', unavailable: 'Unavailable' }
const availableProviders = (model: QuickSave) => model.dashboard?.providers.filter(providerSelectable) ?? []
const canUse = (model: QuickSave) => model.ready && !model.busy
const restoreModes: Record<RestoreMode, string> = { create_new: 'Create new', merge: 'Merge', replace: 'Replace' }
const trackingPhaseLabels: Record<NonNullable<AppTracking['phase']>, string> = {
  authorizing_policy: 'Authorizing tracking policy',
  discovering_verified_roots: 'Discovering verified application roots',
  validating_inventory: 'Validating native inventory',
  materializing_real_file_indices: 'Indexing local file metadata',
  verifying_saved_indices: 'Verifying saved local indexes',
  registering_saved_indices: 'Registering saved indexes in the local database',
  saved_index_check_complete: 'Saved index verification finished',
  inventory_ready: 'App inventory ready',
  provider_diagnostics_only: 'App verification paused for provider diagnostics',
  indexed: 'Indexing complete',
  reconciliation_required: 'Reconciliation required',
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

function Overview({ model, onConnect, navigate }: {
  model: QuickSave; onConnect: () => void; navigate: (page: Page) => void
}) {
  const summary = model.dashboard?.summary
  const verificationPaused = model.tracking?.phase === 'provider_diagnostics_only'
  const needing = useMemo(() => model.trackedSources.filter((software) =>
    software.status === 'needs_backup'), [model.trackedSources])
  return <div className="page-stack">
    <section className="card backup-summary">
      <div><span className="muted">{verificationPaused ? 'Backup status not checked' : 'Needs backup'}</span>
        <strong className="summary-count">{summary && !verificationPaused ? number(summary.needsBackup) : '—'}</strong>
      </div>
      <Button icon="backup" variant="secondary" onClick={() => navigate('backup')}>View tracked sources</Button>
    </section>
    {needing.length > 0 && <ul className="overview-software card">{needing.slice(0, 5).map((software) => <li key={software.id}>
      <Icon name={software.attribution === 'unassigned' ? 'folder' : 'monitor'} size={20} />
      <strong className="truncate" title={software.name}>{software.name}</strong>
      {software.attribution === 'unassigned' && <span className="muted">Unassigned</span>}
      <span className="status-label" title={software.startupReadOnly ? startupInventoryNote(model.tracking, software) : undefined}>
        {softwareStatusLabel(software)}</span>
    </li>)}</ul>}
    <section className="card overview-providers">
      <div><h2>Cloud providers</h2>
        <p className="muted">{summary ? `${number(summary.connectedProviders)} connected` : 'No connections loaded'}</p>
      </div>
      <Button icon="plus" variant="secondary" disabled={!canUse(model) || model.dashboard?.cloudConnectionsDisabled === true} onClick={onConnect}>Connect providers</Button>
    </section>
    {(!model.tracking?.enabled || model.tracking.scanning || model.trackingError || model.trackingPollIssue
      || trackingFailed(model.tracking) || model.tracking.refreshRecommended === true
      || (model.tracking.state === 'ready' && model.trackedSoftware.some((app) => app.refreshRecommended === true))
      || model.tracking.incomplete || !!model.tracking.diagnostics.length
      || (model.dashboard && model.trackedSoftware.length === 0)) && <TrackingPanel model={model} />}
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
    {message && <><span>{message}</span>{' '}</>}
    Affected apps need review. Verified apps can upload when otherwise eligible. Restores use their own native preview and confirmation.
  </p></div>
}

function TrackingPanel({ model }: { model: QuickSave }) {
  const [installationChoice, setInstallationChoice] = useState<boolean | null>(null)
  const tracking = model.tracking
  const installationAvailable = tracking?.platform !== 'windows'
  const defaultInstallation = tracking?.platform === 'linux' || tracking?.platform === 'macos'
  const includeInstallation = installationAvailable && (installationChoice ?? defaultInstallation)
  if (tracking?.phase === 'provider_diagnostics_only') return <section className="card tracking-panel" aria-label="App tracking">
    <h2>App tracking</h2>
    <p className="muted">App checks are paused for this provider diagnostics launch. Existing indexes are read-only. You can check provider connections or restore existing backups. Restart normally to verify and upload local apps.</p>
  </section>
  const failed = trackingFailed(tracking)
  const partial = trackingPartiallyReady(tracking)
  const emptyScan = !!model.dashboard && model.trackedSoftware.length === 0 && tracking?.enabled && !tracking.scanning
  const defaultProviderId = availableProviders(model).find((provider) => !provider.readOnly)?.id
  const phase = tracking?.phase ? trackingPhaseLabels[tracking.phase] : null
  return <section className="card tracking-panel" aria-label="App tracking">
    <div className="section-heading">
      <div className="min-width-zero"><h2>App tracking</h2>
        <p className="muted">{!model.native ? 'Native approval is required to track apps.'
          : !tracking ? 'App-tracking status is unavailable.'
            : failed ? 'App scan failed. Local inventory coverage is not confirmed.'
            : partial ? 'Saved index check finished with issues.'
              : tracking.phase === 'verifying_saved_indices' ? `Verifying saved indexes${tracking.totalApps > 0 ? `: ${number(tracking.completedApps)} / ${number(tracking.totalApps)}` : '…'}`
              : tracking.phase === 'registering_saved_indices' ? 'Registering saved indexes in the local database…'
              : !tracking.enabled ? 'Enable automatic local app inventory with native approval.'
              : tracking.scanning ? tracking.totalApps > 0
                ? `Checking apps: ${number(tracking.completedApps)} / ${number(tracking.totalApps)}`
                : `${phase ?? 'Preparing native app inventory'}…`
                : tracking.incomplete ? 'App scan incomplete. Some local inventory could not be verified.'
                  : tracking.diagnostics.length ? 'App tracking needs review. See discovery diagnostics.'
                    : emptyScan ? 'No verified app sources are available for backup.'
                    : 'App tracking enabled. Local files stay on this device.'}</p>
      </div>
      {tracking?.enabled
        ? <Button variant="secondary" icon="refresh" disabled={!canUse(model) || tracking.scanning}
          onClick={() => { void model.run('refresh_app_tracking', {}) }}>Refresh app tracking</Button>
        : <Button icon="monitor" disabled={!canUse(model) || !tracking || tracking.scanning}
          onClick={() => { void model.run('enable_app_tracking', {
            enabled: true, ...(defaultProviderId ? { defaultProviderId } : {}),
            roles: includeInstallation ? ['installation', 'save', 'config', 'runtime'] : ['save', 'config'],
          }) }}>Enable app tracking</Button>}
    </div>
    {(tracking?.refreshRecommended === true || (tracking?.enabled && tracking.state === 'ready' && !tracking.scanning
      && model.trackedSoftware.some((app) => app.refreshRecommended === true)))
      && <p className="muted">Using saved app indexes. QuickSave checks the selected app when you back it up. Refresh app tracking to update all approved apps.</p>}
    {(!tracking?.enabled || emptyScan) && <p className="muted">Verified saves and settings may be unavailable for some apps. Installation and runtime files require native approval. For projects stored separately from the app, use Track folder to select their folders explicitly.</p>}
    {!tracking?.enabled && <div>
      <p className="muted">Start with verified app-owned saves and settings. Restricted or unavailable roots remain explicit gaps; this is not complete-application coverage.</p>
      <label className="acknowledgement">
        <input type="checkbox" checked={includeInstallation} disabled={!installationAvailable || !canUse(model)}
          onChange={(event) => setInstallationChoice(event.target.checked)} />
        <span>Also include installation and runtime files {defaultInstallation
          ? '(selected by default; you can opt out before approval)'
          : '(may require additional access)'}</span>
      </label>
    </div>}
    {!installationAvailable && <p className="muted">This control cannot add installation or runtime coverage on Windows.</p>}
    {tracking?.enabled && <div>
      {installationAvailable && <p className="muted">Refresh cannot add omitted roles or newly supported paths to your approved policy. Approve installation and runtime files and rescan to expand coverage. This does not verify saves or make a complete-app backup.</p>}
      <Button variant="secondary" disabled={!installationAvailable || !model.native || !canUse(model) || tracking.scanning}
        onClick={() => { void model.run('enable_app_tracking', {
          enabled: true, roles: ['installation', 'save', 'config', 'runtime'],
        }) }}>Include installation and runtime files and rescan</Button>
    </div>}
    {tracking?.scanning && (tracking.totalApps > 0 && tracking.phase !== 'registering_saved_indices'
      ? <progress aria-label="Apps checked" max={tracking.totalApps} value={tracking.completedApps} />
      : <progress aria-label="App scan progress" />)}
    {tracking && tracking.phase !== 'verifying_saved_indices' && tracking.phase !== 'registering_saved_indices' && tracking.phase !== 'saved_index_check_complete' && tracking.phase !== 'inventory_ready'
      && (tracking.scanning || tracking.state === 'ready' || failed) && <p className="muted">
      Apps checked: {number(tracking.completedApps)}{tracking.totalApps > 0 ? ` / ${number(tracking.totalApps)}` : ''} · Locally indexed: {tracking.indexedApplications === undefined ? 'Unknown' : number(tracking.indexedApplications)}
    </p>}
    {tracking && !tracking.scanning && tracking.state === 'ready' && tracking.phase !== 'inventory_ready' && tracking.discoveredApplications !== undefined
      && tracking.indexedApplications !== undefined && <p className="muted">
        Apps detected in this scan: {number(tracking.discoveredApplications)} · Without an indexed source: {number(tracking.discoveredApplications - tracking.indexedApplications)}
      </p>}
    {tracking?.observation?.sourceGraph && <div aria-label="Source DB registration">
      <p className="muted">Source DB registration: {tracking.observation.sourceGraph.incomplete ? 'Incomplete — reconciliation required' : tracking.observation.sourceGraph.sourceIndexedInstances === 0 ? 'No instances registered' : 'Metadata registered'}</p>
      <p className="muted">Registered instances: {number(tracking.observation.sourceGraph.sourceIndexedInstances)} / {number(tracking.observation.sourceGraph.indexedBundles)} · Canonical apps: {number(tracking.observation.sourceGraph.sourceCanonicalApps)} · Metadata nodes: {number(tracking.observation.sourceGraph.sourceIndexedNodes)}</p>
      <p className="muted">Metadata registration is not verified file content, complete coverage, or a saved backup.</p>
      {tracking.observation.sourceGraph.omittedDiagnostics > 0 && <p className="muted">Additional source DB diagnostics omitted: {number(tracking.observation.sourceGraph.omittedDiagnostics)}</p>}
    </div>}
    {tracking?.observation?.state === 'unsupported' && <p className="muted">Process observation is unsupported on this platform; source DB registration is independent.</p>}
    {tracking?.observation?.state === 'reconciliation_required' && <p className="muted">Native source DB registration or process observation requires reconciliation.</p>}
    {tracking?.currentApp && <p className="muted">Current app: {tracking.currentApp}</p>}
    {phase && <p className="muted">Scan phase: {phase}</p>}
    {partial && <PartialTrackingWarning message={tracking?.error} />}
    {failed && <InlineError message={tracking?.error ?? 'Review native filesystem permissions and the approved application-root policy before refreshing.'} />}
    {model.trackingError && <InlineError message={model.trackingError} onRetry={() => { void model.refreshTracking() }} />}
    {model.trackingPollIssue && <InlineError message={model.trackingPollIssue} onRetry={model.resumeTrackingPolling} />}
    {model.ready && !tracking?.scanning && model.trackedSources.some(sourceActionsLocked)
      && <Button variant="ghost" onClick={() => { void model.refresh() }}>Refresh app status</Button>}
    {tracking && <TrackingDiagnostics diagnostics={tracking.diagnostics} />}
  </section>
}

function DetectedApps({ tracking }: { tracking: AppTracking | null }) {
  const [filter, setFilter] = useState('')
  const [page, setPage] = useState(0)
  if (!tracking || (tracking.detectedApps === undefined && tracking.omittedDetectedApps === undefined)) return null
  const apps = tracking.detectedApps ?? []
  const query = filter.trim().toLocaleLowerCase()
  const matches = apps.filter(({ name }) => name.toLocaleLowerCase().includes(query))
  const visiblePage = Math.min(page, Math.max(0, Math.ceil(matches.length / DETECTED_PAGE_SIZE) - 1))
  const omitted = tracking.omittedDetectedApps ?? 0
  return <section className="card detected-apps" aria-label="Detected apps">
    <div className="card-heading source-list-heading">
      <div className="min-width-zero"><h2>Detected apps</h2>
        <p className="muted">Detection does not grant file access or create a backup.</p></div>
      {(apps.length > DETECTED_PAGE_SIZE || !!filter) && <label className="field search-field">Find detected apps
        <input type="search" value={filter} maxLength={200} onChange={(event) => { setFilter(event.target.value); setPage(0) }} />
      </label>}
    </div>
    {matches.length ? <ul>{matches.slice(visiblePage * DETECTED_PAGE_SIZE, (visiblePage + 1) * DETECTED_PAGE_SIZE).map((app) => <li key={app.id}>
      <strong className="truncate" title={app.name}>{app.name}</strong>
      <span className="status-label">{detectedStatus[app.status]}</span>
      {app.reason && <p className="muted">{app.reason}</p>}
    </li>)}</ul> : <p className="empty-line">{query ? 'No matching detected apps.' : 'No detected apps reported.'}</p>}
    {omitted > 0 && <p className="detected-apps-omitted muted">Additional detected apps not listed: {number(omitted)}</p>}
    {matches.length > DETECTED_PAGE_SIZE && <div className="pagination">
      <span className="muted">{number(matches.length)} listed · Page {visiblePage + 1}</span>
      <Button variant="ghost" aria-label="Previous detected apps page" disabled={visiblePage === 0}
        onClick={() => setPage(visiblePage - 1)}>Previous</Button>
      <Button variant="ghost" aria-label="Next detected apps page" disabled={(visiblePage + 1) * DETECTED_PAGE_SIZE >= matches.length}
        onClick={() => setPage(visiblePage + 1)}>Next</Button>
    </div>}
  </section>
}

function SourceRow({ software, model, expanded, onExpand, selected, selectionFull, onSelect }: {
  software: Software; model: QuickSave; expanded: boolean; onExpand: () => void
  selected: boolean; selectionFull: boolean; onSelect: (checked: boolean) => void
}) {
  const [preparingUpload, setPreparingUpload] = useState(false)
  const [manualProviderId, setManualProviderId] = useState('')
  const unassigned = software.attribution === 'unassigned'
  const kind = unassigned ? 'source' : 'app'
  const providers = availableProviders(model)
  const provider = providers.find((item) => item.id === software.providerId)
  const writableProviders = providers.filter((item) => !item.readOnly)
  const writableDefault = provider && !provider.readOnly ? provider : undefined
  const manualProvider = writableProviders.find((item) => item.id === manualProviderId)
  const uploadProvider = manualProviderId ? manualProvider : writableDefault
  const alternateProviders = writableProviders.filter((item) => item.id !== software.providerId || item.id === manualProviderId)
  const showManualDestination = !!manualProviderId || alternateProviders.length > 0
  const inProgress = model.activity.some((item) => item.softwareId === software.id && !terminal(item.state))
  const canBrowse = model.ready && !software.verificationPending && (software.tracked || software.startupReadOnly === true)
  const disabled = !canUse(model) || !software.tracked || sourceActionsLocked(software) || inProgress || software.status === 'uploading'
  const scanning = model.tracking?.scanning === true
  const reconciliationRequired = inventoryNeedsReconciliation(model.tracking)
  const unverified = software.verificationPending && !scanning
  const previouslyIndexed = software.verificationPending && software.previouslyIndexed === true
  const startupNote = software.startupReadOnly ? startupInventoryNote(model.tracking, software) : undefined
  const statusNote = previouslyIndexed ? 'Saved metadata is available; current source verification is pending.'
    : software.error || startupNote || (software.refreshRecommended ? `Using the saved index. QuickSave checks this ${kind} when you back it up.` : undefined)
  const statusStyle = unverified ? reconciliationRequired ? 'error' : 'unverified'
    : hasIndexedLabel(software) ? 'indexed' : software.status
  const mutationDisabled = disabled || scanning
  const fullScopeBlocked = software.fullScopeCaptureBlocked === true
  const noteId = useId()
  const captureNoteId = fullScopeBlocked ? noteId : undefined
  const captureNote = fullScopeBlocked
    ? unassigned ? 'Full-source upload is unavailable. Browse and select files to make a partial backup.' : partialCaptureNote
    : undefined
  const destinationNoteId = useId()
  const checkingUpload = scanning && software.manualUploadReady !== true
  const manualUploadLocked = disabled || checkingUpload || preparingUpload
  const explicitUploadDisabled = manualUploadLocked || !uploadProvider
  const wholeSourceUploadDisabled = explicitUploadDisabled || fullScopeBlocked
  const uploadBlock = sourceActionsLocked(software)
    ? `This ${kind} needs native index verification before it can be uploaded.`
    : checkingUpload ? 'Waiting for QuickSave to verify this source for upload.'
      : uploadProvider ? undefined
        : showManualDestination ? 'Choose an available manual upload destination.'
          : provider?.readOnly ? 'Enable uploads for this read-only connection first.' : `Choose a connected provider for this ${kind}.`
  const batchSelectionDisabled = scanning || !canUse(model) || !canSelectSource(software) || (selectionFull && !selected)
  const autosaveDisabled = mutationDisabled || !writableDefault || (fullScopeBlocked && !software.autosave)
  async function upload(fileIds?: string[]) {
    if (!uploadProvider || explicitUploadDisabled || (fileIds === undefined ? fullScopeBlocked : !fileIds.length)) return
    setPreparingUpload(true)
    try {
      await model.run('upload', { softwareId: software.id, providerId: uploadProvider.id, ...(fileIds ? { fileIds } : {}) })
    } finally {
      setPreparingUpload(false)
    }
  }
  return <li className="software-item">
    <div className="software-row">
      <div className="software-title">
        <input type="checkbox" aria-label={`Include ${kind} ${software.name} in batch`} checked={selected}
          title={captureNote} aria-describedby={captureNoteId} disabled={batchSelectionDisabled}
          onChange={(event) => { if (!batchSelectionDisabled) onSelect(event.target.checked) }} />
        <button className="software-name" type="button" aria-expanded={expanded} onClick={onExpand}
          aria-label={`${expanded && canBrowse ? 'Hide' : 'Browse'} files for ${software.name}`}
          aria-describedby={captureNoteId} disabled={!canBrowse}>
          <Icon name="chevron" size={16} /><Icon name={unassigned ? 'folder' : 'monitor'} size={20} />
          <strong className="truncate" title={software.name}>{software.name}</strong>
        </button>
      </div>
      <span className={`status-label status-${statusStyle}`} title={statusNote}>
        {previouslyIndexed ? 'Previously indexed'
          : unverified ? reconciliationRequired ? 'Reconciliation required' : 'Unverified' : softwareStatusLabel(software)}
      </span>
      <label className="provider-select"><span className="sr-only">Provider for {software.name}</span>
        <span className="mobile-label" aria-hidden="true">Default provider</span>
        <select value={software.providerId ?? ''} disabled={mutationDisabled || !providers.length}
          onChange={(event) => {
            if (!mutationDisabled && event.target.value) void model.run('set_provider', { softwareId: software.id, providerId: event.target.value })
          }}>
          <option value="" disabled>Choose provider</option>
          {software.providerId && !provider && <option value={software.providerId} disabled>Unavailable provider</option>}
          {providers.map((item) => <option key={item.id} value={item.id}>{item.name}{item.readOnly ? ' (read-only)' : ''}</option>)}
        </select>
      </label>
      <label className="autosave-control">
        <input type="checkbox" role="switch" aria-label={`Autosave for ${software.name}`}
          checked={software.autosave} disabled={autosaveDisabled}
          title={fullScopeBlocked && !software.autosave ? `Autosave requires whole-${kind} backup.` : undefined}
          onChange={(event) => {
            const enabled = event.target.checked
            if (!autosaveDisabled && provider && (!enabled || !fullScopeBlocked)) void model.run('set_autosave', {
              softwareId: software.id, providerId: provider.id, enabled,
            })
          }} /><span className="mobile-label">Autosave</span>
      </label>
      <Button variant="secondary" icon="backup" title={captureNote ?? uploadBlock}
        aria-describedby={captureNoteId ?? (showManualDestination ? destinationNoteId : undefined)}
        disabled={wholeSourceUploadDisabled} onClick={() => { void upload() }}>Upload</Button>
    </div>
    {showManualDestination && <div className="local-inventory">
      <label className="field batch-provider">Manual upload destination
        <select aria-label={`Manual upload destination for ${software.name}`} aria-describedby={destinationNoteId}
          value={manualProviderId} disabled={manualUploadLocked || !writableProviders.length}
          onChange={(event) => {
            const id = event.target.value
            if (!manualUploadLocked && (!id || writableProviders.some((item) => item.id === id))) setManualProviderId(id)
          }}>
          <option value="" disabled={!writableDefault}>{writableDefault ? 'Use default provider' : 'Choose destination'}</option>
          {manualProviderId && !manualProvider && <option value={manualProviderId} disabled>Unavailable destination</option>}
          {alternateProviders.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select>
      </label>
      <p className="muted" id={destinationNoteId}>Applies to Upload and Upload selected only. The default provider and Autosave stay unchanged.</p>
    </div>}
    {preparingUpload && !inProgress && <p className="software-error muted" role="status">
      Preparing upload… Review the native confirmation when it appears.
    </p>}
    {captureNote && <p id={captureNoteId} className="software-error muted">{captureNote}</p>}
    {software.verificationPending && <div className="local-inventory">
      <p className="muted" role="status">{scanning
        ? 'Reconciliation is running. Backup controls become available after this app is verified.'
        : 'Reconciliation has not completed for this app. Its saved index alone cannot authorize a new backup.'}</p>
      {previouslyIndexed && unverified && reconciliationRequired && <p className="error-text">Reconciliation required</p>}
      {model.tracking?.phase !== 'provider_diagnostics_only' && <Button variant="secondary" icon="refresh"
        disabled={!canUse(model) || scanning || model.tracking?.enabled !== true}
        aria-label={`Reconcile apps for ${software.name}`}
        onClick={() => { void model.run('refresh_app_tracking', {}) }}>
        {model.busy === 'refresh_app_tracking' ? 'Starting reconciliation…' : scanning ? 'Reconciling apps…' : 'Reconcile apps'}
      </Button>}
      {!scanning && model.tracking?.enabled === false
        && <p className="muted">Enable app tracking above to approve and start reconciliation.</p>}
    </div>}
    {software.error && <p className="software-error error-text">{software.error}</p>}
    {expanded && canBrowse && <>
      <section className="local-inventory" aria-label={`Local inventory for ${software.name}`}>
        {startupNote && <p className="muted">{startupNote} A local index is not a saved backup.</p>}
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

function SourceList({ model, sources, unassigned = false, selected, selectionFull, onSelect }: {
  model: QuickSave; sources: Software[]; unassigned?: boolean; selected: ReadonlyMap<string, string>
  selectionFull: boolean; onSelect: (item: Software, checked: boolean) => void
}) {
  const [expanded, setExpanded] = useState<string | null>(null)
  const [page, setPage] = useState(0)
  const [filter, setFilter] = useState('')
  const matches = useMemo(() => {
    const query = filter.toLocaleLowerCase()
    return sources.filter((item) => item.name.toLocaleLowerCase().includes(query))
  }, [sources, filter])
  const visiblePage = Math.min(page, Math.max(0, Math.ceil(matches.length / PAGE_SIZE) - 1))
  const label = unassigned ? 'Unassigned' : 'Software'
  return <section className="card software-list" aria-label={label}>
    <div className="card-heading source-list-heading">
      <div className="min-width-zero"><h2>{label}</h2>
        {unassigned && <p className="muted">Tracked files and folders without a known app.</p>}</div>
      {(sources.length > PAGE_SIZE || !!filter) && <label className="field search-field">{unassigned ? 'Find unassigned sources' : 'Find software'}
        <input type="search" value={filter} maxLength={200} onChange={(event) => { setFilter(event.target.value); setPage(0); setExpanded(null) }} />
      </label>}
    </div>
    <div className="software-columns" aria-hidden="true"><span>Name</span><span>Status</span>
      <span>Default provider</span><span>Autosave</span><span /></div>
    {matches.length ? <ul>{matches.slice(visiblePage * PAGE_SIZE, (visiblePage + 1) * PAGE_SIZE).map((item) => <SourceRow
      key={item.id} software={item} model={model} expanded={expanded === item.id}
      selected={canSelectSource(item) && selected.has(item.id)} selectionFull={selectionFull}
      onSelect={(checked) => onSelect(item, checked)}
      onExpand={() => setExpanded(expanded === item.id ? null : item.id)} />)}</ul>
      : <p className="empty-line">{model.loading ? 'Loading local inventory…' : filter ? unassigned ? 'No matching sources.' : 'No matching software.'
        : unassigned ? 'No unassigned sources reported.'
          : model.tracking?.scanning ? 'App checks are in progress. Detected apps are listed separately.'
            : 'No tracked app sources reported.'}</p>}
    {matches.length > PAGE_SIZE && <div className="pagination">
      <span className="muted">{number(matches.length)} {unassigned ? 'sources' : 'software'} · Page {visiblePage + 1}</span>
      <Button variant="ghost" aria-label={unassigned ? 'Previous unassigned sources page' : undefined} disabled={visiblePage === 0}
        onClick={() => { setPage(visiblePage - 1); setExpanded(null) }}>Previous</Button>
      <Button variant="ghost" aria-label={unassigned ? 'Next unassigned sources page' : undefined} disabled={(visiblePage + 1) * PAGE_SIZE >= matches.length}
        onClick={() => { setPage(visiblePage + 1); setExpanded(null) }}>Next</Button>
    </div>}
  </section>
}

function BackupPage({ model }: { model: QuickSave }) {
  const [selected, setSelected] = useState<Map<string, string>>(new Map())
  const sources = model.trackedSources
  const diagnosticsOnly = model.tracking?.phase === 'provider_diagnostics_only'
  const inventoryBlock = diagnosticsOnly ? 'unverified' : model.tracking?.scanning ? 'scanning'
    : trackingPartiallyReady(model.tracking) ? 'partial'
      : inventoryNeedsReconciliation(model.tracking) ? 'reconciliation'
        : sources.some(sourceActionsLocked) ? 'unverified' : null
  const defaultProvider = availableProviders(model).find((provider) => !provider.readOnly)?.id
  const selectableIds = useMemo(() => new Set(sources.filter(canSelectSource).map((item) => item.id)), [sources])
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
  return <div className="page-stack">
    <div className="section-heading backup-heading"><p className="muted">Track files and folders with or without a known app. Local files stay on this device.</p>
      <div className="row-actions">
        <Button variant="secondary" icon="file" disabled={!canUse(model) || diagnosticsOnly} onClick={() => { void addFiles() }}>Add files</Button>
        <Button variant="secondary" icon="folder" disabled={!canUse(model) || diagnosticsOnly} onClick={() => { void trackFolder() }}>Track folder</Button>
      </div>
    </div>
    {model.busy === 'add_folder' && <p className="muted" role="status">Tracking folder… Review the native confirmation when it appears.</p>}
    {model.unassignedSources.length > 0 && <SourceList model={model} sources={model.unassignedSources} unassigned
      selected={selected} selectionFull={selectionFull} onSelect={select} />}
    <TrackingPanel model={model} />
    <DetectedApps tracking={model.tracking} />
    <UploadBatchControls model={model} selected={selectedApps} inventoryBlock={inventoryBlock}
      onClear={() => setSelected(new Map())} onUploaded={() => setSelected(new Map())} />
    {selectionFull && <p className="muted">512-app selection limit. “Preview upload all” freezes the full set of approved app sources for the chosen provider.</p>}
    <SourceList model={model} sources={model.trackedSoftware} selected={selected} selectionFull={selectionFull} onSelect={select} />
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
    <p className="muted">The native plan removes backup metadata and reclaimable payloads. Packs still used by retained backups are preserved.</p>
    <div className="delete-summary"><strong className="truncate" title={bundle.name}>{bundle.name}</strong>
      <span>{number(preview.items)} items · {bytes(preview.bytes)} logical data</span></div>
    <dl className="backup-identities">
      <div><dt>Provider</dt><dd>{model.dashboard?.providers.find((item) => item.id === bundle.providerId)?.name ?? bundle.providerId}</dd></div>
      {preview.entireApplication
        ? <div><dt>Application ID</dt><dd className="truncate" title={bundle.appId}>{bundle.appId}</dd></div>
        : <div><dt>Backup ID</dt><dd className="truncate" title={bundle.id}>{bundle.id}</dd></div>}
    </dl>
    {preview.physicalBytes !== undefined && <p className="preview-metric muted">{bytes(preview.physicalBytes)} physical data
      {preview.packCount !== undefined ? ` · ${number(preview.packCount)} packs` : ''}</p>}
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
        onClick={() => { void confirmDelete() }}>Delete with native confirmation</Button></div>
  </Dialog>
}

function RestoreDialog({ preview, plan, bundle, model, onClose }: {
  preview: RestorePreview; plan: RestorePlan; bundle: Bundle; model: QuickSave; onClose: () => void
}) {
  const [acknowledged, setAcknowledged] = useState(false)
  const [consumed, setConsumed] = useState(false)
  const [removeAcknowledged, setRemoveAcknowledged] = useState(false)
  const removals = preview.removalCount ?? 0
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
    <p className="dialog-note">Restore only the native-validated frozen plan below.</p>
    <div className="delete-summary">
      <strong className="truncate" title={bundle.name}>{bundle.name}</strong>
      <span>{number(preview.files)} files · {bytes(preview.bytes)}</span>
      <span>{restoreModes[plan.mode]}</span>
      <span className="truncate" title={plan.destination}>{plan.destination}</span>
    </div>
    <BundleCoverageNote bundle={bundle} />
    {preview.summary && <p className="preview-metric muted">{preview.summary}</p>}
    {(preview.conflicts.length > 0 || (preview.conflictCount ?? 0) > 0) && <details className="dependency-list">
      <summary>Conflicts ({number(preview.conflictCount ?? preview.conflicts.length)})</summary>
      {preview.conflictCount !== undefined && preview.conflictCount > preview.conflicts.length && <p className="muted">
        Showing {number(preview.conflicts.length)} of {number(preview.conflictCount)} native conflicts. The frozen plan retains the complete inventory.</p>}
      <ul>{preview.conflicts.map((conflict, index) => <li key={index}>
        <span className="truncate" title={conflict.path}>{conflict.path}</span>
        {conflict.reason && <p className="muted">{conflict.reason}</p>}
      </li>)}</ul>
    </details>}
    {(preview.blockingConflicts ?? 0) > 0 && <p className="error-text">
      {number(preview.blockingConflicts!)} blocking conflicts remain in the native plan. An acknowledgement cannot resolve them.</p>}
    {preview.requiresOverwriteAcknowledgement && <label className="acknowledgement">
      <input type="checkbox" checked={acknowledged} disabled={consumed || !!model.busy}
        onChange={(event) => setAcknowledged(event.target.checked)} />
      <span>I acknowledge overwriting the existing files covered by this frozen restore preview.</span>
    </label>}
    {removals > 0 && <label className="acknowledgement">
      <input type="checkbox" checked={removeAcknowledged} disabled={consumed || !!model.busy}
        onChange={(event) => setRemoveAcknowledged(event.target.checked)} />
      <span>Remove {number(removals)} existing local {removals === 1 ? 'entry' : 'entries'} marked as deleted in this backup from the selected destination.</span>
    </label>}
    {consumed && !model.busy && <p className="error-text">This restore preview has been submitted. Close and request a fresh preview before trying again.</p>}
    <div className="modal-actions">
      <Button variant="secondary" disabled={!!model.busy} onClick={onClose}>Cancel</Button>
      <Button icon="download" disabled={!canUse(model) || consumed || (preview.blockingConflicts ?? 0) > 0 || (preview.requiresOverwriteAcknowledgement && !acknowledged) || (removals > 0 && !removeAcknowledged)}
        onClick={() => { void confirmRestore() }}>Restore with native confirmation</Button>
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
    <div className="card-heading"><h2 className="truncate" title={provider.name}>{provider.name}</h2>
      <Button icon="refresh" variant="ghost" disabled={loading || !canUse(model)}
        onClick={refresh}>Refresh</Button></div>
    <div className="catalog-toolbar">
      {historyApp && <div className="section-heading"><h3 className="truncate" title={historyApp.name}>App history: {historyApp.name}</h3>
        <Button variant="ghost" onClick={() => { setHistoryApp(null); setCursors([undefined]) }}>All backups</Button></div>}
      <button type="button" className="text-button" aria-expanded={pendingOpen}
        onClick={() => setPendingOpen(!pendingOpen)}>{pendingOpen ? 'Hide pending deletions' : 'Show pending deletions'}</button>
    </div>
    {deleting && <section aria-label="Remote deletion status" aria-live="polite">
      <h3>Remote deletion: {deleting.name}</h3>
      <p>{deletionState === 'completed' ? 'Remote backup deletion completed. Local files were kept.'
        : deletionState && terminal(deletionState)
          ? 'Remote deletion did not complete. Some remote objects may already be removed. Review activity and pending deletion plans.'
          : deletion ? operationPhase(deletion) ?? 'Deleting remote backup…'
            : 'Deletion submitted. Waiting for native status; completion is not yet confirmed.'}</p>
      {deletion?.error && <p className="error-text">{deletion.error}</p>}
      <p className="muted">Operation: {deleting.id}</p>
      {deletion && <OperationDetails item={deletion} />}
      {model.pollIssue && <p className="error-text">{model.pollIssue}</p>}
    </section>}
    {pendingOpen && <PendingDeletions key={`${provider.id}:${round}`} providerId={provider.id} />}
    {loading && <p className="empty-line" role="status">Loading backups…</p>}
    {error && <InlineError message={error} onRetry={refresh} />}
    {result && <CatalogFreshnessNote page={result} />}
    {result && (result.items.length ? <>
      <ul className="bundle-list">{result.items.map((bundle) => <li key={bundle.id}>
        <button type="button" className={`bundle-choice ${selected?.id === bundle.id ? 'selected' : ''}`}
          aria-pressed={selected?.id === bundle.id} onClick={() => {
            setSelected(bundle); setBrowseFiles(false); setPreview(null); setRestore(null); setRestoreMode('create_new'); setApplyDeletionState(false)
          }}>
          <Icon name="folder" size={21} />
          <span className="bundle-copy"><strong className="truncate" title={bundle.name}>{bundle.name}</strong>
            <span>{date(bundle.createdAt ?? null)} · {number(bundle.fileCount ?? null)} files</span>
            <span>{backupScope(bundle)}{bundle.currentHead ? ' · Current head' : ''}</span></span>
          <span className="bundle-size">{bytes(bundle.logicalBytes ?? null)}</span><Icon name="chevron" size={17} />
        </button>
      </li>)}</ul>
      <div className="pagination"><span className="muted">Page {cursors.length}</span>
        <Button variant="ghost" disabled={loading || cursors.length === 1}
          onClick={() => setCursors((previous) => previous.slice(0, -1))}>Previous</Button>
        <Button variant="ghost" disabled={loading || !result.nextCursor || cursors.length >= 1_000}
          onClick={() => {
            if (result.nextCursor && !cursors.includes(result.nextCursor)) setCursors((previous) => [...previous, result.nextCursor!])
            else setError('The native backup cursor did not advance. Refresh from the first page.')
          }}>Next</Button>
      </div>
    </> : <p className="empty-line">No backups reported on this provider.</p>)}
    {selected && <div className="selected-bundle">
      <div className="section-heading"><div className="min-width-zero">
        <h3 className="truncate" title={selected.name}>{selected.name}</h3>
        {selected.compatibility && <p className="muted">{selected.compatibility}</p>}
      </div><div className="row-actions">
        <Button icon="download" disabled={!canUse(model)} onClick={() => { void download() }}>Download backup</Button>
        <Button icon="trash" variant="ghost" disabled={!canUse(model) || provider.readOnly}
          onClick={() => { void previewDelete() }}>Delete cloud backup</Button>
        <Button variant="ghost" disabled={!canUse(model) || provider.readOnly}
          onClick={() => { void previewDelete(true) }}>Delete all app backups</Button>
      </div></div>
      <BundleCoverageNote bundle={selected} />
      {!historyApp && <button type="button" className="text-button" onClick={() => {
        setHistoryApp({ id: selected.appId, name: selected.name }); setCursors([undefined])
      }}>View app history</button>}
      <details className="dependency-list">
        <summary>Restore options and backup details</summary>
        <label className="field">Restore mode
          <select value={restoreMode} disabled={!canUse(model)} onChange={(event) => { setRestoreMode(event.target.value as RestoreMode); setApplyDeletionState(false) }}>
            {Object.entries(restoreModes).map(([value, label]) => <option value={value} key={value}>{label}</option>)}
          </select>
        </label>
        {restoreMode === 'replace' && <label className="acknowledgement">
          <input type="checkbox" checked={applyDeletionState} disabled={!canUse(model)}
            onChange={(event) => setApplyDeletionState(event.target.checked)} />
          <span>Include recorded deletions when restoring the whole backup. Review local removals before confirming.</span>
        </label>}
        <BundleIdentities bundle={selected} />
      </details>
      <button type="button" className="text-button" aria-expanded={browseFiles}
        onClick={() => setBrowseFiles(!browseFiles)}>{browseFiles ? 'Hide files' : 'Browse individual files'}</button>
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
  </section>
}

function RestorePage({ model, onConnect }: { model: QuickSave; onConnect: () => void }) {
  const providers = availableProviders(model)
  const [providerId, setProviderId] = useState<string | null>(null)
  const selected = providers.find((provider) => provider.id === providerId)
  return <div className="page-stack">
    {trackingPartiallyReady(model.tracking) && <PartialTrackingWarning message={model.tracking?.error} />}
    <div className="section-heading"><h2>Backup providers</h2>
      <Button variant="secondary" icon="plus" disabled={!canUse(model) || model.dashboard?.cloudConnectionsDisabled === true} onClick={onConnect}>Connect providers</Button></div>
    {providers.length ? <div className="provider-cards">{providers.map((provider) => <button type="button" key={provider.id}
      className={`provider-card ${selected?.id === provider.id ? 'selected' : ''}`} aria-pressed={selected?.id === provider.id}
      onClick={() => setProviderId(provider.id)}>
      <Icon name="cloud" size={24} /><span className="provider-copy">
        <strong className="truncate" title={provider.name}>{provider.name}</strong>
        <span>{provider.kind}{provider.readOnly ? ' · Read-only' : ''}{provider.verifyOnUse ? ' · Verifies on use' : ''}</span></span><Icon name="chevron" size={16} />
    </button>)}</div> : <p className="empty-line card">Connect a provider to browse its backups.</p>}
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
          {page === 'overview' && <Overview model={model} onConnect={() => setProvidersOpen(true)} navigate={navigate} />}
          {page === 'backup' && <BackupPage model={model} />}
          {page === 'restore' && <RestorePage model={model} onConnect={() => setProvidersOpen(true)} />}
          <ActivityList model={model} />
          <BatchActivityList model={model} />
        </main>
      </div>
    </div>
    {providersOpen && model.dashboard?.cloudConnectionsDisabled !== true && <ProviderDialog model={model} onClose={() => setProvidersOpen(false)} />}
  </div>
}
