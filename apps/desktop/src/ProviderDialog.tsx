// SPDX-License-Identifier: GPL-3.0-only
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { api, chooseNoLandState, chooseRecoveryDestination, normalizeNoLandDiscovery, providerSelectable, record, safeError, type NoLandSource, type Provider, type ProviderType } from './api'
import { Icon } from './Icon'
import { date, number } from './format'
import type { QuickSave } from './useQuickSave'
import { Button, Dialog, InlineError } from './ui'
import { ReauthorizeDialog } from './ReauthorizeDialog'
import { useProviderAttempt } from './useProviderAttempt'

function objectRootLabel(kind: string): string | undefined {
  switch (kind) {
    case 'digitalocean_spaces': return 'space'
    case 'azure_blob': return 'container'
    case 'amazon_s3': case 'backblaze_b2': case 'cloudflare_r2': case 'wasabi':
    case 'generic_s3': case 'google_cloud_storage': return 'bucket'
  }
}

const folderProviders = new Set(['google_drive', 'microsoft_onedrive', 'dropbox', 'box', 'sftp', 'webdav'])

function destinationError(kind: string, values: Record<string, string>): string | null {
  const bucket = values.bucket?.trim() ?? ''
  if (bucket && (/[/\\:\s\p{Cc}]/u.test(bucket) || bucket === '.' || bucket === '..')) {
    return 'Enter the destination name, not a URL or path.'
  }
  if (kind === 'backblaze_b2' && bucket && (!/^[a-z0-9.-]{6,63}$/i.test(bucket)
    || /^b2-|^\.|\.$|\.\./i.test(bucket) || /^\d+(\.\d+){3}$/.test(bucket))) {
    return 'Enter a valid Backblaze bucket name: 6–63 characters using letters, digits, hyphens, or periods.'
  }
  if (kind === 'cloudflare_r2' && values.account_id?.trim() && !/^[0-9a-f]{32}$/i.test(values.account_id.trim())) {
    return 'Enter the 32-character Cloudflare account ID, not a token or endpoint.'
  }
  const path = (values.prefix ?? values.remote_path ?? '').trim().replace(/^\/+|\/+$/g, '')
  if (path && (/[:\\\p{Cc}]/u.test(path) || path.split('/').some((part) => ['', '.', '..'].includes(part)))) {
    return 'Use a path without empty segments, dot segments, colons, or backslashes.'
  }
  return null
}

export function ProviderDialog({ model, onClose }: { model: QuickSave; onClose: () => void }) {
  const [types, setTypes] = useState<ProviderType[]>([])
  const [kind, setKind] = useState('')
  const [values, setValues] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(model.native)
  const [error, setError] = useState<string | null>(null)
  const [round, setRound] = useState(0)
  const { checkingProviderId } = model
  const [importing, setImporting] = useState(false)
  const [sources, setSources] = useState<NoLandSource[]>([])
  const [sourceId, setSourceId] = useState('')
  const [importError, setImportError] = useState<string | null>(null)
  const [reauthorizing, setReauthorizing] = useState<{ provider: Provider; schema: ProviderType } | null>(null)
  const [exported, setExported] = useState(false)
  const importRound = useRef(0)
  const selected = types.find((type) => type.kind === kind)
  const selectedRoot = objectRootLabel(kind) ?? (selected?.fields.some((field) => field.name === 'bucket') ? 'bucket, space, or container' : undefined)
  const validationError = destinationError(kind, values)
  const missingField = selected?.fields.some((field) => field.required && !values[field.name]?.trim())
  const attempt = useProviderAttempt(model, useCallback((action) => {
    if (action !== 'reauthorize_provider') setValues({})
  }, []))
  const disabled = !model.ready || !!model.busy || !!attempt.pending || loading || importing
  const busyOutsideConnection = !!model.busy && !['connect_oauth', 'connect_provider', 'reauthorize_provider'].includes(model.busy)
  useEffect(() => () => { importRound.current += 1 }, [])
  useEffect(() => {
    if (!model.native) return
    let disposed = false
    setLoading(true)
    setError(null)
    void api.providerTypes().then((next) => {
      if (disposed) return
      setTypes(next)
      setKind(next[0]?.kind ?? '')
    }).catch((reason) => {
      if (!disposed) setError(safeError(reason))
    }).finally(() => { if (!disposed) setLoading(false) })
    return () => { disposed = true }
  }, [model.native, round])

  function connect(event: FormEvent) {
    event.preventDefault()
    if (!selected || disabled || missingField || validationError) return
    const fields: Record<string, string> = Object.create(null)
    const credentials: Record<string, string> = Object.create(null)
    for (const field of selected.fields) {
      const raw = values[field.name] ?? ''
      const value = ['bucket', 'account_id', 'region', 'client_id'].includes(field.name) ? raw.trim() : raw
      if (!value && !field.required) continue
      if (field.credential) credentials[field.name] = value
      else fields[field.name] = value
    }
    // Keep the draft only in this dialog until native Activity confirms completion.
    if (selected.auth === 'oauth') {
      void attempt.start('connect_oauth', {
        kind: selected.kind, name: selected.name,
        clientId: fields.client_id, clientSecret: fields.client_secret,
        fields: Object.fromEntries(Object.entries(fields).filter(([key]) => !['client_id', 'client_secret'].includes(key))
          .map(([key, value]) => [key === 'prefix' ? 'folder' : key, value])),
      })
    } else {
      void attempt.start('connect_provider', {
        kind: selected.kind, name: selected.name, bucket: fields.bucket, prefix: fields.prefix,
        fields: Object.fromEntries(Object.entries(fields).filter(([key]) => !['bucket', 'prefix'].includes(key))),
        credentials: { type: selected.credentialType, value: credentials },
      })
    }
  }
  async function importNoLand() {
    if (disabled) return
    const round = ++importRound.current
    setSources([]); setSourceId(''); setImportError(null); setImporting(true)
    try {
      const result = await model.run('discover_noland_import', {})
      if (result === undefined || importRound.current !== round) return
      const discovery = normalizeNoLandDiscovery(result)
      const selectedId = discovery.selectedId ?? (discovery.candidates.length === 1 ? discovery.candidates[0].id : undefined)
      if (selectedId) await model.run('import_noland', { sourceId: selectedId })
      else if (discovery.candidates.length > 1) {
        setSources(discovery.candidates)
        setSourceId(discovery.candidates[0].id)
      } else {
        setImportError('QuickSave couldn’t find No Land on this device. You can choose its state.json file under Advanced import.')
      }
    } catch (reason) {
      if (importRound.current === round) setImportError(safeError(reason))
    } finally {
      if (importRound.current === round) setImporting(false)
    }
  }
  async function importSelected() {
    if (disabled || !sources.some((source) => source.id === sourceId)) return
    const round = ++importRound.current
    const selectedId = sourceId
    setImporting(true)
    // Discovery IDs are native opaque references, never reconstructed paths.
    setSources([]); setSourceId('')
    try { await model.run('import_noland', { sourceId: selectedId }) }
    finally { if (importRound.current === round) setImporting(false) }
  }
  async function importAdvanced() {
    if (disabled) return
    setSources([]); setSourceId(''); setImportError(null)
    const stateFile = await model.pick(chooseNoLandState)
    if (stateFile) await model.run('import_noland', { stateFile })
  }
  function checkConnection(providerId: string) {
    if (disabled || checkingProviderId !== null) return
    attempt.clearFeedback()
    void model.checkProvider(providerId)
  }
  function reauthorize(provider: Provider) {
    const schema = types.find((type) => type.kind === provider.kind)
    if (disabled || !schema || (!providerSelectable(provider) && provider.status !== 'error')) return
    attempt.clearFeedback()
    model.dismissNotice()
    if (schema.auth === 'oauth') void attempt.start('reauthorize_provider', { providerId: provider.id })
    else setReauthorizing({ provider, schema })
  }
  async function exportRecoveryKey(provider: Provider) {
    if (disabled) return
    setExported(false)
    const destination = await model.pick(chooseRecoveryDestination)
    if (!destination) return
    const result = await model.run('export_recovery_key', { providerId: provider.id, destination })
    if (result === undefined) return
    if (record(result)?.written === true && record(result)?.keyMaterialReturned === false) setExported(true)
    else model.reportError('The native recovery-key export receipt is unavailable. No key material is shown in QuickSave.')
  }

  if (reauthorizing) return <ReauthorizeDialog provider={reauthorizing.provider} schema={reauthorizing.schema} model={model}
    onClose={() => setReauthorizing(null)} />
  const form = types.length > 0 && <form className="provider-form" onSubmit={connect} autoComplete="off">
      <h3>Add a connection</h3>
      <label className="field">Cloud provider
        <select value={kind} disabled={disabled} onChange={(event) => {
          if (event.target.value === kind) return
          setKind(event.target.value)
          setValues({})
          attempt.clearFeedback()
          model.dismissNotice()
        }}>{types.map((type) => <option key={type.kind} value={type.kind}>{type.name}</option>)}</select>
      </label>
      {selected?.kind === 'google_drive' && <p className="dialog-note">
        Use a Google Cloud OAuth Desktop app client with the Drive API enabled. QuickSave refreshes saved OAuth tokens automatically when it uses the provider.
      </p>}
      {selectedRoot ? <p className="dialog-note">
        Enter the exact name of the {selectedRoot}. With native approval, QuickSave may create it only if the provider confirms it is missing and your credentials allow creation. Provider charges may apply. An optional prefix is virtual and appears only when you upload a backup.
      </p> : selected && <p className="dialog-note">
        Enter the exact {kind === 'sftp' ? 'remote path' : 'folder path'}, or leave it blank to use the QuickSave folder. With native approval, QuickSave may create that path only if the provider confirms it is missing.
      </p>}
      {selected?.kind === 'microsoft_onedrive' && <p className="dialog-note">
        Sign in with a registered public client. QuickSave can connect when the account returns one supported drive; it won’t choose between multiple drives.
      </p>}
      {selected?.kind === 'sftp' && <p className="dialog-note">
        Use the server’s verified public host key (algorithm and base64 key), not its fingerprint.
      </p>}
      {selected?.fields.map((field) => <label className={`field ${field.type === 'toggle' ? 'field-toggle' : ''}`} key={`${kind}-${field.name}`}>{field.label}{!field.required && ' (optional)'}
        {field.type === 'select'
          ? <select value={values[field.name] ?? ''} required={field.required} disabled={disabled}
            onChange={(event) => setValues((previous) => ({ ...previous, [field.name]: event.target.value }))}>
            <option value="">Choose…</option>
            {field.options?.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
          : field.type === 'toggle' ? <input type="checkbox" checked={values[field.name] === 'true'} disabled={disabled}
            onChange={(event) => setValues((previous) => ({ ...previous, [field.name]: String(event.target.checked) }))} />
          : <input type={field.secret ? 'password' : field.type === 'number' ? 'number' : 'text'}
            value={values[field.name] ?? ''} required={field.required} disabled={disabled}
            maxLength={8_192} autoComplete="off" autoCapitalize="none" spellCheck={false}
            data-private={field.secret || field.type === 'password' ? 'true' : undefined}
            onChange={(event) => setValues((previous) => ({ ...previous, [field.name]: event.target.value }))} />}
      </label>)}
      {validationError && <p role="alert" className="dialog-note">{validationError}</p>}
      <Button type="submit" icon={selected?.auth === 'oauth' ? 'external' : 'plus'} disabled={disabled || !selected || missingField || !!validationError}>
        {attempt.pending === 'connect_oauth' || attempt.pending === 'connect_provider' ? 'Connecting…'
          : selected?.auth === 'oauth' ? `Continue with ${selected.name}` : 'Connect provider'}
      </Button>
    </form>
  return <Dialog title="Connect providers" sheet onClose={onClose} busy={busyOutsideConnection || importing}>
    {attempt.notice && <InlineError message={attempt.notice} onRetry={attempt.unverified ? model.resumePolling : undefined} />}
    {attempt.progress && <p role="status">{attempt.progress}</p>}
    {attempt.success && <p className="runtime-banner" role="status">{attempt.success}</p>}
    {attempt.pending === 'reauthorize_provider' && !attempt.unverified && !attempt.progress && <p role="status">Waiting for sign-in…</p>}
    {exported && <p className="runtime-banner" role="status">Recovery key exported. Keep the file private and separate from your backups.</p>}
    {loading && <p className="empty-line" role="status">Loading providers…</p>}
    {error && <InlineError message={error} onRetry={() => setRound((value) => value + 1)} />}
    {!model.native && <p className="empty-line">Open QuickSave desktop to connect a provider.</p>}
    <section className="provider-import"><div className="section-heading"><h3>Already use No Land?</h3>
      <Button variant="secondary" icon="download" disabled={disabled}
        onClick={() => { void importNoLand() }}>
        {importing ? 'Importing…' : 'Import No Land'}
      </Button></div>
      <p className="muted">Bring over your saved connections. Check each connection below to restore backups, then enable uploads if you want to save new ones.</p>
      {importError && <InlineError message={importError} />}
      {sources.length > 1 && <div className="import-source-picker">
        <label className="field">No Land source
          <select disabled={disabled} value={sourceId} onChange={(event) => setSourceId(event.target.value)}>
            {sources.map((source) => <option key={source.id} value={source.id}>{source.label}</option>)}
          </select>
        </label>
        {sources.filter((source) => source.id === sourceId).map((source) => <details className="dependency-list" key={source.id}>
          <summary>Source details</summary>
          <p className="truncate muted" title={source.path}>{source.path}</p>
          {source.modifiedAt && <p className="muted">Modified {date(source.modifiedAt)}</p>}
          {source.profileCount !== undefined && <p className="muted">{number(source.profileCount)} profiles</p>}
        </details>)}
        <div className="row-actions">
          <Button variant="secondary" disabled={disabled} onClick={() => {
            importRound.current += 1; setSources([]); setSourceId('')
          }}>Cancel source selection</Button>
          <Button disabled={disabled || !sourceId} onClick={() => { void importSelected() }}>Import selected No Land source</Button>
        </div>
      </div>}
      <details className="dependency-list"><summary>Advanced import</summary>
        <Button variant="ghost" disabled={disabled} onClick={() => { void importAdvanced() }}>Choose state.json manually</Button>
      </details>
    </section>
    {(model.dashboard?.providers.length ?? 0) > 0 && <section className="connected-list">
      <h3>Your connections</h3>
      <ul>{model.dashboard?.providers.map((provider) => {
        const connected = providerSelectable(provider)
        const needsCheck = provider.status === 'error' || provider.status === 'connecting'
        const needsRecovery = provider.repositoryRecoveryRequired === true
        const rootLabel = objectRootLabel(provider.kind)
        const canSetUp = needsCheck && !provider.verifyOnUse && provider.origin === 'quicksave' && provider.readOnly === false
        const checkTitle = canSetUp && rootLabel
          ? `Check access and, with native approval, create the configured ${rootLabel} if confirmed missing and permitted. Provider charges may apply.`
          : canSetUp && folderProviders.has(provider.kind)
            ? 'Check access and, with native approval, create the configured folder if confirmed missing'
            : 'Check access without writing to the cloud'
        const checking = checkingProviderId === provider.id
        const label = connected ? 'Connected' : provider.status === 'connecting' ? 'Check connection to finish setup'
          : provider.status === 'error' ? 'Needs attention' : 'Disconnected'
        return <li key={provider.id}>
          <span className={`connection-icon${connected ? ' connected' : ''}`}><Icon name={connected ? 'check' : 'cloud'} size={19} /></span>
          <div className="provider-copy"><strong className="truncate" title={provider.name}>{provider.name}</strong>
            <span>{needsRecovery ? 'Signed in · Repository recovery required'
              : label}{provider.readOnly ? ' · Read-only' : ''}{provider.origin === 'token' ? ' · Imported key' : ''}</span>
            {provider.error && <span className="error-text">{provider.error}</span>}
            {needsRecovery && <span className="muted">For a new backup location, connect to a different empty folder or prefix. Existing backup files will be left untouched.</span>}
          </div>
          <div className="row-actions">
            {needsCheck && <Button variant="secondary" icon="refresh"
              title={checkTitle}
              disabled={disabled || checkingProviderId !== null} aria-busy={checking} onClick={() => checkConnection(provider.id)}>
              {needsRecovery ? (checking ? 'Checking repository…' : 'Recheck repository') : (checking ? 'Checking connection…' : 'Check connection')}
            </Button>}
            {provider.readOnly && <Button variant="secondary" disabled={disabled || checking || !connected}
              onClick={() => { void model.run('authorize_provider_writes', { providerId: provider.id }) }}>Enable uploads</Button>}
            {!needsRecovery && (connected || provider.status === 'error') && <Button variant="secondary"
              disabled={disabled || checking || !types.some((type) => type.kind === provider.kind)}
              onClick={() => reauthorize(provider)}>Reauthorize</Button>}
            <Button variant="ghost" disabled={disabled}
              onClick={() => { void exportRecoveryKey(provider) }}>Export recovery key</Button>
            <Button variant="ghost" disabled={disabled || checking || provider.status === 'disconnected'}
              onClick={() => { attempt.clearFeedback(); void model.run('disconnect_provider', { providerId: provider.id }) }}>Disconnect</Button>
          </div>
        </li>
      })}</ul>
    </section>}
    {form}
    {!loading && !error && model.native && types.length === 0 && <p className="empty-line">No providers are available.</p>}
  </Dialog>
}
