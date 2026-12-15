import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { open, save } from '@tauri-apps/plugin-dialog'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import App from './App'
import { record, type Activity, type AppTracking, type Software } from './api'
import { POLL_INTERVAL_MS } from './useQuickSave'
import { bytes } from './format'
import { activity, appTracking, batchPreview, batchStatus, bundle, dashboard, files, importDiscovery, paths, preview, provider, providerTypes, respond, restorePreview, software, type Call } from './test/fixtures'
import { createLocalInventoryFixture } from './test/localInventory'
import { catalogBackendFixture } from './test/backendFixtures'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(), isTauri: vi.fn(() => true) }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))
let calls: Call[]
let nativeDashboard = structuredClone(dashboard)
let nativeTracking: AppTracking
let nativeDiscovery: unknown
let nativeRestorePreview: unknown
let nativeBatchPreview: unknown
let executeResult: unknown
let action: string
beforeEach(() => {
  calls = []
  action = ''
  nativeDashboard = structuredClone(dashboard)
  nativeTracking = structuredClone(appTracking)
  nativeDiscovery = structuredClone(importDiscovery)
  nativeRestorePreview = structuredClone(restorePreview)
  nativeBatchPreview = structuredClone(batchPreview)
  executeResult = undefined
  vi.mocked(isTauri).mockReturnValue(true)
  vi.mocked(open).mockReset()
  vi.mocked(save).mockReset()
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
    if (command === 'workspace_prepare') { action = String(record(args)?.action); return { ticketId: `ticket-${action}` } }
    if (command === 'workspace_execute') {
      if (action === 'preview_delete') return preview
      if (action === 'preview_restore') return nativeRestorePreview
      if (action === 'preview_upload_all') return nativeBatchPreview
      if (action === 'discover_noland_import') return nativeDiscovery
      if (action === 'enable_app_tracking' || action === 'refresh_app_tracking') {
        return executeResult ?? { appTracking: nativeTracking }
      }
      return executeResult ?? nativeDashboard
    }
    if (record(args)?.query === 'dashboard') return nativeDashboard
    if (record(args)?.query === 'app_tracking') return nativeTracking
    return respond(command, args as Record<string, unknown>)
  })
})
afterEach(() => { cleanup(); vi.useRealTimers() })
const preparations = () => calls.filter((call) => call.command === 'workspace_prepare')
const affectedApp = { ...software, id: 'affected-software', name: 'Affected app', verificationPending: true }
const savedIndexWarning = 'Some saved local indexes could not be verified. Existing records are retained.'
function mockPartialSavedIndexCheck() {
  nativeDashboard.software = [{ ...software, appId: 'verified-app-test', localIndexReady: true }, affectedApp]
  nativeTracking = { ...appTracking, state: 'ready', scanning: false, incomplete: true, phase: 'reconciliation_required',
    error: savedIndexWarning, completedApps: 2, totalApps: 2, indexedApplications: 1,
    diagnostics: [{ name: affectedApp.name, message: 'The saved source could not be verified.' }] }
}
function deferExecution() {
  let resolve!: (value: unknown) => void
  let reject!: (reason: Error) => void
  const original = vi.mocked(invoke).getMockImplementation()!
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    if (command !== 'workspace_execute') return original(command, args)
    calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
    return new Promise((success, failure) => { resolve = success; reject = failure })
  })
  return { resolve: (value: unknown) => resolve(value), reject: (reason: Error) => reject(reason) }
}
async function ready() {
  render(<App />)
  await screen.findByText('Desktop')
}
function openTrackingDiagnostics(panel: HTMLElement) {
  const details = within(panel).getByText(/Discovery diagnostics/).closest('details')!
  details.open = true
  fireEvent(details, new Event('toggle', { bubbles: true }))
}
async function backup() {
  await ready()
  fireEvent.click(screen.getByRole('button', { name: 'Backup' }))
}
async function restore() {
  await ready()
  fireEvent.click(screen.getByRole('button', { name: 'Restore' }))
  fireEvent.click(screen.getByRole('button', { name: /Test drive drive/ }))
  await screen.findByRole('button', { name: /Test backup/ })
  fireEvent.click(screen.getByRole('button', { name: /Test backup/ }))
}
async function providers() {
  await ready()
  const opener = screen.getByRole('button', { name: 'Connect providers' })
  opener.focus()
  fireEvent.click(opener)
  const dialog = screen.getByRole('dialog', { name: 'Connect providers' })
  await within(dialog).findByLabelText('Cloud provider')
  return dialog
}
const connectOperation: Activity = { id: 'connect-test', kind: 'connect', name: 'Test connection', state: 'running' }
function mockProviderActivity() {
  executeResult = { operationId: connectOperation.id }
  const original = vi.mocked(invoke).getMockImplementation()!
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    const query = record(args)?.query
    if (query === 'activity') return { activity: nativeDashboard.activity }
    if (query === 'operation' && record(record(args)?.params)?.operationId === connectOperation.id) {
      const operation = nativeDashboard.activity.find((item) => item.id === connectOperation.id)
      if (!operation) throw new Error('Test operation is unavailable')
      return operation
    }
    return original(command, args)
  })
}
async function providersWithManualPolling() {
  vi.useFakeTimers()
  await act(async () => { render(<App />) })
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Connect providers' })) })
  return screen.getByRole('dialog', { name: 'Connect providers' })
}

describe('simple three-page workspace', () => {
  it('has exactly Overview, Backup and Restore navigation and no legacy forms or hero', async () => {
    await ready()
    const navigation = screen.getByRole('navigation', { name: 'Main navigation' })
    expect(within(navigation).getAllByRole('button').map((button) => button.textContent)).toEqual(['Overview', 'Backup', 'Restore'])
    expect(screen.queryByText('Capabilities')).toBeNull()
    expect(screen.queryByText(/recovery.key/i)).toBeNull()
    expect(screen.queryByText(/repository folder/i)).toBeNull()
    expect(screen.queryByText(/A safer place/i)).toBeNull()
    expect(screen.getAllByText('Needs backup')).toHaveLength(2)
    expect(screen.getByRole('heading', { name: 'Cloud providers' })).toBeTruthy()
    expect(calls.every((call) => call.command === 'workspace_query')).toBe(true)
  })
  it('disables native actions in browser preview without data or native calls', () => {
    vi.mocked(isTauri).mockReturnValue(false)
    render(<App />)
    expect(screen.getByText(/Browser preview only/)).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Connect providers' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Backup' }))
    expect((screen.getByRole('button', { name: 'Enable app tracking' }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Add files' }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Track folder' }).disabled).toBe(true)
    expect(screen.queryByText(software.name)).toBeNull()
    expect(invoke).not.toHaveBeenCalled()
    expect(open).not.toHaveBeenCalled()
  })
  it('renders long untrusted names as bounded text with no HTML interpretation', async () => {
    const long = `<img src=x onerror=bad()>${'long-software-name-'.repeat(100)}`
    nativeDashboard.software[0].name = long
    await backup()
    const title = screen.getByTitle(long)
    expect(title.className).toContain('truncate')
    expect(title.textContent).toBe(long)
    expect(title.querySelector('img')).toBeNull()
  })
  it('bounds discovered software DOM and provides explicit pagination', async () => {
    nativeDashboard.software = Array.from({ length: 1000 }, (_, index) => ({
      ...software, id: `software-${index}`, name: `Test software ${index}`,
    }))
    await backup()
    expect(screen.getAllByRole('button', { name: /^Browse files for/ })).toHaveLength(20)
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(screen.getByTitle('Test software 20')).toBeTruthy()
    expect(screen.queryByTitle('Test software 0')).toBeNull()
  })
})

describe('provider sheet and native privacy', () => {
  it('explains why the inspection workspace cannot open a provider connection form', async () => {
    nativeDashboard.cloudConnectionsDisabled = true
    await ready()
    for (const page of ['Overview', 'Restore']) {
      fireEvent.click(screen.getByRole('button', { name: page }))
      expect(screen.getByText(/Cloud connections are disabled in this inspection window/)).toBeTruthy()
      const connect = screen.getByRole<HTMLButtonElement>('button', { name: 'Connect providers' })
      expect(connect.disabled).toBe(true)
      fireEvent.click(connect)
      expect(screen.queryByRole('dialog')).toBeNull()
    }
    expect(preparations()).toEqual([])
  })
  const driveProvider = { ...provider, kind: 'google_drive' }

  it('loads provider schemas on demand and connects Google Drive with its configured folder in one native ticket', async () => {
    const original = vi.mocked(invoke).getMockImplementation()!
    const googleDrive = { ...providerTypes[0], kind: 'google_drive', fields: [
      ...providerTypes[0].fields,
      { key: 'prefix', label: 'Folder / prefix', required: false, credential: false, fieldType: 'text' },
    ] }
    vi.mocked(invoke).mockImplementation(async (command, args) => record(args)?.query === 'provider_types'
      ? [googleDrive, ...providerTypes.slice(1)] : original(command, args))
    await ready()
    expect(calls.some((call) => call.args.query === 'provider_types')).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Connect providers' }))
    const dialog = screen.getByRole('dialog', { name: 'Connect providers' })
    await within(dialog).findByLabelText('Cloud provider')
    const name = within(dialog).getByLabelText('Connection name') as HTMLInputElement
    expect(name.readOnly).toBe(true)
    expect(name.value).toBe('Google Drive')
    expect(within(dialog).getByText(/leave it blank to use the QuickSave folder/)).toBeTruthy()
    expect(within(dialog).getByText(/QuickSave may create that path only if the provider confirms it is missing/)).toBeTruthy()
    expect(within(dialog).getByText(/does not upload test data, create a catalog, or modify existing backups/)).toBeTruthy()
    expect(within(dialog).queryByRole('button', { name: /create.*folder/i })).toBeNull()
    const secret = within(dialog).getByLabelText('Client secret (optional)') as HTMLInputElement
    const folder = within(dialog).getByLabelText('Folder / prefix (optional)') as HTMLInputElement
    fireEvent.change(secret, { target: { value: 'test-private-secret' } })
    fireEvent.change(folder, { target: { value: 'test-drive-folder' } })
    // Native completion can already be in the model when the receipt reaches the dialog.
    mockProviderActivity()
    nativeDashboard.activity = [{ ...connectOperation, state: 'completed' }]
    fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' }))
    await waitFor(() => expect(secret.value).toBe(''))
    expect(folder.value).toBe('')
    expect(calls.filter((call) => call.command !== 'workspace_query')).toEqual([
      { command: 'workspace_prepare', args: { action: 'connect_oauth', params: {
        kind: 'google_drive', name: 'Google Drive', clientSecret: 'test-private-secret', fields: { folder: 'test-drive-folder' },
      } } },
      { command: 'workspace_execute', args: { ticketId: 'ticket-connect_oauth' } },
    ])
    expect(screen.queryByText('test-private-secret')).toBeNull()
    expect(within(dialog).queryByLabelText(/token/i)).toBeNull()
  })
  it('renders required private provider fields dynamically and retains them after a failed request', async () => {
    const dialog = await providers()
    fireEvent.change(within(dialog).getByLabelText('Cloud provider'), { target: { value: 's3' } })
    for (const [label, value] of [['Bucket', 'test-bucket'], ['Access key', 'test-access'], ['Secret key', 'test-secret'], ['Region', 'isolated-test']]) {
      fireEvent.change(within(dialog).getByLabelText(label), { target: { value } })
    }
    expect((within(dialog).getByLabelText('Secret key') as HTMLInputElement).type).toBe('password')
    expect((within(dialog).getByLabelText('Access key') as HTMLInputElement).required).toBe(true)
    vi.mocked(invoke).mockRejectedValueOnce(new Error('backend echoed test-secret'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Connect provider' }))
    await within(dialog).findByRole('alert')
    expect((within(dialog).getByLabelText('Secret key') as HTMLInputElement).value).toBe('test-secret')
    expect(dialog.textContent).not.toContain('test-secret')
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)
  })
  it('validates the Backblaze bucket as entered and submits it separately from the B2 keys', async () => {
    const original = vi.mocked(invoke).getMockImplementation()!
    const backblaze = { kind: 'backblaze_b2', label: 'Backblaze B2', isOauth: false, credentialType: 'backblaze_b2', fields: [
      { key: 'bucket', label: 'Bucket', required: true, credential: false, fieldType: 'text' },
      { key: 'key_id', label: 'Application key ID', required: true, credential: true, fieldType: 'text' },
      { key: 'application_key', label: 'Application key', required: true, credential: true, fieldType: 'password' },
    ] }
    vi.mocked(invoke).mockImplementation(async (command, args) => record(args)?.query === 'provider_types'
      ? [backblaze] : original(command, args))
    const dialog = await providers()
    const field = within(dialog).getByLabelText('Bucket')
    expect(within(dialog).getByText(/Enter the exact name of the bucket.*Provider charges may apply.*optional prefix is virtual/)).toBeTruthy()
    expect(within(dialog).queryByRole('button', { name: /create.*bucket/i })).toBeNull()
    fireEvent.change(field, { target: { value: 'b2-no' } })
    fireEvent.change(within(dialog).getByLabelText('Application key ID'), { target: { value: 'test-id' } })
    fireEvent.change(within(dialog).getByLabelText('Application key'), { target: { value: 'test-key' } })
    const button = within(dialog).getByRole<HTMLButtonElement>('button', { name: 'Connect provider' })
    expect(within(dialog).getByText(/Enter a valid Backblaze bucket name/)).toBeTruthy()
    expect(button.disabled).toBe(true)
    expect(preparations()).toHaveLength(0)
    fireEvent.change(field, { target: { value: ' test-bucket ' } })
    expect(button.disabled).toBe(false)
    fireEvent.click(button)
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'connect_provider', params: {
      kind: 'backblaze_b2', name: 'Backblaze B2', bucket: 'test-bucket', fields: {},
      credentials: { type: 'backblaze_b2', value: { key_id: 'test-id', application_key: 'test-key' } },
    } })
  })
  it('sends No Land credential type/value and separate bucket/prefix fields without leaking secrets', async () => {
    const dialog = await providers()
    fireEvent.change(within(dialog).getByLabelText('Cloud provider'), { target: { value: 's3' } })
    for (const [label, value] of [
      ['Bucket', 'test-bucket'], ['Access key', 'test-access'], ['Secret key', 'test-secret'],
      ['Region', 'isolated-test'], ['Folder / prefix (optional)', 'test-prefix'],
    ]) fireEvent.change(within(dialog).getByLabelText(label), { target: { value } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Connect provider' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'connect_provider', params: {
      kind: 's3', name: 'S3', bucket: 'test-bucket', prefix: 'test-prefix', fields: { region: 'isolated-test' },
      credentials: { type: 's3', value: { access_key_id: 'test-access', secret_access_key: 'test-secret' } },
    } })
    expect(dialog.textContent).not.toContain('test-secret')
    await within(dialog).findByText(/native operation ID is unavailable/)
    expect((within(dialog).getByLabelText('Secret key') as HTMLInputElement).value).toBe('test-secret')
  })
  it.each(['failed', 'cancelled'] as const)('retains the draft when its accepted connection ends as %s', async (state) => {
    const dialog = await providersWithManualPolling()
    mockProviderActivity()
    const unrelated = { ...connectOperation, id: 'other-connect-test', state: 'completed' as const }
    nativeDashboard.activity = [unrelated, connectOperation]
    const secret = within(dialog).getByLabelText('Client secret (optional)') as HTMLInputElement
    fireEvent.change(secret, { target: { value: 'test-draft-secret' } })
    await act(async () => { fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' })) })
    const pending = within(dialog).getByRole('button', { name: 'Awaiting native connection…' }) as HTMLButtonElement
    expect(pending.disabled).toBe(true)
    expect(secret.value).toBe('test-draft-secret')
    fireEvent.submit(secret.form!)
    expect(preparations()).toHaveLength(1)
    const error = 'Native provider verification failed. Check the provider settings.'
    nativeDashboard.activity = [unrelated, { ...connectOperation, state, ...(state === 'failed' ? { error } : {}) }]
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) })
    expect(within(dialog).getByRole('alert').textContent).toBe(state === 'failed' ? error : 'Connection was cancelled.')
    expect(secret.value).toBe('test-draft-secret')
    expect((within(dialog).getByRole('button', { name: 'Continue with native OAuth' }) as HTMLButtonElement).disabled).toBe(false)
  })
  it('shows the automatic provider check inline and distinguishes a saved profile from a failed sign-in', async () => {
    const dialog = await providersWithManualPolling()
    mockProviderActivity()
    nativeDashboard.activity = [{ ...connectOperation, phase: 'authorizing_oauth' }]
    await act(async () => { fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' })) })
    expect(within(dialog).getByText('Waiting for sign-in in your browser…')).toBeTruthy()
    nativeDashboard.activity = [{ ...connectOperation, phase: 'verifying_provider_access', providerId: provider.id }]
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) })
    expect(within(dialog).getByText('Checking access to the saved destination…')).toBeTruthy()
    nativeDashboard.activity = [{ ...connectOperation, state: 'failed', providerId: provider.id, error: 'The folder does not exist.' }]
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) })
    expect(within(dialog).getByRole('alert').textContent).toContain('The profile was saved; use the existing connection rather than adding it again.')
    expect(preparations()).toHaveLength(1)
  })
  it('shows the latest successful connection separately from an older failure and an upload', async () => {
    nativeDashboard.providers = []
    nativeDashboard.summary.connectedProviders = 0
    const olderFailure = { ...connectOperation, id: 'older-connect-test', name: 'Earlier connection',
      state: 'failed' as const, error: 'Previous connection failed.' }
    nativeDashboard.activity = [olderFailure]
    const dialog = await providersWithManualPolling()
    mockProviderActivity()
    nativeDashboard.activity = [connectOperation, olderFailure]
    await act(async () => { fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' })) })
    expect(within(dialog).queryByText(/Connection saved and read access verified/)).toBeNull()
    expect(within(dialog).queryByRole('alert')).toBeNull()

    nativeDashboard.activity = [{ ...connectOperation, state: 'completed', providerId: provider.id }, olderFailure]
    nativeDashboard.providers = [driveProvider]
    nativeDashboard.summary.connectedProviders = 1
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) })
    expect(within(dialog).getByText('Connection saved and read access verified. Connect does not upload backups.')).toBeTruthy()
    expect(within(dialog).getByText('connected')).toBeTruthy()
    expect(screen.getByText('Earlier connection')).toBeTruthy()
    expect(within(dialog).queryByRole('alert')).toBeNull()
    expect(preparations()).toHaveLength(1)
  })
  it('can check missing status again without resubmitting or discarding the draft', async () => {
    const dialog = await providers()
    mockProviderActivity()
    const secret = within(dialog).getByLabelText('Client secret (optional)') as HTMLInputElement
    fireEvent.change(secret, { target: { value: 'test-draft-secret' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' }))
    await within(dialog).findByText(/status could not be verified/)
    expect(secret.value).toBe('test-draft-secret')
    expect((within(dialog).getByRole('button', { name: 'Awaiting native connection…' }) as HTMLButtonElement).disabled).toBe(true)
    nativeDashboard.activity = [{ ...connectOperation, state: 'completed' }]
    fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(secret.value).toBe(''))
    expect(preparations()).toHaveLength(1)
  })
  it('allows closing before the native receipt and starts with an empty draft on reopen', async () => {
    const dialog = await providers()
    const pending = deferExecution()
    fireEvent.change(within(dialog).getByLabelText('Client secret (optional)'), { target: { value: 'test-draft-secret' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' }))
    await waitFor(() => expect(calls.some((call) => call.command === 'workspace_execute')).toBe(true))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close connect providers' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    await act(async () => { pending.resolve({ operationId: connectOperation.id }) })
    fireEvent.click(screen.getByRole('button', { name: 'Connect providers' }))
    const reopened = screen.getByRole('dialog', { name: 'Connect providers' })
    const secret = await within(reopened).findByLabelText('Client secret (optional)') as HTMLInputElement
    expect(secret.value).toBe('')
  })
  it('discards the draft on a provider switch and derives the name from each schema label', async () => {
    const dialog = await providers()
    const providerType = within(dialog).getByLabelText('Cloud provider')
    const name = within(dialog).getByLabelText('Connection name') as HTMLInputElement
    fireEvent.change(within(dialog).getByLabelText('Client secret (optional)'), { target: { value: 'test-draft-secret' } })
    fireEvent.change(providerType, { target: { value: 's3' } })
    expect(name.value).toBe('S3')
    expect(name.readOnly).toBe(true)
    fireEvent.change(providerType, { target: { value: 'drive' } })
    expect(name.value).toBe('Google Drive')
    expect((within(dialog).getByLabelText('Client secret (optional)') as HTMLInputElement).value).toBe('')
  })
  it('automatically discovers and imports one native No Land source without asking for a file path', async () => {
    const dialog = await providers()
    const secret = within(dialog).getByLabelText('Client secret (optional)') as HTMLInputElement
    fireEvent.change(secret, { target: { value: 'test-draft-secret' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import No Land' }))
    await waitFor(() => expect(preparations()).toHaveLength(2))
    expect(secret.value).toBe('test-draft-secret')
    expect(preparations().map((call) => call.args)).toEqual([
      { action: 'discover_noland_import', params: {} },
      { action: 'import_noland', params: { sourceId: 'noland-source-test' } },
    ])
    expect(calls[ calls.findIndex((call) => call.command === 'workspace_prepare') + 1 ]).toEqual({
      command: 'workspace_execute', args: { ticketId: 'ticket-discover_noland_import' },
    })
    expect(open).not.toHaveBeenCalled()
    expect(within(dialog).queryByLabelText('No Land source')).toBeNull()
    expect(calls.some((call) => call.args.query === 'noland_import_preview')).toBe(false)
    expect(calls.every((call) => !/state|keychain|vault/.test(call.command))).toBe(true)
  })
  it('does not execute discovery or import when native discovery consent is cancelled', async () => {
    const dialog = await providers()
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native discovery cancelled'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import No Land' }))
    await within(dialog).findByText('Native discovery cancelled')
    expect(preparations()).toHaveLength(0)
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)
    expect(open).not.toHaveBeenCalled()
  })
  it('asks for a source only when native discovery returns several unresolved candidates', async () => {
    nativeDiscovery = { candidates: [
      importDiscovery.candidates[0],
      { id: 'noland-source-other', label: 'Other isolated No Land source', path: '/isolated-test/other/state.json', profileCount: 2 },
    ] }
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import No Land' }))
    const chooser = await within(dialog).findByLabelText('No Land source')
    expect(preparations().map((call) => call.args.action)).toEqual(['discover_noland_import'])
    expect(open).not.toHaveBeenCalled()
    fireEvent.change(chooser, { target: { value: 'noland-source-other' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import selected No Land source' }))
    await waitFor(() => expect(preparations()).toHaveLength(2))
    expect(preparations()[1].args).toEqual({ action: 'import_noland', params: { sourceId: 'noland-source-other' } })
    expect(open).not.toHaveBeenCalled()
  })
  it('cancels multiple-source selection without importing or opening a file picker', async () => {
    nativeDiscovery = { candidates: [
      importDiscovery.candidates[0],
      { id: 'noland-source-other', label: 'Other isolated source', path: '/isolated-test/other/state.json' },
    ] }
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import No Land' }))
    await within(dialog).findByLabelText('No Land source')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel source selection' }))
    expect(within(dialog).queryByLabelText('No Land source')).toBeNull()
    expect(preparations().map((call) => call.args.action)).toEqual(['discover_noland_import'])
    expect(open).not.toHaveBeenCalled()
  })
  it('uses a native-selected source without a redundant chooser or a JS path search', async () => {
    nativeDiscovery = { candidates: [
      importDiscovery.candidates[0],
      { id: 'noland-selected', label: 'Native selected source', path: '/isolated-test/native-selected/state.json' },
    ], selectedId: 'noland-selected' }
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import No Land' }))
    await waitFor(() => expect(preparations()).toHaveLength(2))
    expect(preparations()[1].args).toEqual({ action: 'import_noland', params: { sourceId: 'noland-selected' } })
    expect(within(dialog).queryByLabelText('No Land source')).toBeNull()
    expect(open).not.toHaveBeenCalled()
  })
  it('reports no discovered source without creating a candidate or asking for a state-file path', async () => {
    nativeDiscovery = { candidates: [] }
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import No Land' }))
    await within(dialog).findByText('No No Land state.json was found in the approved locations.')
    expect(within(dialog).queryByLabelText('No Land source')).toBeNull()
    expect(preparations().map((call) => call.args.action)).toEqual(['discover_noland_import'])
    expect(open).not.toHaveBeenCalled()
    expect(within(dialog).getByText('Advanced import').closest('details')?.open).toBe(false)
  })
  it('retains an explicitly advanced manual JSON picker and does nothing when it is cancelled', async () => {
    const dialog = await providers()
    fireEvent.click(within(dialog).getByText('Advanced import'))
    vi.mocked(open).mockResolvedValueOnce(null).mockResolvedValueOnce(paths.stateFile)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Choose state.json manually' }))
    await waitFor(() => expect(open).toHaveBeenCalledTimes(1))
    await waitFor(() => expect((within(dialog).getByRole('button', { name: 'Choose state.json manually' }) as HTMLButtonElement).disabled).toBe(false))
    expect(preparations()).toHaveLength(0)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Choose state.json manually' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'import_noland', params: { stateFile: paths.stateFile } })
  })
  it('rejects an invalid native selected source instead of deriving one from its path', async () => {
    nativeDiscovery = { ...importDiscovery, selectedId: 'not-discovered' }
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Import No Land' }))
    await within(dialog).findByText('The selected No Land source is not in the native discovery result.')
    expect(preparations().map((call) => call.args.action)).toEqual(['discover_noland_import'])
    expect(open).not.toHaveBeenCalled()
  })
  it('offers a separate native write grant for read-only imports and does not claim it early', async () => {
    nativeDashboard.providers[0].readOnly = true
    nativeDashboard.providers[0].origin = 'noland'
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Enable uploads' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'authorize_provider_writes', params: { providerId: provider.id } })
    expect(within(dialog).getByText(/Read-only/)).toBeTruthy()
  })
  it('keeps unverified provider status explicit and excludes it from restore connections', async () => {
    nativeDashboard.providers[0].status = 'error'
    nativeDashboard.providers[0].error = 'Test health verification unavailable'
    nativeDashboard.summary.connectedProviders = 0
    const dialog = await providers()
    expect(within(dialog).getByText('error')).toBeTruthy()
    expect(within(dialog).getByText('Test health verification unavailable')).toBeTruthy()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close connect providers' }))
    fireEvent.click(screen.getByRole('button', { name: 'Restore' }))
    expect(screen.queryByRole('button', { name: /Test drive drive/ })).toBeNull()
  })
  it('refreshes a newly configured profile after failed health verification without calling it connected', async () => {
    nativeDashboard.providers = []
    nativeDashboard.summary.connectedProviders = 0
    const dialog = await providers()
    nativeDashboard.providers = [{ ...provider, status: 'error', error: 'Provider access has not been verified.' }]
    vi.mocked(invoke).mockRejectedValueOnce(new Error('test health failure'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' }))
    await within(dialog).findByText('Provider access has not been verified.')
    expect(within(dialog).getByText('error')).toBeTruthy()
    expect(within(dialog).queryByText('connected')).toBeNull()
  })
  it.each(['error', 'connecting'] as const)('rechecks a %s profile with exact native consent and never claims success after failure', async (status) => {
    nativeDashboard.providers[0] = { ...provider, status, readOnly: true, origin: 'noland' }
    nativeDashboard.summary.connectedProviders = 0
    const dialog = await providers()
    const pending = deferExecution()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Check connection' }))
    const checking = await within(dialog).findByRole('button', { name: 'Checking connection…' }) as HTMLButtonElement
    await waitFor(() => expect(calls.some((call) => call.command === 'workspace_execute')).toBe(true))
    expect(checking.disabled).toBe(true)
    expect(checking.getAttribute('aria-busy')).toBe('true')
    expect(within(dialog).getByText(`${status} · Read-only`)).toBeTruthy()
    expect(within(dialog).queryByText('connected · Read-only')).toBeNull()
    fireEvent.click(checking)
    const prepareIndex = calls.findIndex((call) => call.command === 'workspace_prepare')
    expect(calls.slice(prepareIndex, prepareIndex + 2)).toEqual([
      { command: 'workspace_prepare', args: { action: 'verify_provider', params: { providerId: provider.id } } },
      { command: 'workspace_execute', args: { ticketId: 'ticket-verify_provider' } },
    ])
    await act(async () => { pending.reject(new Error('Read-only health check is still offline')) })
    await within(dialog).findByText('Read-only health check is still offline')
    const retry = within(dialog).getByRole('button', { name: 'Check connection' }) as HTMLButtonElement
    await waitFor(() => expect(retry.disabled).toBe(false))
    expect(within(dialog).getByText(`${status} · Read-only`)).toBeTruthy()
    expect(within(dialog).queryByText('connected · Read-only')).toBeNull()
    expect((within(dialog).getByRole('button', { name: 'Enable uploads' }) as HTMLButtonElement).disabled).toBe(true)
    expect(preparations()).toHaveLength(1)
    expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1)
  })
  it('updates only the selected profile after a native-confirmed health check and keeps read-only policy', async () => {
    nativeDashboard.providers = [
      { ...provider, status: 'error', readOnly: true, origin: 'noland' },
      { ...provider, id: 'provider-other', name: 'Other test provider', status: 'connecting' },
    ]
    nativeDashboard.summary.connectedProviders = 0
    const dialog = await providers()
    const row = within(dialog).getByTitle(provider.name).closest('li')!
    const otherRow = within(dialog).getByTitle('Other test provider').closest('li')!
    const pending = deferExecution()
    fireEvent.click(within(row).getByRole('button', { name: 'Check connection' }))
    await within(row).findByRole('button', { name: 'Checking connection…' })
    await waitFor(() => expect(calls.some((call) => call.command === 'workspace_execute')).toBe(true))
    expect((within(otherRow).getByRole('button', { name: 'Check connection' }) as HTMLButtonElement).disabled).toBe(true)
    expect((within(dialog).getByLabelText('Cloud provider') as HTMLSelectElement).disabled).toBe(false)
    expect((within(otherRow).getByRole('button', { name: 'Disconnect' }) as HTMLButtonElement).disabled).toBe(false)
    expect((within(row).getByRole('button', { name: 'Disconnect' }) as HTMLButtonElement).disabled).toBe(true)
    expect(within(row).getByText('error · Read-only')).toBeTruthy()
    const confirmed = structuredClone(nativeDashboard)
    confirmed.providers[0].status = 'connected'
    confirmed.providers[0].error = null
    confirmed.summary.connectedProviders = 1
    await act(async () => { pending.resolve(confirmed) })
    await within(row).findByText('connected · Read-only')
    expect(within(row).queryByRole('button', { name: 'Check connection' })).toBeNull()
    expect(within(otherRow).getByText('connecting')).toBeTruthy()
    expect(preparations()[0].args).toEqual({ action: 'verify_provider', params: { providerId: provider.id } })
    expect(preparations().some((call) => call.args.action === 'authorize_provider_writes')).toBe(false)
  })
  it.each(['connected', 'disconnected'] as const)('does not offer a check for a %s profile', async (status) => {
    nativeDashboard.providers[0].status = status
    const dialog = await providers()
    expect(within(dialog).queryByRole('button', { name: 'Check connection' })).toBeNull()
    expect(preparations()).toHaveLength(0)
  })
  it('applies the durable disconnect receipt without waiting for a dashboard read', async () => {
    nativeDashboard.providers = [driveProvider, { ...driveProvider, id: 'other-provider', name: 'Other provider' }]
    nativeDashboard.summary.connectedProviders = 2
    const dialog = await providers()
    const row = within(dialog).getByTitle(driveProvider.name).closest('li')!
    executeResult = { provider: { ...driveProvider, status: 'disconnected' }, affectedSoftwareIds: [software.id] }
    const dashboardReads = () => calls.filter((call) => call.args.query === 'dashboard').length
    const before = dashboardReads()
    fireEvent.click(within(row).getByRole('button', { name: 'Disconnect' }))
    await within(row).findByText(/^disconnected/)
    expect(within(within(dialog).getByTitle('Other provider').closest('li')!).getByText(/^connected/)).toBeTruthy()
    expect(dashboardReads()).toBe(before)
  })
  it('shows saved sign-in with a catalog problem without offering to reauthorize', async () => {
    nativeDashboard.providers = [{ ...driveProvider, status: 'error', repositoryRecoveryRequired: true,
      error: 'Backup files have no verified catalog.' }]
    nativeDashboard.summary.connectedProviders = 0
    const dialog = await providers()
    expect(within(dialog).getByText('Signed in · Repository recovery required')).toBeTruthy()
    expect(within(dialog).getByText('Backup files have no verified catalog.')).toBeTruthy()
    expect(within(dialog).getByRole('button', { name: 'Recheck repository' })).toBeTruthy()
    expect(within(dialog).queryByRole('button', { name: 'Reauthorize' })).toBeNull()
    expect(preparations()).toHaveLength(0)
  })
  it('describes when a saved connection check can create a missing folder without offering a separate button', async () => {
    const folder = 'Check access and, with native approval, create the configured folder if confirmed missing'
    const objectRoot = (label: string) => `Check access and, with native approval, create the configured ${label} if confirmed missing and permitted. Provider charges may apply.`
    const readOnlyCheck = 'Check access without writing to the cloud'
    const profiles = [
      { name: 'Local Drive with error', status: 'error', title: folder },
      { name: 'Local SFTP connecting', status: 'connecting', kind: 'sftp', title: folder },
      { name: 'Local S3', status: 'error', kind: 'amazon_s3', title: objectRoot('bucket') },
      { name: 'Local Spaces', status: 'error', kind: 'digitalocean_spaces', title: objectRoot('space') },
      { name: 'Local Blob', status: 'error', kind: 'azure_blob', title: objectRoot('container') },
      { name: 'Imported Drive', status: 'error', origin: 'noland', readOnly: false, title: readOnlyCheck },
      { name: 'Read-only local bucket', status: 'error', kind: 'amazon_s3', readOnly: true, title: readOnlyCheck },
      { name: 'Drive of unknown origin', status: 'error', origin: undefined, title: readOnlyCheck },
      { name: 'Previously verified Drive', status: 'connecting', verifyOnUse: true, title: readOnlyCheck },
    ] as const
    nativeDashboard.providers = profiles.map(({ title, ...profile }, index) => ({
      ...driveProvider, ...profile, id: `provider-${index}`,
    }))
    const dialog = await providers()
    for (const { name, title } of profiles) {
      const row = within(dialog).getByTitle(name).closest('li')!
      const check = within(row).getByRole('button', { name: 'Check connection' })
      expect(check.title).toBe(title)
    }
    expect(within(dialog).queryByRole('button', { name: /create.*(folder|bucket|container|space)/i })).toBeNull()
    expect(preparations()).toHaveLength(0)
  })
  it.each(['google_drive', 'amazon_s3'])('checks a saved writable %s with one native ticket and preserves the connection draft', async (kind) => {
    const target = { ...driveProvider, kind, id: 'provider-setup-target', name: 'Provider needing setup', status: 'error' as const,
      error: 'The configured destination is missing.' }
    nativeDashboard.providers = [{ ...driveProvider, status: 'connecting' }, target]
    nativeDashboard.summary.connectedProviders = 0
    const dialog = await providers()
    const row = within(dialog).getByTitle(target.name).closest('li')!
    const otherRow = within(dialog).getByTitle(driveProvider.name).closest('li')!
    const secret = within(dialog).getByLabelText('Client secret (optional)') as HTMLInputElement
    fireEvent.change(secret, { target: { value: 'test-draft-secret' } })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Continue with native OAuth' }))
    const staleError = await within(dialog).findByText(/native operation ID is unavailable/)

    const start = calls.length
    const pending = deferExecution()
    fireEvent.click(within(row).getByRole('button', { name: 'Check connection' }))
    const checking = await within(row).findByRole('button', { name: 'Checking connection…' }) as HTMLButtonElement
    await waitFor(() => expect(calls.slice(start).some((call) => call.command === 'workspace_execute')).toBe(true))
    expect(dialog.contains(staleError)).toBe(false)
    expect(checking.disabled).toBe(true)
    expect(checking.getAttribute('aria-busy')).toBe('true')
    expect((within(otherRow).getByRole('button', { name: 'Check connection' }) as HTMLButtonElement).disabled).toBe(true)
    expect(secret.value).toBe('test-draft-secret')
    expect(within(row).getByText(target.error)).toBeTruthy()
    fireEvent.click(checking)

    const confirmed = structuredClone(nativeDashboard)
    confirmed.providers[1].status = 'connected'
    confirmed.providers[1].error = null
    confirmed.summary.connectedProviders = 1
    await act(async () => { pending.resolve(confirmed) })
    await within(row).findByText('connected')
    expect(within(row).queryByRole('button', { name: 'Check connection' })).toBeNull()
    expect(within(otherRow).getByText('connecting')).toBeTruthy()
    expect(secret.value).toBe('test-draft-secret')
    expect(calls.slice(start).filter((call) => call.command !== 'workspace_query')).toEqual([
      { command: 'workspace_prepare', args: { action: 'verify_provider', params: { providerId: target.id } } },
      { command: 'workspace_execute', args: { ticketId: 'ticket-verify_provider' } },
    ])
  })
  it('traps keyboard focus, restores it on close, and preserves main scroll position', async () => {
    const dialog = await providers()
    const scroll = document.querySelector('.main-scroll')!
    scroll.scrollTop = 230
    const last = within(dialog).getByRole('button', { name: 'Disconnect' })
    last.focus()
    fireEvent.keyDown(dialog, { key: 'Tab' })
    expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: 'Close connect providers' }))
    fireEvent.keyDown(dialog, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Connect providers' }))
    expect(scroll.scrollTop).toBe(230)
  })
})

describe('provider reauthorization and private recovery-key export', () => {
  it('reauthorizes an existing OAuth provider through native approval only, keeping imported read-only status', async () => {
    nativeDashboard.providers[0] = { ...provider, readOnly: true, origin: 'noland', status: 'error' }
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Reauthorize' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'reauthorize_provider', params: { providerId: provider.id } })
    expect(within(dialog).getByText('error · Read-only')).toBeTruthy()
    expect(preparations().some((call) => call.args.action === 'authorize_provider_writes')).toBe(false)
  })
  it('allows only credential fields for static reauthorization and retains them after a failed native request', async () => {
    nativeDashboard.providers[0].kind = 's3'
    const sheet = await providers()
    fireEvent.click(within(sheet).getByRole('button', { name: 'Reauthorize' }))
    const dialog = screen.getByRole('dialog', { name: 'Reauthorize provider' })
    expect(within(dialog).queryByLabelText('Bucket')).toBeNull()
    expect(within(dialog).queryByLabelText('Region')).toBeNull()
    expect(within(dialog).queryByLabelText('Connection name')).toBeNull()
    fireEvent.change(within(dialog).getByLabelText('Access key'), { target: { value: 'synthetic-new-access' } })
    fireEvent.change(within(dialog).getByLabelText('Secret key'), { target: { value: 'synthetic-new-secret' } })
    vi.mocked(invoke).mockRejectedValueOnce(new Error('native echoed synthetic-new-secret'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Reauthorize with native confirmation' }))
    await within(dialog).findByRole('alert')
    expect((within(dialog).getByLabelText('Secret key') as HTMLInputElement).value).toBe('synthetic-new-secret')
    expect(dialog.textContent).not.toContain('synthetic-new-secret')
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)
  })
  it('reauthorizes only the existing credentials and closes only on confirmed completion', async () => {
    nativeDashboard.providers[0].kind = 's3'
    const sheet = await providersWithManualPolling()
    mockProviderActivity()
    nativeDashboard.activity = [connectOperation]
    fireEvent.change(within(sheet).getByLabelText('Client secret (optional)'), { target: { value: 'test-connect-draft' } })
    fireEvent.click(within(sheet).getByRole('button', { name: 'Reauthorize' }))
    const dialog = screen.getByRole('dialog', { name: 'Reauthorize provider' })
    fireEvent.change(within(dialog).getByLabelText('Access key'), { target: { value: 'synthetic-access' } })
    fireEvent.change(within(dialog).getByLabelText('Secret key'), { target: { value: 'synthetic-secret' } })
    await act(async () => { fireEvent.click(within(dialog).getByRole('button', { name: 'Reauthorize with native confirmation' })) })
    expect(preparations()).toHaveLength(1)
    expect(preparations()[0].args).toEqual({ action: 'reauthorize_provider', params: {
      providerId: provider.id, credentials: { type: 's3', value: {
        access_key_id: 'synthetic-access', secret_access_key: 'synthetic-secret',
      } },
    } })
    expect((within(dialog).getByLabelText('Secret key') as HTMLInputElement).value).toBe('synthetic-secret')
    expect((within(dialog).getByRole('button', { name: 'Awaiting native reauthorization…' }) as HTMLButtonElement).disabled).toBe(true)
    expect((within(dialog).getByRole('button', { name: 'Close' }) as HTMLButtonElement).disabled).toBe(false)
    nativeDashboard.activity = [{ ...connectOperation, state: 'completed' }]
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) })
    const returned = screen.getByRole('dialog', { name: 'Connect providers' })
    expect((within(returned).getByLabelText('Client secret (optional)') as HTMLInputElement).value).toBe('test-connect-draft')
  })
  it('allows a disconnected provider recovery export but offers no reauthorization or reconnection shortcut', async () => {
    nativeDashboard.providers[0].status = 'disconnected'
    const dialog = await providers()
    expect(within(dialog).queryByRole('button', { name: 'Reauthorize' })).toBeNull()
    expect((within(dialog).getByRole('button', { name: 'Export recovery key' }) as HTMLButtonElement).disabled).toBe(false)
    vi.mocked(save).mockResolvedValueOnce(null)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Export recovery key' }))
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1))
    expect(preparations()).toHaveLength(0)
    expect(open).not.toHaveBeenCalled()
  })
  it('exports through a separate exact-destination ticket and renders only a non-secret native receipt', async () => {
    executeResult = { written: true, keyMaterialReturned: false, format: 'external_32_byte_repository_key' }
    vi.mocked(save).mockResolvedValueOnce('/isolated-test/external/fixture-recovery.key')
    const dialog = await providers()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Export recovery key' }))
    await within(dialog).findByText(/Recovery-key file exported with native protection/)
    expect(preparations()[0].args).toEqual({ action: 'export_recovery_key', params: {
      providerId: provider.id, destination: '/isolated-test/external/fixture-recovery.key',
    } })
    expect(calls.find((call) => call.command === 'workspace_execute')?.args).toEqual({ ticketId: 'ticket-export_recovery_key' })
    expect(dialog.textContent).not.toContain('external_32_byte_repository_key')
    expect(open).not.toHaveBeenCalled()
  })
  it('does not retry, overwrite or claim an export after the native new-file publication is denied', async () => {
    vi.mocked(save).mockResolvedValueOnce('/isolated-test/external/existing.key')
    const dialog = await providers()
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Destination already exists; no recovery key was overwritten'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Export recovery key' }))
    await within(dialog).findByText('Destination already exists; no recovery key was overwritten')
    expect(within(dialog).queryByText(/Recovery-key file exported/)).toBeNull()
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)
    expect(save).toHaveBeenCalledTimes(1)
  })
})

describe('software backup and exact file subsets', () => {
  const alternateProvider = { ...provider, id: 'alternate-provider', name: 'Alternate drive' }
  const manualDestination = () => screen.getByRole<HTMLSelectElement>('combobox', { name: `Manual upload destination for ${software.name}` })
  const savedIndexesNote = 'Using saved app indexes. QuickSave checks the selected app when you back it up. Refresh app tracking to update all approved apps.'
  const deferredTracking: AppTracking = { ...appTracking, state: 'ready', phase: 'inventory_ready', refreshRecommended: true }

  it('shows the saved-index recommendation without requesting a refresh or changing the single-app upload scope', async () => {
    vi.useFakeTimers()
    nativeTracking = deferredTracking
    nativeDashboard.software = [
      { ...software, localIndexReady: true },
      { ...software, id: 'second-software-test', appId: 'second-app-test', name: 'Second test app', localIndexReady: true },
    ]
    await act(async () => { render(<App />) })
    const nav = within(screen.getByRole('navigation', { name: 'Main navigation' }))
    for (const page of ['Overview', 'Backup', 'Restore', 'Backup']) {
      await act(async () => { fireEvent.click(nav.getByRole('button', { name: page })) })
      if (page === 'Restore') {
        expect(screen.queryByText(savedIndexesNote)).toBeNull()
      } else {
        const panel = within(screen.getByRole('region', { name: 'App tracking' }))
        expect(panel.getByText(savedIndexesNote)).toBeTruthy()
        expect(screen.getAllByRole('button', { name: 'Refresh app tracking' })).toHaveLength(1)
        expect(panel.queryByRole('button', { name: 'Refresh app status' })).toBeNull()
        expect(panel.queryByRole('progressbar')).toBeNull()
      }
    }
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS * 2) })
    expect(calls.map((call) => call.args.query)).toEqual(expect.arrayContaining(['dashboard', 'app_tracking', 'activity']))
    expect(calls.every((call) => call.command === 'workspace_query')).toBe(true)

    const row = within(screen.getByRole('button', { name: `Browse files for ${software.name}` }).closest('li')!)
    const upload = row.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    expect(upload.disabled).toBe(false)
    await act(async () => { fireEvent.click(upload) })
    expect(calls.filter((call) => call.command !== 'workspace_query')).toEqual([
      { command: 'workspace_prepare', args: { action: 'upload', params: { softwareId: software.id, providerId: provider.id } } },
      { command: 'workspace_execute', args: { ticketId: 'ticket-upload' } },
    ])
    expect(screen.getByText(savedIndexesNote)).toBeTruthy()
  })

  it('recommends refresh for an individual deferred app after initial indexing finishes', async () => {
    nativeTracking = { ...deferredTracking, phase: 'indexed', refreshRecommended: false }
    nativeDashboard.software = [{ ...software, localIndexReady: true, refreshRecommended: true }]
    await ready()
    fireEvent.click(screen.getByRole('button', { name: 'Backup' }))
    expect(screen.getByText(savedIndexesNote)).toBeTruthy()
    const row = within(screen.getByRole('button', { name: `Browse files for ${software.name}` }).closest('li')!)
    expect(row.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(false)
    expect(calls.every((call) => call.command === 'workspace_query')).toBe(true)
  })

  it.each(['error', 'failed'] as const)('keeps a terminal %s scan visible on Overview and Backup', async (state) => {
    nativeTracking = { ...appTracking, enabled: true, scanning: false, state,
      phase: 'reconciliation_required', error: 'Native application indexing could not complete safely. Existing revisions are retained; no placeholder bundles were created.',
      diagnostics: [{ code: 'native_index_reconciliation_required', message: 'Review native filesystem permissions.' }] }
    await ready()
    for (const page of ['Overview', 'Backup']) {
      fireEvent.click(screen.getByRole('button', { name: page }))
      const panel = screen.getByRole('region', { name: 'App tracking' })
      expect(within(panel).getByText('App scan failed. Local inventory coverage is not confirmed.')).toBeTruthy()
      expect(within(panel).getByText(nativeTracking.error!)).toBeTruthy()
      expect(within(panel).getByText('Scan phase: Reconciliation required')).toBeTruthy()
      expect(within(panel).queryByText(savedIndexesNote)).toBeNull()
      expect(within(panel).queryByText('Review native filesystem permissions.')).toBeNull()
      openTrackingDiagnostics(panel)
      expect(within(panel).getByText('Review native filesystem permissions.')).toBeTruthy()
      expect(within(panel).queryByText('App tracking enabled. Local files stay on this device.')).toBeNull()
      expect((within(panel).getByRole('button', { name: 'Refresh app tracking' }) as HTMLButtonElement).disabled).toBe(false)
      expect(within(panel).queryByRole('progressbar')).toBeNull()
    }
  })
  it('keeps a partial saved-index warning visible without blocking a verified single upload', async () => {
    mockPartialSavedIndexCheck()
    await ready()
    for (const page of ['Overview', 'Backup']) {
      fireEvent.click(screen.getByRole('button', { name: page }))
      const panel = within(screen.getByRole('region', { name: 'App tracking' }))
      const warning = panel.getByRole('status')
      expect(within(warning).getByText(savedIndexWarning)).toBeTruthy()
      expect(warning.textContent).toContain('Affected apps need review. Verified apps can upload when otherwise eligible.')
      expect(panel.getByText('Scan phase: Reconciliation required')).toBeTruthy()
      expect(panel.queryByText(/App scan failed/)).toBeNull()
      expect(panel.queryByRole('progressbar')).toBeNull()
    }

    const list = within(screen.getByRole('region', { name: 'Software' }))
    const affectedBrowse = list.getByRole<HTMLButtonElement>('button', { name: `Browse files for ${affectedApp.name}` })
    const affected = within(affectedBrowse.closest('li')!)
    expect(affected.getByText('Reconciliation required')).toBeTruthy()
    for (const control of [affectedBrowse,
      affected.getByRole<HTMLButtonElement>('button', { name: 'Upload' }),
      affected.getByRole<HTMLSelectElement>('combobox', { name: `Provider for ${affectedApp.name}` }),
      affected.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${affectedApp.name}` }),
      affected.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${affectedApp.name} in batch` }),
    ]) expect(control.disabled).toBe(true)
    fireEvent.click(affectedBrowse)
    fireEvent.click(affected.getByRole('button', { name: 'Upload' }))
    expect(calls.some((call) => call.args.query === 'software_files')).toBe(false)
    expect(preparations()).toHaveLength(0)

    const verified = within(list.getByRole('button', { name: `Browse files for ${software.name}` }).closest('li')!)
    const upload = verified.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    expect(upload.disabled).toBe(false)
    await act(async () => { fireEvent.click(upload) })
    expect(calls.filter((call) => call.command !== 'workspace_query')).toEqual([
      { command: 'workspace_prepare', args: { action: 'upload', params: { providerId: provider.id, softwareId: software.id } } },
      { command: 'workspace_execute', args: { ticketId: 'ticket-upload' } },
    ])
    expect(screen.getByText(savedIndexWarning)).toBeTruthy()
  })
  it('reports a terminal fresh scan with zero verified indexes as a failure', async () => {
    nativeDashboard.software = []
    nativeTracking = { ...appTracking, scanning: false, state: 'failed', phase: 'reconciliation_required',
      indexedApplications: 0, incomplete: true,
      error: 'No application indexes could be verified. Review the discovery diagnostics before refreshing.',
      diagnostics: [{ message: 'No approved roots could be verified.' }] }
    await backup()
    const panel = within(screen.getByRole('region', { name: 'App tracking' }))
    expect(await panel.findByText(nativeTracking.error!)).toBeTruthy()
    expect(panel.getByText('Apps checked: 1 / 1 · Locally indexed: 0')).toBeTruthy()
    expect(panel.queryByRole('progressbar')).toBeNull()
    expect(panel.queryByText('App tracking enabled. Local files stay on this device.')).toBeNull()
    expect(screen.getByText('No tracked app sources reported.')).toBeTruthy()
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview upload all' }).disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview selected apps' }).disabled).toBe(true)
    expect(calls.every((call) => call.command === 'workspace_query')).toBe(true)
  })
  it('counts detected apps separately from indexed sources and keeps the missing app visible in diagnostics', async () => {
    nativeTracking = { ...appTracking, enabled: true, scanning: false, state: 'ready', incomplete: true,
      totalApps: 1, completedApps: 1, discoveredApplications: 2, indexedApplications: 1,
      diagnostics: [{ name: 'Unsupported launcher', message: 'Its runtime layout is not verified.' }] }
    await backup()
    const panel = screen.getByRole('region', { name: 'App tracking' })
    expect(within(panel).getByText('Apps detected in this scan: 2 · Without an indexed source: 1')).toBeTruthy()
    openTrackingDiagnostics(panel)
    expect(within(panel).getByText('Unsupported launcher')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Browse files for Unsupported launcher' })).toBeNull()
  })
  it.each(['incomplete', 'diagnostics', 'errorWithoutState', 'stateWithoutError'])('keeps %s scan status visible without a success claim', async (kind) => {
    nativeTracking = { ...appTracking, enabled: true, scanning: false, diagnostics: [],
      ...(kind === 'incomplete' ? { incomplete: true } : {}),
      ...(kind === 'diagnostics' ? { diagnostics: [{ message: 'Some roots are unavailable.' }] } : {}),
      ...(kind === 'errorWithoutState' ? { error: 'Native scan failed safely.' } : {}),
      ...(kind === 'stateWithoutError' ? { state: 'error' as const } : {}),
    }
    await ready()
    const panel = screen.getByRole('region', { name: 'App tracking' })
    expect(within(panel).queryByText('App tracking enabled. Local files stay on this device.')).toBeNull()
    expect(within(panel).getByRole('button', { name: 'Refresh app tracking' })).toBeTruthy()
    if (kind === 'incomplete') expect(within(panel).getByText(/App scan incomplete/)).toBeTruthy()
    if (kind === 'diagnostics') {
      expect(within(panel).queryByText('Some roots are unavailable.')).toBeNull()
      openTrackingDiagnostics(panel)
      expect(within(panel).getByText('Some roots are unavailable.')).toBeTruthy()
    }
  })
  it.each([false, true])('explains an empty scan without claiming useful backup coverage (diagnostics: %s)', async (withDiagnostics) => {
    nativeDashboard.software = []
    nativeTracking = { ...appTracking, enabled: true, scanning: false, state: 'ready',
      completedApps: 0, totalApps: 0,
      diagnostics: withDiagnostics ? [{ message: 'No approved save or config roots.' }] : [] }
    await ready()
    for (const page of ['Overview', 'Backup']) {
      fireEvent.click(screen.getByRole('button', { name: page }))
      const panel = screen.getByRole('region', { name: 'App tracking' })
      expect(within(panel).getByText(/Verified saves and settings may be unavailable/)).toBeTruthy()
      expect(within(panel).getByText(/Installation and runtime files require native approval/)).toBeTruthy()
      expect(within(panel).queryByText('App tracking enabled. Local files stay on this device.')).toBeNull()
      if (withDiagnostics) {
        expect(within(panel).queryByText('No approved save or config roots.')).toBeNull()
        openTrackingDiagnostics(panel)
        expect(within(panel).getByText('No approved save or config roots.')).toBeTruthy()
      } else expect(within(panel).getByText('No verified app sources are available for backup.')).toBeTruthy()
    }
    expect(preparations()).toHaveLength(0)
  })
  it('keeps bundle failures visible separately from unverified desktop launchers', async () => {
    nativeTracking = { ...appTracking, incomplete: true, diagnostics: [
      { name: 'Settings', code: 'desktop_runtime_not_proven', message: 'Launcher runtime not verified.' },
      { name: 'Zed', code: 'native_source_index_reconciliation_required', message: 'Source index could not be imported.' },
      { name: 'LibreOffice', code: 'native_root_link_layout_unsupported', message: 'Installation root could not be indexed.' },
    ] }
    await backup()
    const panel = screen.getByRole('region', { name: 'App tracking' })
    openTrackingDiagnostics(panel)
    expect(within(panel).getByText('Source index could not be imported.')).toBeTruthy()
    expect(within(panel).getByText('Installation root could not be indexed.')).toBeTruthy()
    expect(within(panel).queryByText('Launcher runtime not verified.')).toBeNull()
    const launchers = within(panel).getByText('Unverified desktop launchers (1)').closest('details')!
    launchers.open = true
    fireEvent(launchers, new Event('toggle', { bubbles: true }))
    expect(within(launchers).getByText('Launcher runtime not verified.')).toBeTruthy()
    launchers.open = false
    fireEvent(launchers, new Event('toggle', { bubbles: true }))
    expect(within(panel).getByText('Source index could not be imported.')).toBeTruthy()
  })

  it('shows source DB registration and named failures without presenting them as backup rows', async () => {
    nativeTracking = { ...appTracking,
      diagnostics: [{ name: 'App with registration failure', code: 'source_db_registration', message: 'Local metadata registration failed.' },
        ...Array.from({ length: 255 }, () => ({ code: 'existing', message: 'Existing discovery issue' }))],
      observation: { state: 'unsupported', sourceGraph: {
      indexedBundles: 2, sourceIndexedInstances: 1, sourceCanonicalApps: 1, sourceIndexedNodes: 0,
      incomplete: true, omittedDiagnostics: 7,
    } } }
    await backup()
    expect(screen.getByText(/Source DB registration: Incomplete/)).toBeTruthy()
    expect(screen.getByText(/Registered instances: 1 \/ 2 · Canonical apps: 1 · Metadata nodes: 0/)).toBeTruthy()
    expect(screen.getByText(/Process observation is unsupported/)).toBeTruthy()
    expect(screen.getByText(/Metadata registration is not verified file content/)).toBeTruthy()
    expect(screen.getByText(/Additional source DB diagnostics omitted: 7/)).toBeTruthy()
    const tracking = screen.getByRole('region', { name: 'App tracking' })
    openTrackingDiagnostics(tracking)
    expect(within(tracking).getByText('App with registration failure')).toBeTruthy()
    expect(within(tracking).getByText('Local metadata registration failed.')).toBeTruthy()
    expect(within(screen.getByRole('region', { name: 'Software' })).queryByText('App with registration failure')).toBeNull()
  })

  it('enables automatic app tracking for exact native roles without a per-app folder picker', async () => {
    nativeTracking.enabled = false
    await backup()
    expect(screen.getByText(/Verified saves and settings may be unavailable/)).toBeTruthy()
    expect((screen.getByRole('checkbox', { name: /Also include installation and runtime files/ }) as HTMLInputElement).checked).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Enable app tracking' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'enable_app_tracking', params: {
      enabled: true, defaultProviderId: provider.id, roles: ['save', 'config'],
    } })
    expect(calls.find((call) => call.command === 'workspace_execute')?.args).toEqual({ ticketId: 'ticket-enable_app_tracking' })
    expect(open).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Enable app tracking' })).toBeTruthy()
  })
  it('keeps installation and runtime coverage available by explicit opt-in', async () => {
    nativeTracking.enabled = false
    await backup()
    fireEvent.click(screen.getByRole('checkbox', { name: /Also include installation and runtime files/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Enable app tracking' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'enable_app_tracking', params: {
      enabled: true, defaultProviderId: provider.id, roles: ['installation', 'save', 'config', 'runtime'],
    } })
  })
  it.each([
    ['linux', true], ['linux', false], ['macos', true], ['macos', false],
  ] as const)('defaults to installation and runtime on %s while allowing opt-out (%s)', async (platform, keepDefault) => {
    nativeTracking = { ...appTracking, enabled: false, platform }
    await backup()
    const checkbox = screen.getByRole<HTMLInputElement>('checkbox', { name: /Also include installation and runtime files/ })
    expect(checkbox.checked).toBe(true)
    expect(checkbox.disabled).toBe(false)
    expect(screen.getByText(/selected by default; you can opt out before approval/)).toBeTruthy()
    expect(preparations()).toHaveLength(0)
    if (!keepDefault) fireEvent.click(checkbox)
    fireEvent.click(screen.getByRole('button', { name: 'Enable app tracking' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'enable_app_tracking', params: {
      enabled: true, defaultProviderId: provider.id,
      roles: keepDefault ? ['installation', 'save', 'config', 'runtime'] : ['save', 'config'],
    } })
  })
  it.each([true, false])('keeps the installation and runtime control inactive on Windows (tracking enabled: %s)', async (enabled) => {
    nativeTracking = { ...appTracking, enabled, platform: 'windows' }
    await backup()
    if (enabled) {
      const rescan = screen.getByRole<HTMLButtonElement>('button', { name: 'Include installation and runtime files and rescan' })
      expect(rescan.disabled).toBe(true)
      fireEvent.click(rescan)
      expect(preparations()).toHaveLength(0)
    } else {
      const checkbox = screen.getByRole<HTMLInputElement>('checkbox', { name: /Also include installation and runtime files/ })
      expect(checkbox.disabled).toBe(true)
      expect(checkbox.checked).toBe(false)
      fireEvent.click(screen.getByRole('button', { name: 'Enable app tracking' }))
      await waitFor(() => expect(preparations()).toHaveLength(1))
      expect(preparations()[0].args).toEqual({ action: 'enable_app_tracking', params: {
        enabled: true, defaultProviderId: provider.id, roles: ['save', 'config'],
      } })
    }
  })
  it('expands an enabled data-only policy only after explicit native approval without rebinding its provider', async () => {
    nativeTracking = { ...appTracking, enabled: true, scanning: false,
      diagnostics: [{ code: 'no_selected_source_roots', message: 'Installation roots omitted by the approved policy.' },
        { code: 'unselected_role', message: 'Runtime role is not selected.' }] }
    await backup()
    expect(screen.getByText(/Refresh cannot add omitted roles or newly supported paths/)).toBeTruthy()
    expect(preparations()).toHaveLength(0)
    fireEvent.click(screen.getByRole('button', { name: 'Include installation and runtime files and rescan' }))
    await waitFor(() => expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1))
    expect(preparations().map((call) => call.args)).toEqual([{ action: 'enable_app_tracking', params: {
      enabled: true, roles: ['installation', 'save', 'config', 'runtime'],
    } }])
    expect(calls.filter((call) => call.command === 'workspace_execute').map((call) => call.args)).toEqual([
      { ticketId: 'ticket-enable_app_tracking' },
    ])
    expect(open).not.toHaveBeenCalled()
  })
  it('does not execute or claim expanded coverage when native reapproval is denied', async () => {
    nativeTracking = { ...appTracking, enabled: true, scanning: false,
      diagnostics: [{ code: 'unselected_role', message: 'Installation role is not selected.' }] }
    await backup()
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native role expansion cancelled'))
    fireEvent.click(screen.getByRole('button', { name: 'Include installation and runtime files and rescan' }))
    await screen.findByText('Native role expansion cancelled')
    expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(0)
    const panel = screen.getByRole('region', { name: 'App tracking' })
    openTrackingDiagnostics(panel)
    expect(within(panel).getByText('Installation role is not selected.')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Refresh app tracking' })).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Include installation and runtime files and rescan' }) as HTMLButtonElement).disabled).toBe(false)
  })
  it('disables role expansion while another native action is busy', async () => {
    await backup()
    const pending = deferExecution()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh app tracking' }))
    await waitFor(() => expect(calls.some((call) => call.command === 'workspace_execute')).toBe(true))
    const expand = screen.getByRole('button', { name: 'Include installation and runtime files and rescan' }) as HTMLButtonElement
    expect(expand.disabled).toBe(true)
    fireEvent.click(expand)
    expect(preparations().map((call) => call.args.action)).toEqual(['refresh_app_tracking'])
    await act(async () => pending.resolve(nativeDashboard))
    await waitFor(() => expect(expand.disabled).toBe(false))
  })
  it('disables role expansion during a native scan without preparing an action', async () => {
    nativeTracking = { ...appTracking, enabled: true, scanning: true }
    await backup()
    const expand = screen.getByRole('button', { name: 'Include installation and runtime files and rescan' }) as HTMLButtonElement
    expect(expand.disabled).toBe(true)
    fireEvent.click(expand)
    expect(preparations()).toHaveLength(0)
  })
  it('never renders metadata-only discovery as a bundle or offers a per-app Track button', async () => {
    nativeDashboard.software[0].tracked = false
    nativeDashboard.software[0].status = 'not_tracked'
    nativeTracking.diagnostics = [{ appId: software.appId, name: software.name, code: 'missing_permission', message: 'Native permission is missing for this actual source.' }]
    await backup()
    const list = screen.getByRole('region', { name: 'Software' })
    expect(within(list).queryByTitle(software.name)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Track' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Add software' })).toBeNull()
    expect(screen.queryByText('Native permission is missing for this actual source.')).toBeNull()
    const panel = screen.getByRole('region', { name: 'App tracking' })
    openTrackingDiagnostics(panel)
    const diagnostic = screen.getByText('Native permission is missing for this actual source.')
    expect(diagnostic.closest('details')?.open).toBe(true)
    expect(open).not.toHaveBeenCalled()
    expect(preparations()).toHaveLength(0)
  })
  it('completes one enable-all flow with inventory indexed from isolated real fixture roots', async () => {
    const fixture = createLocalInventoryFixture()
    try {
      nativeDashboard.software = []
      nativeTracking = { enabled: false, scanning: false, completedApps: 0, totalApps: 0, diagnostics: [] }
      await backup()
      expect(screen.queryByRole('button', { name: /^Browse files for/ })).toBeNull()
      const original = vi.mocked(invoke).getMockImplementation()!
      vi.mocked(invoke).mockImplementation(async (command, args) => {
        if (command === 'workspace_execute' && action === 'enable_app_tracking') {
          nativeDashboard.software = [{ ...fixture.software, providerId: provider.id }]
          nativeTracking = { enabled: true, scanning: false, completedApps: 1, totalApps: 1, diagnostics: [] }
        }
        if (record(args)?.query === 'software_files') return { files: fixture.files }
        return original(command, args)
      })
      fireEvent.click(screen.getByRole('button', { name: 'Enable app tracking' }))
      const browse = await screen.findByRole('button', { name: `Browse files for ${fixture.software.name}` })
      fireEvent.click(browse)
      await screen.findByRole('checkbox', { name: 'Select slot.sav' })
      const inventory = screen.getByRole('region', { name: `Local inventory for ${fixture.software.name}` })
      expect(within(inventory).getByText(`${fixture.files.length} files · ${bytes(fixture.software.logicalBytes ?? null)}`)).toBeTruthy()
      for (const root of fixture.software.roots!) {
        expect(within(inventory).getByTitle(root.path)).toBeTruthy()
        expect(within(inventory).getByText(root.role!)).toBeTruthy()
      }
      expect(screen.getAllByRole('button', { name: /^Hide files for/ })).toHaveLength(1)
      expect(screen.getAllByRole('checkbox', { name: /^Select / })).toHaveLength(fixture.files.length)
      expect(preparations().map((call) => call.args.action)).toEqual(['enable_app_tracking'])
      expect(calls.filter((call) => call.args.query === 'app_tracking')).toHaveLength(1)
      expect(open).not.toHaveBeenCalled()
    } finally { fixture.dispose() }
  })
  it('executes a manually requested refresh only after native approval and polls the real scan without starting another', async () => {
    vi.useFakeTimers()
    nativeTracking = deferredTracking
    const original = vi.mocked(invoke).getMockImplementation()!
    let approve!: () => void
    const approval = new Promise<void>((resolve) => { approve = resolve })
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      const result = await original(command, args)
      if (command === 'workspace_prepare') await approval
      return result
    })
    await act(async () => { render(<App />) })
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Backup' })) })
    const refresh = screen.getByRole<HTMLButtonElement>('button', { name: 'Refresh app tracking' })
    const requested = { command: 'workspace_prepare', args: { action: 'refresh_app_tracking', params: {} } }
    expect(preparations()).toHaveLength(0)
    await act(async () => { fireEvent.click(refresh) })
    expect(calls.filter((call) => call.command !== 'workspace_query')).toEqual([requested])
    expect(refresh.disabled).toBe(true)

    nativeTracking = { ...appTracking, scanning: true, state: 'scanning', phase: 'materializing_real_file_indices', completedApps: 0 }
    await act(async () => { approve() })
    expect(screen.getByRole('progressbar', { name: 'Apps checked' })).toBeTruthy()
    expect(refresh.disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(true)
    expect(screen.queryByText(savedIndexesNote)).toBeNull()

    nativeTracking = { ...appTracking, state: 'ready', phase: 'indexed', refreshRecommended: false }
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) })
    expect(calls.filter((call) => call.args.query === 'app_tracking')).toHaveLength(2)
    expect(calls.filter((call) => call.command !== 'workspace_query')).toEqual([
      requested, { command: 'workspace_execute', args: { ticketId: 'ticket-refresh_app_tracking' } },
    ])
    expect(refresh.disabled).toBe(false)
    expect(screen.queryByRole('progressbar')).toBeNull()
    expect(screen.queryByText(savedIndexesNote)).toBeNull()
    expect(open).not.toHaveBeenCalled()
  })
  it('shows saved rows as checking without claiming a new index or enabling file actions', async () => {
    nativeDashboard.software = [{ ...software, verificationPending: true }]
    nativeTracking = { ...appTracking, enabled: false, scanning: true, state: 'scanning',
      completedApps: 1, totalApps: 2, phase: 'verifying_saved_indices' }
    await backup()
    expect(await screen.findByText('Verifying saved indexes: 1 / 2')).toBeTruthy()
    const list = screen.getByRole('region', { name: 'Software' })
    expect(within(list).getByText('Checking')).toBeTruthy()
    expect(within(screen.getByRole('region', { name: 'Batch upload' }))
      .getByText('Batch upload waits for the native inventory check to finish.')).toBeTruthy()
    expect((within(list).getByRole('button', { name: `Browse files for ${software.name}` }) as HTMLButtonElement).disabled).toBe(true)
    expect((within(list).getByRole('checkbox', { name: `Include app ${software.name} in batch` }) as HTMLInputElement).disabled).toBe(true)
    expect(screen.queryByText(/Locally indexed:/)).toBeNull()
  })
  it.each([
    { scanning: true, ordinaryStatus: 'Checking' },
    { scanning: false, ordinaryStatus: 'Unverified' },
  ])('shows index history without granting access ($ordinaryStatus)', async ({ scanning, ordinaryStatus }) => {
    const pending = { ...software, verificationPending: true }
    const historical = { ...pending, id: 'historical-software', name: 'Historical app', previouslyIndexed: true }
    nativeDashboard.software = [pending, historical]
    nativeTracking = { ...appTracking, scanning, completedApps: 0, totalApps: 2,
      ...(scanning ? { state: 'scanning', phase: 'verifying_saved_indices' } : {}) }
    await backup()

    const list = within(screen.getByRole('region', { name: 'Software' }))
    for (const app of [pending, historical]) {
      const browse = list.getByRole<HTMLButtonElement>('button', { name: `Browse files for ${app.name}` })
      const row = within(browse.closest('li')!)
      if (app === historical) {
        expect(row.getByText('Previously indexed').title).toBe('Saved metadata is available; current source verification is pending.')
      } else {
        expect(row.getByText(ordinaryStatus)).toBeTruthy()
        expect(row.queryByText('Previously indexed')).toBeNull()
      }
      for (const control of [browse,
        row.getByRole<HTMLButtonElement>('button', { name: 'Upload' }),
        row.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${app.name}` }),
        row.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${app.name} in batch` }),
      ]) {
        expect(control.disabled).toBe(true)
        fireEvent.click(control)
      }
    }
    expect(list.queryByText('Indexed')).toBeNull()
    expect(list.queryByText(/\d+ files ·/)).toBeNull()
    expect(list.queryByText(software.roots![0].path)).toBeNull()
    expect(list.queryByRole('checkbox', { name: /^Select / })).toBeNull()
    const batch = within(screen.getByRole('region', { name: 'Batch upload' }))
    for (const name of ['Preview upload all', 'Preview selected apps']) {
      expect(batch.getByRole<HTMLButtonElement>('button', { name }).disabled).toBe(true)
    }
    expect(calls.some((call) => call.args.query === 'software_files')).toBe(false)
    expect(preparations()).toHaveLength(0)
  })
  it('lets a verified app browse local files while another app is checking, without enabling uploads or selection', async () => {
    nativeDashboard.providers.push(alternateProvider)
    const pending = { ...software, id: 'pending-software', name: 'Pending app', verificationPending: true }
    nativeDashboard.software = [{ ...software, startupReadOnly: true, manualUploadReady: true }, pending]
    nativeTracking = { ...appTracking, platform: 'windows', scanning: true, state: 'scanning', completedApps: 1, totalApps: 2,
      softwareRevision: 1, phase: 'verifying_saved_indices' }
    await backup()

    const list = within(screen.getByRole('region', { name: 'Software' }))
    expect(list.getByText('Indexed')).toBeTruthy()
    expect(list.getByText('Checking')).toBeTruthy()
    expect(list.queryByText('Saved')).toBeNull()
    const browse = list.getByRole<HTMLButtonElement>('button', { name: `Browse files for ${software.name}` })
    expect(browse.disabled).toBe(false)
    const pendingBrowse = list.getByRole<HTMLButtonElement>('button', { name: `Browse files for ${pending.name}` })
    expect(pendingBrowse.disabled).toBe(true)
    fireEvent.click(pendingBrowse)
    expect(calls.some((call) => call.args.query === 'software_files')).toBe(false)
    fireEvent.click(browse)
    const browser = within(await list.findByRole('region', { name: `Files for ${software.name}` }))
    expect(await browser.findByText(files[1].path)).toBeTruthy()
    expect(list.getByText(/Available for browsing.*not a saved backup/)).toBeTruthy()
    expect(calls.filter((call) => call.args.query === 'software_files').map((call) => record(call.args.params)?.softwareId))
      .toEqual([software.id])

    const locked = [
      list.getByRole<HTMLSelectElement>('combobox', { name: `Provider for ${software.name}` }),
      manualDestination(),
      list.getByRole<HTMLSelectElement>('combobox', { name: `Manual upload destination for ${pending.name}` }),
      list.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${software.name}` }),
      list.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${software.name} in batch` }),
      browser.getByRole<HTMLInputElement>('checkbox', { name: `Select ${files[1].path}` }),
      browser.getByRole<HTMLButtonElement>('button', { name: 'Upload selected' }),
      screen.getByRole<HTMLButtonElement>('button', { name: 'Preview upload all' }),
      screen.getByRole<HTMLButtonElement>('button', { name: 'Preview selected apps' }),
      ...list.getAllByRole<HTMLButtonElement>('button', { name: 'Upload' }),
    ]
    for (const control of locked) {
      expect(control.disabled).toBe(true)
      fireEvent.click(control)
    }
    expect(preparations()).toHaveLength(0)
  })
  it('shows terminal reconciliation on retained rows without changing per-app access or batch gates', async () => {
    const pending = { ...software, id: 'pending-software', name: 'Pending app', verificationPending: true }
    const readyApp = { ...software, id: 'ready-software', name: 'Ready app', status: 'checking' as const, localIndexReady: true }
    nativeDashboard.software = [{ ...software, startupReadOnly: true }, pending, readyApp]
    nativeTracking = { ...appTracking, enabled: false, scanning: false, state: 'error', phase: 'reconciliation_required',
      incomplete: true, error: 'App tracking policy could not be verified. Source database registration was not started.' }
    await backup()
    expect(await screen.findByText(nativeTracking.error!)).toBeTruthy()

    const list = within(screen.getByRole('region', { name: 'Software' }))
    const browseButton = (name: string) => list.getByRole<HTMLButtonElement>('button', { name: `Browse files for ${name}` })
    const pendingBrowse = browseButton(pending.name)
    expect(within(pendingBrowse.closest('li')!).getByText('Reconciliation required')).toBeTruthy()
    expect(pendingBrowse.disabled).toBe(true)
    expect(list.queryByText('Checking')).toBeNull()
    expect(list.queryByText('Saved')).toBeNull()

    const browseOnly = browseButton(software.name)
    const browseOnlyRow = within(browseOnly.closest('li')!)
    expect(browseOnlyRow.getByText('Indexed')).toBeTruthy()
    expect(browseOnly.disabled).toBe(false)
    expect(browseOnlyRow.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(true)
    expect(browseOnlyRow.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${software.name} in batch` }).disabled).toBe(true)
    fireEvent.click(browseOnly)
    expect(list.getByText(/Available for browsing.*native inventory reconciliation is required.*not a saved backup/)).toBeTruthy()
    expect((await list.findByRole<HTMLInputElement>('checkbox', { name: `Select ${files[1].path}` })).disabled).toBe(true)

    const readyRow = within(browseButton(readyApp.name).closest('li')!)
    expect(readyRow.getByText('Indexed')).toBeTruthy()
    expect(readyRow.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(false)
    const select = readyRow.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${readyApp.name} in batch` })
    expect(select.disabled).toBe(false)
    fireEvent.click(select)
    const batch = within(screen.getByRole('region', { name: 'Batch upload' }))
    expect(batch.getByText(/Batch upload is unavailable because native inventory reconciliation is required/)).toBeTruthy()
    expect(batch.queryByText(/Batch upload waits/)).toBeNull()
    for (const name of ['Preview upload all', 'Preview selected apps (1)']) {
      const preview = batch.getByRole<HTMLButtonElement>('button', { name })
      expect(preview.disabled).toBe(true)
      fireEvent.click(preview)
    }
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(calls.every((call) => call.command === 'workspace_query')).toBe(true)
  })
  it('keeps history read-only during a provider diagnostics launch', async () => {
    nativeDashboard.software = [{ ...software, verificationPending: true, previouslyIndexed: true }]
    nativeTracking = { ...appTracking, enabled: false, scanning: false, state: 'disabled',
      phase: 'provider_diagnostics_only' }
    await ready()
    const summary = await screen.findByText('Backup status not checked')
    expect(within(summary.parentElement!).getByText('—')).toBeTruthy()
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Connect providers' }).disabled).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Backup' }))
    expect(screen.getByText(/App checks are paused for this provider diagnostics launch/)).toBeTruthy()
    expect(screen.getByText('Previously indexed')).toBeTruthy()
    for (const name of ['Add files', 'Track folder', 'Preview upload all', 'Upload']) {
      expect(screen.getByRole<HTMLButtonElement>('button', { name }).disabled).toBe(true)
    }
    expect(screen.queryByRole('button', { name: 'Enable app tracking' })).toBeNull()
    expect(preparations()).toHaveLength(0)
  })
  it('does not claim a scan is running while retained rows are unverified without a reported failure', async () => {
    nativeDashboard.software = [{ ...software, verificationPending: true }]
    await backup()
    expect(within(screen.getByRole('region', { name: 'Software' })).getByText('Unverified')).toBeTruthy()
    const batch = within(screen.getByRole('region', { name: 'Batch upload' }))
    expect(batch.getByText('Batch upload is unavailable until the native inventory is verified.')).toBeTruthy()
    expect(batch.getByRole<HTMLButtonElement>('button', { name: 'Preview upload all' }).disabled).toBe(true)
  })
  it('lets a blocked saved-index row start native reconciliation without granting upload authority', async () => {
    nativeDashboard.software = [{
      ...software, tracked: false, verificationPending: true, previouslyIndexed: true,
    }]
    nativeTracking = {
      ...appTracking, enabled: true, scanning: false, state: 'ready',
      phase: 'reconciliation_required', incomplete: true,
    }
    await backup()
    const list = within(screen.getByRole('region', { name: 'Software' }))
    expect(list.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(true)
    expect(list.getByText(/Reconciliation has not completed for this app/)).toBeTruthy()
    const reconcile = list.getByRole<HTMLButtonElement>('button', { name: `Reconcile apps for ${software.name}` })
    expect(reconcile.disabled).toBe(false)
    nativeTracking = { ...nativeTracking, scanning: true, state: 'scanning', phase: 'materializing_real_file_indices' }
    fireEvent.click(reconcile)
    await waitFor(() => expect(preparations().map((call) => call.args.action)).toEqual(['refresh_app_tracking']))
    await waitFor(() => expect(list.getByText(/Reconciliation is running/)).toBeTruthy())
    expect(list.getByRole<HTMLButtonElement>('button', { name: `Reconcile apps for ${software.name}` }).disabled).toBe(true)
    expect(list.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(true)
    expect(preparations().some((call) => call.args.action === 'upload')).toBe(false)
  })
  it('offers only explicit manual upload for an acknowledged app while another app is still scanning', async () => {
    nativeDashboard.providers.push(alternateProvider)
    const other = { ...software, id: 'pending-software', name: 'App B' }
    nativeDashboard.software = [{ ...software, name: 'App A', manualUploadReady: true }, other]
    nativeDashboard.activity = []
    nativeTracking = { ...appTracking, scanning: true, state: 'scanning', completedApps: 1, totalApps: 2,
      indexedApplications: 1, manualUploadRevision: 1, phase: 'materializing_real_file_indices' }
    await backup()
    await screen.findByText('Apps checked: 1 / 2 · Locally indexed: 1')
    const list = within(screen.getByRole('region', { name: 'Software' }))
    const a = within(list.getByRole('button', { name: 'Browse files for App A' }).closest('li')!)
    const b = within(list.getByRole('button', { name: 'Browse files for App B' }).closest('li')!)
    const upload = a.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    expect(upload.disabled).toBe(false)
    expect(b.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(true)
    expect(b.getByRole<HTMLSelectElement>('combobox', { name: 'Manual upload destination for App B' }).disabled).toBe(true)
    const destination = a.getByRole<HTMLSelectElement>('combobox', { name: 'Manual upload destination for App A' })
    expect(destination.disabled).toBe(false)
    fireEvent.change(destination, { target: { value: alternateProvider.id } })
    expect(a.getByRole<HTMLSelectElement>('combobox', { name: 'Provider for App A' }).disabled).toBe(true)
    expect(a.getByRole<HTMLInputElement>('switch', { name: 'Autosave for App A' }).disabled).toBe(true)
    expect(a.getByRole<HTMLInputElement>('checkbox', { name: 'Include app App A in batch' }).disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview upload all' }).disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview selected apps' }).disabled).toBe(true)
    expect(preparations()).toHaveLength(0)
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)

    fireEvent.click(upload)
    await waitFor(() => expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1))
    expect(preparations().map((call) => call.args)).toEqual([
      { action: 'upload', params: { softwareId: software.id, providerId: alternateProvider.id } },
    ])
  })
  it('shows upload preparation while waiting for native approval, then explains rejection', async () => {
    nativeDashboard.providers.push(alternateProvider)
    await backup()
    let rejectApproval!: (error: Error) => void
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === 'workspace_prepare' && record(args)?.action === 'upload') {
        return new Promise((_, reject) => { rejectApproval = reject })
      }
      return original(command, args)
    })
    const list = within(screen.getByRole('region', { name: 'Software' }))
    const upload = list.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    fireEvent.click(upload)
    expect(list.getByText(/Preparing upload.*native confirmation/)).toBeTruthy()
    expect(upload.disabled).toBe(true)
    expect(manualDestination().disabled).toBe(true)
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)

    await act(async () => rejectApproval(new Error('Native authorization canceled; no new access was granted')))
    expect(await screen.findByText('Native authorization canceled; no new access was granted')).toBeTruthy()
    expect(list.queryByText(/Preparing upload/)).toBeNull()
    expect(upload.disabled).toBe(false)
    expect(manualDestination().disabled).toBe(false)
  })
  it('shows indeterminate phase progress until native discovery reports a total', async () => {
    nativeTracking = { ...appTracking, scanning: true, state: 'scanning', completedApps: 0, totalApps: 0,
      indexedApplications: 0, phase: 'discovering_verified_roots' }
    await backup()
    const tracking = screen.getByRole('region', { name: 'App tracking' })
    expect(within(tracking).getByText('Discovering verified application roots…')).toBeTruthy()
    expect(within(tracking).getByText('Scan phase: Discovering verified application roots')).toBeTruthy()
    const progress = within(tracking).getByRole('progressbar', { name: 'App scan progress' }) as HTMLProgressElement
    expect(progress.hasAttribute('value')).toBe(false)
    expect(within(tracking).getByText('Apps checked: 0 · Locally indexed: 0')).toBeTruthy()
  })

  it('shows only native scan counts and keeps diagnostics separate from local bundle rows', async () => {
    nativeTracking = {
      enabled: true, scanning: true, completedApps: 2, totalApps: 7,
      indexedApplications: 1, currentApp: 'Synthetic current app',
      diagnostics: [{ name: 'Diagnostic-only app', code: 'missing_permission', message: 'Actual root permission was denied.' }],
    }
    await backup()
    const tracking = screen.getByRole('region', { name: 'App tracking' })
    expect(within(tracking).getByText('Checking apps: 2 / 7')).toBeTruthy()
    expect(within(tracking).getByText('Apps checked: 2 / 7 · Locally indexed: 1')).toBeTruthy()
    expect(within(tracking).getByText('Current app: Synthetic current app')).toBeTruthy()
    const progress = within(tracking).getByRole('progressbar', { name: 'Apps checked' }) as HTMLProgressElement
    expect(progress.value).toBe(2)
    expect(progress.max).toBe(7)
    expect(screen.getAllByRole('button', { name: /^Browse files for/ })).toHaveLength(1)
    expect(within(screen.getByRole('region', { name: 'Software' })).queryByText('Diagnostic-only app')).toBeNull()
  })
  it('shows and updates detected apps during a scan without making them tracked sources', async () => {
    vi.useFakeTimers()
    nativeDashboard.software = []
    const checking = { id: 'detection-checking', name: '<img src=x> Checking fixture', status: 'checking' as const }
    nativeTracking = { ...appTracking, scanning: true, state: 'scanning', completedApps: 0, totalApps: 2,
      detectedApps: [checking], omittedDetectedApps: 3 }
    await act(async () => { render(<App />) })
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Backup' })) })

    const detections = within(screen.getByRole('region', { name: 'Detected apps' }))
    expect(detections.getByText(checking.name).querySelector('img')).toBeNull()
    expect(detections.getByText('Checking')).toBeTruthy()
    expect(detections.getByText('Additional detected apps not listed: 3')).toBeTruthy()
    expect(screen.getByRole('progressbar', { name: 'Apps checked' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /^Browse files for/ })).toBeNull()
    expect(screen.queryByRole('region', { name: 'Unassigned' })).toBeNull()

    const dashboardReads = () => calls.filter((call) => call.args.query === 'dashboard').length
    const initialReads = dashboardReads()
    nativeTracking = { ...nativeTracking, detectedApps: [checking, {
      id: 'detection-unavailable', name: 'Unverified fixture', status: 'unavailable', reason: 'No verified app roots.',
    }] }
    await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) })
    expect(detections.getByText('Unverified fixture')).toBeTruthy()
    expect(detections.getByText('Unavailable')).toBeTruthy()
    expect(detections.getByText('No verified app roots.')).toBeTruthy()
    expect(screen.getByRole('progressbar', { name: 'Apps checked' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /^Browse files for/ })).toBeNull()
    expect(calls.filter((call) => call.args.query === 'app_tracking')).toEqual(Array.from({ length: 2 }, () => ({
      command: 'workspace_query', args: { query: 'app_tracking', params: {} },
    })))
    expect(dashboardReads()).toBe(initialReads)
    expect(preparations()).toHaveLength(0)
    expect(open).not.toHaveBeenCalled()
  })
  it('keeps the detected-app list compact and searches the full projected list', async () => {
    nativeTracking.detectedApps = Array.from({ length: 256 }, (_, index) => ({
      id: `detection-${index}`, name: `Detected fixture ${index}`, status: 'indexed' as const,
    }))
    await backup()
    const detections = within(screen.getByRole('region', { name: 'Detected apps' }))
    expect(detections.getAllByRole('listitem')).toHaveLength(8)
    fireEvent.click(detections.getByRole('button', { name: 'Next detected apps page' }))
    expect(detections.queryByText('Detected fixture 0')).toBeNull()
    fireEvent.change(detections.getByLabelText('Find detected apps'), { target: { value: 'fixture 255' } })
    expect(detections.getAllByRole('listitem')).toHaveLength(1)
    expect(detections.getByText('Detected fixture 255')).toBeTruthy()
    expect(detections.getByText('Indexed')).toBeTruthy()
  })
  it('keeps app-tracking permission off when native consent is rejected', async () => {
    nativeTracking.enabled = false
    await backup()
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native app-tracking approval cancelled'))
    fireEvent.click(screen.getByRole('button', { name: 'Enable app tracking' }))
    await screen.findByText('Native app-tracking approval cancelled')
    expect(screen.getByRole('button', { name: 'Enable app tracking' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Refresh app tracking' })).toBeNull()
    expect(open).not.toHaveBeenCalled()
  })
  it('adds individual native-picked files and does nothing after cancellation', async () => {
    await backup()
    vi.mocked(open).mockResolvedValueOnce(null).mockResolvedValueOnce([paths.file])
    fireEvent.click(screen.getByRole('button', { name: 'Add files' }))
    await waitFor(() => expect((screen.getByRole('button', { name: 'Add files' }) as HTMLButtonElement).disabled).toBe(false))
    expect(preparations()).toHaveLength(0)
    fireEvent.click(screen.getByRole('button', { name: 'Add files' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'add_files', params: { paths: [paths.file], providerId: provider.id } })
  })
  it.each([true, false])('tracks only the native-picked folder and waits for the native source (writable provider: %s)', async (writable) => {
    nativeTracking.enabled = false
    nativeDashboard.software = []
    nativeDashboard.providers = [{ ...provider, readOnly: !writable }]
    await backup()
    const pending = deferExecution()
    const button = screen.getByRole<HTMLButtonElement>('button', { name: 'Track folder' })
    vi.mocked(open).mockResolvedValueOnce(null).mockResolvedValueOnce(paths.root)
    fireEvent.click(button)
    await waitFor(() => expect(button.disabled).toBe(false))
    expect(preparations()).toHaveLength(0)

    fireEvent.click(button)
    await waitFor(() => expect(calls.filter((call) => call.command === 'workspace_execute')).toEqual([
      { command: 'workspace_execute', args: { ticketId: 'ticket-add_folder' } },
    ]))
    expect(open).toHaveBeenLastCalledWith({ title: 'Track folder in QuickSave', directory: true, multiple: false })
    expect(preparations().map((call) => call.args)).toEqual([{ action: 'add_folder', params: {
      roots: [{ path: paths.root }], ...(writable ? { providerId: provider.id } : {}),
    } }])
    expect(screen.getByText(/Tracking folder…/)).toBeTruthy()
    expect(screen.queryByRole('region', { name: 'Unassigned' })).toBeNull()
    const source: Software = { id: 'native-folder-source', name: 'Fixture folder', attribution: 'unassigned',
      tracked: true, status: 'needs_backup', autosave: false, providerId: writable ? provider.id : undefined }
    await act(async () => { pending.resolve({ ...nativeDashboard, software: [source] }) })
    const unassigned = within(screen.getByRole('region', { name: 'Unassigned' }))
    expect(unassigned.getByRole('button', { name: `Browse files for ${source.name}` })).toBeTruthy()
    expect(within(screen.getByRole('region', { name: 'Software' })).queryByText(source.name)).toBeNull()
    expect(screen.queryByText(/Tracking folder…/)).toBeNull()
  })
  it.each(['linux', 'macos'] as const)('uses native source readiness during a %s scan and groups manual files and folders', async (platform) => {
    const folder: Software = { id: 'native-ready-folder', name: 'Ready project folder', attribution: 'unassigned',
      tracked: true, status: 'checking', autosave: false, providerId: provider.id, localIndexReady: true, manualUploadReady: true }
    const manualFiles: Software = { ...folder, id: 'native-picked-files', name: 'Picked documents', manualUploadReady: undefined }
    nativeDashboard.software = [{ ...software, attribution: 'software' }, folder, manualFiles]
    nativeTracking = { ...appTracking, platform, scanning: true, state: 'scanning', completedApps: 0, totalApps: 2 }
    const file = { ...files[0], id: 'native-manual-file', kind: 'file' }
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query !== 'software_files') return original(command, args)
      calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
      return { files: [file,
        { ...files[1], id: 'dir', name: 'subdir', path: 'subdir', kind: 'directory' },
        { ...files[1], id: 'link', name: 'link', path: 'link', kind: 'symlink' },
        { ...files[1], id: 'legacy-dir', name: 'legacy-dir', path: 'legacy-dir', directory: true, kind: 'file' },
      ] }
    })
    await backup()
    await screen.findByRole('progressbar', { name: 'Apps checked' })
    const apps = within(screen.getByRole('region', { name: 'Software' }))
    expect(apps.getByText(software.name)).toBeTruthy()
    expect(apps.queryByText(folder.name)).toBeNull()
    expect(apps.queryByText(manualFiles.name)).toBeNull()
    const sources = within(screen.getByRole('region', { name: 'Unassigned' }))
    const browse = sources.getByRole('button', { name: `Browse files for ${folder.name}` })
    const readyRow = within(browse.closest('li')!)
    const pendingRow = within(sources.getByRole('button', { name: `Browse files for ${manualFiles.name}` }).closest('li')!)
    expect(readyRow.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(false)
    expect(pendingRow.getByRole<HTMLButtonElement>('button', { name: 'Upload' }).disabled).toBe(true)
    expect(readyRow.getByRole<HTMLInputElement>('checkbox', { name: `Include source ${folder.name} in batch` }).disabled).toBe(true)
    expect(readyRow.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${folder.name}` }).disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview upload all' }).disabled).toBe(true)

    fireEvent.click(browse)
    const browser = within(sources.getByRole('region', { name: `Files for ${folder.name}` }))
    const selectFile = await browser.findByRole<HTMLInputElement>('checkbox', { name: `Select ${file.path}` })
    expect(selectFile.disabled).toBe(false)
    expect(browser.getByText('Symbolic link')).toBeTruthy()
    for (const name of ['subdir', 'link', 'legacy-dir']) {
      const checkbox = browser.getByRole<HTMLInputElement>('checkbox', { name: `Select ${name}` })
      expect(checkbox.disabled).toBe(true)
      fireEvent.click(checkbox)
    }
    expect(calls.filter((call) => call.args.query === 'software_files').map((call) => record(call.args.params)?.softwareId)).toEqual([folder.id])
    fireEvent.click(selectFile)
    fireEvent.click(browser.getByRole('button', { name: 'Upload selected (1)' }))
    await waitFor(() => expect(preparations().map((call) => call.args)).toEqual([
      { action: 'upload', params: { softwareId: folder.id, providerId: provider.id, fileIds: [file.id] } },
    ]))
  })
  it('uploads an approved whole folder through the frozen native scope without a file selection', async () => {
    const folder: Software = { ...software, id: 'approved-whole-folder', name: 'Project folder',
      attribution: 'unassigned', fullScopeCaptureBlocked: false, autosave: false }
    nativeDashboard.software = [folder]
    await backup()
    const sources = within(screen.getByRole('region', { name: 'Unassigned' }))
    expect(sources.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${folder.name}` }).disabled).toBe(false)
    expect(sources.getByRole<HTMLInputElement>('checkbox', { name: `Include source ${folder.name} in batch` }).disabled).toBe(false)
    fireEvent.click(sources.getByRole('button', { name: 'Upload' }))
    await waitFor(() => expect(calls.filter((call) => call.command === 'workspace_execute').map((call) => call.args))
      .toEqual([{ ticketId: 'ticket-upload' }]))
    expect(preparations().map((call) => call.args)).toEqual([
      { action: 'upload', params: { softwareId: folder.id, providerId: provider.id } },
    ])
  })
  it('keeps autosave off after native rejection or network failure', async () => {
    await backup()
    const toggle = screen.getByRole('switch', { name: `Autosave for ${software.name}` }) as HTMLInputElement
    vi.mocked(invoke).mockRejectedValueOnce('network offline')
    fireEvent.click(toggle)
    await screen.findByRole('alert')
    expect(toggle.checked).toBe(false)
    expect(toggle.disabled).toBe(false)
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)
  })
  it('does not enable autosave until updated native workspace state says so', async () => {
    await backup()
    const toggle = screen.getByRole('switch', { name: `Autosave for ${software.name}` }) as HTMLInputElement
    fireEvent.click(toggle)
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'set_autosave', params: {
      softwareId: software.id, providerId: provider.id, enabled: true,
    } })
    expect(toggle.checked).toBe(false)
  })
  it('blocks whole-app controls while allowing the same exact partial upload to multiple destinations', async () => {
    nativeDashboard.providers.push(alternateProvider)
    nativeDashboard.software = [{ ...software, fullScopeCaptureBlocked: true }]
    await backup()
    const list = within(screen.getByRole('region', { name: 'Software' }))
    const guidance = /Browse and select files to make a partial backup\. It cannot reinstall the app\./
    const note = list.getByText(guidance)
    const wholeApp = list.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    const include = list.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${software.name} in batch` })
    const autosave = list.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${software.name}` })
    expect(wholeApp.title).toBe(note.textContent)
    expect(include.checked).toBe(false)
    expect(autosave.checked).toBe(false)
    for (const control of [wholeApp, include, autosave]) {
      expect(control.disabled).toBe(true)
      fireEvent.click(control)
    }
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview selected apps' }).disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview upload all' }).disabled).toBe(false)
    expect(preparations()).toHaveLength(0)

    fireEvent.click(list.getByRole('button', { name: `Browse files for ${software.name}`, description: guidance }))
    const browser = within(list.getByRole('region', { name: `Files for ${software.name}` }))
    const file = await browser.findByRole<HTMLInputElement>('checkbox', { name: `Select ${files[1].path}` })
    expect(file.disabled).toBe(false)
    expect(browser.getByRole<HTMLButtonElement>('button', { name: 'Upload selected' }).disabled).toBe(true)
    fireEvent.click(file)
    const uploadSelected = browser.getByRole<HTMLButtonElement>('button', { name: 'Upload selected (1)' })
    fireEvent.click(uploadSelected)
    const executed = () => calls.filter((call) => call.command === 'workspace_execute').map((call) => call.args)
    await waitFor(() => {
      expect(executed()).toEqual([{ ticketId: 'ticket-upload' }])
      expect(manualDestination().disabled).toBe(false)
    })
    fireEvent.change(manualDestination(), { target: { value: alternateProvider.id } })
    expect(preparations()).toHaveLength(1)
    expect(file.checked).toBe(true)
    expect(wholeApp.disabled).toBe(true)
    fireEvent.click(wholeApp)
    fireEvent.click(uploadSelected)
    await waitFor(() => expect(executed()).toEqual([{ ticketId: 'ticket-upload' }, { ticketId: 'ticket-upload' }]))
    expect(preparations().map((call) => call.args)).toEqual([provider.id, alternateProvider.id].map((providerId) => ({
      action: 'upload', params: { softwareId: software.id, providerId, fileIds: [files[1].id] },
    })))
  })
  it('lets a blocked app turn existing Autosave off, but not back on', async () => {
    nativeDashboard.software = [{ ...software, fullScopeCaptureBlocked: true, autosave: true }]
    await backup()
    const toggle = screen.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${software.name}` })
    expect(toggle.checked).toBe(true)
    expect(toggle.disabled).toBe(false)
    executeResult = { ...nativeDashboard, software: [{ ...nativeDashboard.software[0], autosave: false }] }
    fireEvent.click(toggle)
    await waitFor(() => expect(toggle.checked).toBe(false))
    expect(toggle.disabled).toBe(true)
    fireEvent.click(toggle)
    expect(preparations().map((call) => call.args)).toEqual([{ action: 'set_autosave', params: {
      softwareId: software.id, providerId: provider.id, enabled: false,
    } }])
  })
  it('loads files lazily and sends only checked fileIds for an individual upload', async () => {
    await backup()
    expect(calls.some((call) => call.args.query === 'software_files')).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: `Browse files for ${software.name}` }))
    fireEvent.click(await screen.findByRole('checkbox', { name: `Select ${files[1].path}` }))
    fireEvent.click(screen.getByRole('button', { name: 'Upload selected (1)' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'upload', params: {
      softwareId: software.id, providerId: provider.id, fileIds: [files[1].id],
    } })
  })
  it('replaces file pages rather than appending an unbounded DOM', async () => {
    await backup()
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'software_files') return record(record(args)?.params)?.cursor
        ? { files: [{ ...files[0], id: 'next-file', path: 'next-file.json' }] }
        : { files, nextCursor: 'next-test-cursor' }
      return original(command, args)
    })
    fireEvent.click(screen.getByRole('button', { name: `Browse files for ${software.name}` }))
    await screen.findByRole('checkbox', { name: `Select ${files[0].path}` })
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    await screen.findByRole('checkbox', { name: 'Select next-file.json' })
    expect(screen.queryByRole('checkbox', { name: `Select ${files[0].path}` })).toBeNull()
  })
  it('uploads the same whole app to the default and an alternate without changing its default or Autosave', async () => {
    nativeDashboard.software = [{ ...software, autosave: true }]
    nativeDashboard.providers.push(alternateProvider,
      { ...provider, id: 'read-only', name: 'Read-only drive', readOnly: true },
      { ...provider, id: 'offline', name: 'Offline drive', status: 'disconnected' },
      { ...provider, id: 'unverified', name: 'Unverified drive', status: 'error' })
    await backup()
    const destination = manualDestination()
    const defaultProvider = screen.getByRole<HTMLSelectElement>('combobox', { name: `Provider for ${software.name}` })
    const autosave = screen.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${software.name}` })
    const upload = screen.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    expect([...destination.options].map((option) => option.text)).toEqual(['Use default provider', alternateProvider.name])
    expect(destination.value).toBe('')
    fireEvent.click(upload)
    await waitFor(() => {
      expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1)
      expect(destination.disabled).toBe(false)
    })

    fireEvent.change(destination, { target: { value: alternateProvider.id } })
    expect(preparations()).toHaveLength(1)
    expect(defaultProvider.value).toBe(provider.id)
    expect(autosave.checked).toBe(true)
    fireEvent.click(upload)
    await waitFor(() => {
      expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(2)
      expect(autosave.disabled).toBe(false)
    })
    expect(defaultProvider.value).toBe(provider.id)
    expect(autosave.checked).toBe(true)
    fireEvent.click(autosave)
    await waitFor(() => {
      expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(3)
      expect(autosave.disabled).toBe(false)
    })
    expect(preparations().map((call) => call.args)).toEqual([
      { action: 'upload', params: { softwareId: software.id, providerId: provider.id } },
      { action: 'upload', params: { softwareId: software.id, providerId: alternateProvider.id } },
      { action: 'set_autosave', params: { softwareId: software.id, providerId: provider.id, enabled: false } },
    ])
  })
  it('allows a verified app with no default provider to choose a destination without binding it', async () => {
    nativeDashboard.software = [{ ...software, providerId: null, localIndexReady: true }]
    await backup()
    const destination = manualDestination()
    const upload = screen.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    const defaultProvider = screen.getByRole<HTMLSelectElement>('combobox', { name: `Provider for ${software.name}` })
    const autosave = screen.getByRole<HTMLInputElement>('switch', { name: `Autosave for ${software.name}` })
    expect(destination.disabled).toBe(false)
    expect(destination.value).toBe('')
    expect(upload.disabled).toBe(true)
    fireEvent.click(upload)
    fireEvent.change(destination, { target: { value: provider.id } })
    expect(preparations()).toHaveLength(0)
    expect(upload.disabled).toBe(false)
    expect(upload.title).toBe('')
    expect(defaultProvider.value).toBe('')
    expect(autosave.disabled).toBe(true)
    fireEvent.click(upload)
    await waitFor(() => expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1))
    expect(preparations().map((call) => call.args)).toEqual([
      { action: 'upload', params: { softwareId: software.id, providerId: provider.id } },
    ])
  })
  it('does not fall back to the default when an explicitly selected destination becomes unavailable', async () => {
    nativeDashboard.providers.push(alternateProvider)
    await backup()
    const destination = manualDestination()
    const upload = screen.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    fireEvent.change(destination, { target: { value: alternateProvider.id } })
    executeResult = { ...nativeDashboard, providers: [provider, { ...alternateProvider, readOnly: true }] }
    fireEvent.click(upload)
    await waitFor(() => expect(within(destination).getByRole<HTMLOptionElement>('option', { name: 'Unavailable destination' }).selected).toBe(true))
    expect(destination.value).toBe(alternateProvider.id)
    expect(upload.disabled).toBe(true)
    fireEvent.click(upload)
    expect(preparations()).toHaveLength(1)
    fireEvent.change(destination, { target: { value: '' } })
    expect(upload.disabled).toBe(false)
  })
  it('blocks manual destination selection and uploads while an app upload is active', async () => {
    nativeDashboard.providers.push(alternateProvider)
    nativeDashboard.activity = [activity]
    await backup()
    const upload = screen.getByRole<HTMLButtonElement>('button', { name: 'Upload' })
    expect(manualDestination().disabled).toBe(true)
    expect(upload.disabled).toBe(true)
    fireEvent.click(upload)
    fireEvent.click(screen.getByRole('button', { name: `Browse files for ${software.name}` }))
    expect((await screen.findByRole<HTMLInputElement>('checkbox', { name: `Select ${files[1].path}` })).disabled).toBe(true)
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Upload selected' }).disabled).toBe(true)
    expect(preparations()).toHaveLength(0)
  })
})

describe('provider-based restore and frozen deletion', () => {
  it('opens connected provider cards before bundles, never an arbitrary source path', async () => {
    await ready()
    fireEvent.click(screen.getByRole('button', { name: 'Restore' }))
    expect(calls.some((call) => call.args.query === 'bundles')).toBe(false)
    expect(screen.getByRole('button', { name: /Test drive drive/ })).toBeTruthy()
    expect(screen.queryByRole('textbox')).toBeNull()
    expect(screen.getByRole('button', { name: 'Connect providers' })).toBeTruthy()
  })
  it('freezes checked file IDs and a native-picked destination before a separately confirmed download', async () => {
    await restore()
    fireEvent.click(screen.getByRole('button', { name: 'Browse individual files' }))
    fireEvent.click(await screen.findByRole('checkbox', { name: `Select ${files[0].path}` }))
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download selected (1)' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'preview_restore', params: {
      providerId: provider.id, bundleId: bundle.id, appId: bundle.appId,
      destination: paths.destination, fileIds: [files[0].id], mode: 'create_new',
    } })
    const dialog = await screen.findByRole('dialog', { name: 'Review restore' })
    expect(preparations().some((call) => call.args.action === 'download')).toBe(false)
    fireEvent.click(within(dialog).getByRole('button', { name: 'Restore with native confirmation' }))
    await waitFor(() => expect(preparations()).toHaveLength(2))
    expect(preparations()[1].args).toEqual({ action: 'download', params: {
      restorePreviewId: restorePreview.previewId, overwriteAcknowledgement: false,
    } })
    expect(calls.filter((call) => call.command === 'workspace_execute').map((call) => call.args))
      .toEqual([{ ticketId: 'ticket-preview_restore' }, { ticketId: 'ticket-download' }])
  })
  it('keeps the same tracking warning while restoring an affected app through native preview and confirmation', async () => {
    mockPartialSavedIndexCheck()
    await restore()
    const warning = screen.getByRole('status')
    expect(within(warning).getByText(savedIndexWarning)).toBeTruthy()
    expect(warning.textContent).toContain('Restores use their own native preview and confirmation.')

    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review restore' })
    expect(preparations().map((call) => call.args)).toEqual([{ action: 'preview_restore', params: {
      providerId: provider.id, bundleId: bundle.id, appId: affectedApp.appId, destination: paths.destination, mode: 'create_new',
    } }])
    expect(within(dialog).getByTitle(paths.destination)).toBeTruthy()
    await act(async () => { fireEvent.click(within(dialog).getByRole('button', { name: 'Restore with native confirmation' })) })
    expect(preparations()[1].args).toEqual({ action: 'download', params: {
      restorePreviewId: restorePreview.previewId, overwriteAcknowledgement: false,
    } })
    expect(calls.filter((call) => call.command === 'workspace_execute').map((call) => call.args))
      .toEqual([{ ticketId: 'ticket-preview_restore' }, { ticketId: 'ticket-download' }])
  })
  it('does not prepare a download if the destination picker is cancelled', async () => {
    await restore()
    vi.mocked(open).mockResolvedValueOnce(null)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    await waitFor(() => expect(open).toHaveBeenCalled())
    expect(preparations()).toHaveLength(0)
  })
  it('requires the real frozen overwrite acknowledgement for replace mode and sends no replacement paths', async () => {
    nativeRestorePreview = {
      ...restorePreview, requiresOverwriteAcknowledgement: true,
      conflicts: [{ path: 'settings.json', reason: 'Existing destination file' }],
    }
    await restore()
    fireEvent.click(screen.getByText('Restore options and backup details'))
    fireEvent.change(screen.getByLabelText('Restore mode'), { target: { value: 'replace' } })
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review restore' })
    const confirm = within(dialog).getByRole('button', { name: 'Restore with native confirmation' }) as HTMLButtonElement
    expect(confirm.disabled).toBe(true)
    expect(preparations()[0].args).toEqual({ action: 'preview_restore', params: {
      providerId: provider.id, bundleId: bundle.id, appId: bundle.appId, destination: paths.destination, mode: 'replace',
    } })
    expect(within(dialog).getByText('Conflicts (1)').closest('details')?.open).toBe(false)
    expect(within(dialog).getByTitle(paths.destination)).toBeTruthy()
    fireEvent.click(confirm)
    expect(preparations()).toHaveLength(1)
    fireEvent.click(within(dialog).getByRole('checkbox', { name: /I acknowledge overwriting/ }))
    fireEvent.click(confirm)
    await waitFor(() => expect(preparations()).toHaveLength(2))
    expect(preparations()[1].args).toEqual({ action: 'download', params: {
      restorePreviewId: restorePreview.previewId, overwriteAcknowledgement: true,
    } })
    expect(open).toHaveBeenCalledTimes(1)
  })
  it('passes an explicit merge plan and allows cancelling its frozen preview without downloading', async () => {
    await restore()
    fireEvent.click(screen.getByText('Restore options and backup details'))
    fireEvent.change(screen.getByLabelText('Restore mode'), { target: { value: 'merge' } })
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review restore' })
    expect(preparations()[0].args.params).toEqual({
      providerId: provider.id, bundleId: bundle.id, appId: bundle.appId, destination: paths.destination, mode: 'merge',
    })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_restore'])
    expect(screen.queryByRole('dialog')).toBeNull()
  })
  it('never bypasses an unsupported native restore-preview API with a legacy direct download', async () => {
    await restore()
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === 'workspace_prepare' && record(args)?.action === 'preview_restore') {
        calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
        throw new Error('Native restore preview is not available')
      }
      return original(command, args)
    })
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    await screen.findByText('Native restore preview is not available')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_restore'])
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)
  })
  it('rejects a restore preview that echoes a different destination or malformed acknowledgement', async () => {
    nativeRestorePreview = { ...restorePreview, destination: '/isolated-test/other-destination' }
    await restore()
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    await screen.findByText('The restore preview belongs to a different restore plan.')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_restore'])
  })
  it('does not reuse a frozen restore preview after the final native action is denied', async () => {
    await restore()
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review restore' })
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native restore confirmation cancelled'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Restore with native confirmation' }))
    await screen.findByText('This restore preview has been submitted. Close and request a fresh preview before trying again.')
    const confirm = within(dialog).getByRole('button', { name: 'Restore with native confirmation' }) as HTMLButtonElement
    expect(confirm.disabled).toBe(true)
    fireEvent.click(confirm)
    expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1)
  })
  it('keeps older native generations visible and uses their shared source IDs without latest-only placeholders', async () => {
    const older = {
      ...bundle, id: 'older-backup', name: 'Older backup', createdAt: '2026-11-16T10:00:00Z',
      sourceBundleId: 'shared-source-older-bundle', sourceAppId: 'shared-source-app',
    }
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      record(args)?.query === 'bundles' ? { bundles: [bundle, older] } : original(command, args))
    await restore()
    fireEvent.click(screen.getByRole('button', { name: /Older backup/ }))
    expect(screen.getByRole('button', { name: /Test backup/ })).toBeTruthy()
    fireEvent.click(screen.getByText('Restore options and backup details'))
    expect(screen.getByTitle(older.id)).toBeTruthy()
    expect(screen.getByTitle(older.sourceBundleId)).toBeTruthy()
    expect(screen.getByTitle(older.sourceAppId)).toBeTruthy()
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    await screen.findByRole('dialog', { name: 'Review restore' })
    expect(preparations()[0].args.params).toEqual({
      providerId: provider.id, bundleId: older.id, appId: older.appId, destination: paths.destination, mode: 'create_new',
    })
  })
  it('requires frozen preview, separate dependency checkbox, and final native preparation', async () => {
    await restore()
    fireEvent.click(screen.getByRole('button', { name: 'Delete cloud backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete cloud backup' })
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_delete'])
    const confirm = within(dialog).getByRole('button', { name: 'Delete with native confirmation' }) as HTMLButtonElement
    expect(confirm.disabled).toBe(true)
    expect(within(dialog).getByText('Dependent test backup')).toBeTruthy()
    fireEvent.click(within(dialog).getByRole('checkbox', { name: /I acknowledge/ }))
    fireEvent.click(confirm)
    await waitFor(() => expect(preparations()).toHaveLength(2))
    expect(preparations()[1].args).toEqual({ action: 'delete_cloud', params: {
      providerId: provider.id, previewId: preview.previewId, acknowledgeDependencies: true,
    } })
    expect(calls.filter((call) => call.command === 'workspace_execute').map((call) => call.args))
      .toEqual([{ ticketId: 'ticket-preview_delete' }, { ticketId: 'ticket-delete_cloud' }])
  })
  it('previews all application history explicitly and confirms only its frozen plan', async () => {
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      const result = await original(command, args)
      if (command === 'workspace_execute' && action === 'preview_delete') {
        return { ...preview, entireApplication: true, bundleId: null, dependentBundleCount: 0, dependentBundles: [] }
      }
      return result
    })
    await restore()
    fireEvent.click(screen.getByRole('button', { name: 'Delete all app backups' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete application backups' })
    expect(preparations()[0].args.params).toEqual({
      providerId: provider.id, appId: bundle.appId, entireApplication: true,
    })
    expect(within(dialog).getByText(/including older history/)).toBeTruthy()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete with native confirmation' }))
    await waitFor(() => expect(preparations()).toHaveLength(2))
    expect(preparations()[1].args).toEqual({ action: 'delete_cloud', params: {
      providerId: provider.id, previewId: preview.previewId, acknowledgeDependencies: false,
    } })
  })
  it('cancels a deletion preview without preparing the destructive action', async () => {
    await restore()
    fireEvent.click(screen.getByRole('button', { name: 'Delete cloud backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete cloud backup' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_delete'])
    expect(screen.queryByRole('dialog')).toBeNull()
  })
  it.each(['running', 'completed', 'failed'] as const)('shows exact remote deletion %s status and refreshes only after termination', async (state) => {
    const deletion: Activity = { id: 'delete-fixture', providerId: provider.id, kind: 'delete',
      name: 'Fixture deletion', state, phase: 'deleting_packs',
      ...(state === 'failed' ? { error: 'Synthetic remote delete failure' } : {}) }
    executeResult = { operationId: deletion.id }
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      const query = record(args)?.query
      if (query === 'operation') return deletion
      if (query === 'activity') return { activity: [deletion] }
      if (command === 'workspace_execute' && action === 'delete_cloud') {
        nativeDashboard.activity = [deletion]
      }
      return original(command, args)
    })
    await restore()
    const reads = () => calls.filter((call) => call.args.query === 'bundles').length
    const before = reads()
    fireEvent.click(screen.getByRole('button', { name: 'Delete cloud backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete cloud backup' })
    fireEvent.click(within(dialog).getByRole('checkbox', { name: /I acknowledge/ }))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete with native confirmation' }))
    const status = await screen.findByRole('region', { name: 'Remote deletion status' })
    if (state === 'running') {
      expect(within(status).getByText('Deleting reclaimable remote payloads')).toBeTruthy()
      expect(reads()).toBe(before)
      expect(within(status).queryByText(/deletion completed/)).toBeNull()
    } else {
      await waitFor(() => expect(reads()).toBe(before + 1))
      expect(within(status).getByText(state === 'completed'
        ? 'Remote backup deletion completed. Local files were kept.'
        : /Remote deletion did not complete/)).toBeTruthy()
    }
    if (state === 'failed') expect(within(status).getByText('Synthetic remote delete failure')).toBeTruthy()
  })
  it('does not claim deletion completed when submission lacks its operation identity', async () => {
    executeResult = {}
    await restore()
    fireEvent.click(screen.getByRole('button', { name: 'Delete cloud backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete cloud backup' })
    fireEvent.click(within(dialog).getByRole('checkbox', { name: /I acknowledge/ }))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete with native confirmation' }))
    await screen.findByText('Deletion was submitted without a valid operation ID. Check activity before requesting another deletion.')
    expect(screen.queryByRole('region', { name: 'Remote deletion status' })).toBeNull()
    expect((within(dialog).getByRole('button', { name: 'Delete with native confirmation' }) as HTMLButtonElement).disabled).toBe(true)
  })
  it('does not reuse a preview after final native denial and never executes the denied action', async () => {
    await restore()
    fireEvent.click(screen.getByRole('button', { name: 'Delete cloud backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Delete cloud backup' })
    fireEvent.click(within(dialog).getByRole('checkbox', { name: /I acknowledge/ }))
    vi.mocked(invoke).mockRejectedValueOnce('Native deletion confirmation cancelled')
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete with native confirmation' }))
    await screen.findByText('This preview has been submitted. Close and request a fresh preview before trying again.')
    const confirm = within(dialog).getByRole('button', { name: 'Delete with native confirmation' }) as HTMLButtonElement
    expect(confirm.disabled).toBe(true)
    fireEvent.click(confirm)
    expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1)
  })
  it('rejects malformed dependency counts instead of bypassing separate acknowledgement', async () => {
    await restore()
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => command === 'workspace_execute'
      ? { ...preview, dependentBundleCount: undefined } : original(command, args))
    fireEvent.click(screen.getByRole('button', { name: 'Delete cloud backup' }))
    await screen.findByRole('alert')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_delete'])
  })
  it('disables upload and deletion for read-only providers but still permits download', async () => {
    nativeDashboard.providers[0].readOnly = true
    await restore()
    expect((screen.getByRole('button', { name: 'Delete cloud backup' }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Download backup' }) as HTMLButtonElement).disabled).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Backup' }))
    expect((screen.getByRole('button', { name: 'Upload' }) as HTMLButtonElement).disabled).toBe(true)
  })
})

describe('frozen all-app and selected-app uploads', () => {
  it('previews the backend all-approved set even with no visible app rows, then uploads only the frozen ID', async () => {
    nativeDashboard.software = []
    nativeBatchPreview = { ...batchPreview, softwareCount: 41 }
    executeResult = { operationId: batchStatus.operationId, planSetId: batchPreview.planSetId }
    await backup()
    const scroll = document.querySelector('.main-scroll')!
    scroll.scrollTop = 180
    fireEvent.click(screen.getByRole('button', { name: 'Preview upload all' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review batch upload' })
    expect(preparations().map((call) => call.args)).toEqual([
      { action: 'preview_upload_all', params: { providerId: provider.id } },
    ])
    expect(within(dialog).getByText('41 apps · All native-approved apps')).toBeTruthy()
    expect(within(dialog).getByText('File count unknown until native capture')).toBeTruthy()
    expect(within(dialog).getByText('Byte total unknown until native capture')).toBeTruthy()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Upload frozen app set' }))
    const region = await screen.findByRole('region', { name: 'Batch uploads' })
    await within(region).findByText('0 / 1 apps completed')
    expect(preparations()[1].args).toEqual({ action: 'upload_all', params: { planSetId: batchPreview.planSetId } })
    expect(calls.filter((call) => call.command === 'workspace_execute').map((call) => call.args)).toEqual([
      { ticketId: 'ticket-preview_upload_all' }, { ticketId: 'ticket-upload_all' },
    ])
    expect(calls.some((call) => call.args.query === 'batch_status')).toBe(true)
    expect(calls.some((call) => call.args.query === 'operation')).toBe(false)
    expect(open).not.toHaveBeenCalled()
    expect(scroll.scrollTop).toBe(180)
  })
  it('retains exact selected app identities across display pages without freezing the visible page as all apps', async () => {
    nativeDashboard.software = Array.from({ length: 21 }, (_, index) => ({
      ...software, id: `native-software-${index}`, name: `Native app ${index}`,
    }))
    nativeBatchPreview = { ...batchPreview, softwareCount: 2, selection: 'selected_apps' }
    await backup()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Include app Native app 0 in batch' }))
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Include app Native app 20 in batch' }))
    fireEvent.change(screen.getByLabelText('Find software'), { target: { value: 'no visible matches' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview selected apps (2)' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review batch upload' })
    expect(preparations()[0].args).toEqual({ action: 'preview_upload_all', params: {
      providerId: provider.id, softwareIds: ['native-software-0', 'native-software-20'],
    } })
    expect(within(dialog).getByText('2 apps · Selected apps')).toBeTruthy()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(preparations()).toHaveLength(1)
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(calls.some((call) => call.args.action === 'upload_all')).toBe(false)
  })
  it('allows only exact selected-app review during partial reconciliation and revalidates the frozen selection', async () => {
    mockPartialSavedIndexCheck()
    nativeBatchPreview = { ...batchPreview, selection: 'selected_apps' }
    const jobs = ['first', 'second'].map((job) => ({ ...activity, id: job, softwareId: 'unrelated-app' }))
    nativeDashboard.activity = jobs
    const invokeFixture = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => record(args)?.query === 'activity'
      ? { activity: nativeDashboard.activity } : invokeFixture(command, args))
    vi.useFakeTimers()
    await act(async () => { render(<App />) })
    fireEvent.click(screen.getByRole('button', { name: 'Backup' }))

    const batch = within(screen.getByRole('region', { name: 'Batch upload' }))
    expect(batch.getByText(/Upload all is unavailable until the native inventory is reconciled/)).toBeTruthy()
    const all = batch.getByRole<HTMLButtonElement>('button', { name: 'Preview upload all' })
    expect(all.disabled).toBe(true)
    fireEvent.click(all)
    expect(preparations()).toHaveLength(0)

    const include = screen.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${software.name} in batch` })
    fireEvent.click(include)
    const selected = batch.getByRole<HTMLButtonElement>('button', { name: 'Preview selected apps (1)' })
    expect(selected.disabled).toBe(false)
    await act(async () => { fireEvent.click(selected) })
    const dialog = within(screen.getByRole('dialog', { name: 'Review batch upload' }))
    expect(dialog.getByText('1 apps · Selected apps')).toBeTruthy()
    expect(preparations().map((call) => call.args)).toEqual([{ action: 'preview_upload_all', params: {
      providerId: provider.id, softwareIds: [software.id],
    } }])
    const confirm = dialog.getByRole<HTMLButtonElement>('button', { name: 'Upload frozen app set' })
    expect(confirm.disabled).toBe(false)

    nativeDashboard.software = [{ ...nativeDashboard.software[0], startupReadOnly: true }, affectedApp]
    nativeDashboard.activity = [{ ...jobs[0], state: 'completed' }, jobs[1]]
    await act(async () => { await vi.advanceTimersByTimeAsync(2000) })
    expect(include.disabled).toBe(true)
    expect(include.checked).toBe(false)
    expect(confirm.disabled).toBe(true)
    expect(dialog.getByText(/Some apps in this plan are no longer available/)).toBeTruthy()
    fireEvent.click(confirm)
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_upload_all'])

    nativeDashboard.software = [{ ...nativeDashboard.software[0], startupReadOnly: false }, affectedApp]
    nativeDashboard.activity = jobs.map((job) => ({ ...job, state: 'completed' }))
    await act(async () => { await vi.advanceTimersByTimeAsync(2000) })
    expect(include.disabled).toBe(false)
    expect(include.checked).toBe(false)
    expect(confirm.disabled).toBe(true)
    fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }))
    expect(batch.getByRole<HTMLButtonElement>('button', { name: 'Preview selected apps' }).disabled).toBe(true)
    expect(all.disabled).toBe(true)
  })
  it('rejects an all-app response to an exact selected-app request even when the app counts match', async () => {
    mockPartialSavedIndexCheck()
    await backup()
    fireEvent.click(screen.getByRole('checkbox', { name: `Include app ${software.name} in batch` }))
    fireEvent.click(screen.getByRole('button', { name: 'Preview selected apps (1)' }))
    await screen.findByText('The native frozen app selection does not match this batch.')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_upload_all'])
  })
  it('omits an already-selected app from the next batch preview when whole-app capture becomes blocked', async () => {
    const eligible = { ...software, id: 'eligible-app-test', name: 'Eligible test app', fullScopeCaptureBlocked: false }
    nativeDashboard.software = [software, eligible]
    nativeBatchPreview = { ...batchPreview, selection: 'selected_apps', sampleNames: [eligible.name] }
    await backup()
    const include = screen.getByRole<HTMLInputElement>('checkbox', { name: `Include app ${software.name} in batch` })
    fireEvent.click(include)
    fireEvent.click(screen.getByRole('checkbox', { name: `Include app ${eligible.name} in batch` }))
    expect(screen.getByRole<HTMLButtonElement>('button', { name: 'Preview selected apps (2)' }).disabled).toBe(false)

    nativeDashboard.software = [{ ...software, fullScopeCaptureBlocked: true }, eligible]
    fireEvent.click(screen.getByRole('button', { name: 'Refresh app tracking' }))
    const preview = await screen.findByRole<HTMLButtonElement>('button', { name: 'Preview selected apps (1)' })
    expect(include.disabled).toBe(true)
    expect(include.checked).toBe(false)
    await waitFor(() => expect(preview.disabled).toBe(false))
    fireEvent.click(preview)
    await screen.findByRole('dialog', { name: 'Review batch upload' })
    expect(preparations().filter((call) => call.args.action === 'preview_upload_all').map((call) => call.args.params))
      .toEqual([{ providerId: provider.id, softwareIds: [eligible.id] }])
  })
  it('does not turn selected apps into a wildcard or the current filter when requesting upload all', async () => {
    nativeDashboard.software = Array.from({ length: 21 }, (_, index) => ({
      ...software, id: `native-software-${index}`, name: `Native app ${index}`,
    }))
    await backup()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Include app Native app 0 in batch' }))
    fireEvent.change(screen.getByLabelText('Find software'), { target: { value: 'Native app 20' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview upload all' }))
    await screen.findByRole('dialog', { name: 'Review batch upload' })
    expect(preparations()[0].args.params).toEqual({ providerId: provider.id })
    expect(JSON.stringify(preparations())).not.toContain('*')
  })
  it.each(['all apps', 'selected apps'] as const)('never substitutes per-row uploads when native planning is unsupported for %s', async (scope) => {
    const selected = scope === 'selected apps'
    if (selected) mockPartialSavedIndexCheck()
    await backup()
    if (selected) fireEvent.click(screen.getByRole('checkbox', { name: `Include app ${software.name} in batch` }))
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native frozen all-app planning is unavailable'))
    fireEvent.click(screen.getByRole('button', { name: selected ? 'Preview selected apps (1)' : 'Preview upload all' }))
    await screen.findByText('Native frozen all-app planning is unavailable')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(calls.some((call) => call.args.action === 'upload' || call.args.action === 'upload_all')).toBe(false)
    expect(calls.some((call) => call.command === 'workspace_execute')).toBe(false)
  })
  it('keeps batch upload disabled for imported read-only providers until the separate native write grant', async () => {
    nativeDashboard.providers[0] = { ...provider, readOnly: true, origin: 'noland' }
    await backup()
    fireEvent.change(screen.getByLabelText('Batch provider'), { target: { value: provider.id } })
    fireEvent.click(screen.getByRole('checkbox', { name: `Include app ${software.name} in batch` }))
    expect((screen.getByRole('button', { name: 'Preview upload all' }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Preview selected apps (1)' }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByText(/This connection is read-only/)).toBeTruthy()
    expect(preparations()).toHaveLength(0)
  })
  it('rejects a preview for another provider and never uploads a malformed or widened selection', async () => {
    nativeBatchPreview = { ...batchPreview, providerId: 'unapproved-provider' }
    await backup()
    fireEvent.click(screen.getByRole('button', { name: 'Preview upload all' }))
    await screen.findByText('The native batch belongs to a different provider.')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_upload_all'])
  })
  it('does not reuse a frozen app plan after final native denial', async () => {
    await backup()
    fireEvent.click(screen.getByRole('button', { name: 'Preview upload all' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review batch upload' })
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native batch approval denied'))
    fireEvent.click(within(dialog).getByRole('button', { name: 'Upload frozen app set' }))
    await within(dialog).findByText('This plan has been submitted. Close and create a fresh preview before trying again.')
    expect((within(dialog).getByRole('button', { name: 'Upload frozen app set' }) as HTMLButtonElement).disabled).toBe(true)
    expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(1)
    expect(screen.queryByRole('region', { name: 'Batch uploads' })).toBeNull()
  })
  it('cancels the original batch but does not offer original-operation retry', async () => {
    executeResult = { operationId: batchStatus.operationId }
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      record(args)?.query === 'batch_status' ? { ...batchStatus, canRetry: true } : original(command, args))
    await backup()
    fireEvent.click(screen.getByRole('button', { name: 'Preview upload all' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review batch upload' })
    fireEvent.click(within(dialog).getByRole('button', { name: 'Upload frozen app set' }))
    const region = await screen.findByRole('region', { name: 'Batch uploads' })
    await within(region).findByText('0 / 1 apps completed')
    fireEvent.click(within(region).getByText('App batch upload').closest('summary')!)
    fireEvent.click(within(region).getByRole('button', { name: 'Cancel original app batch' }))
    await waitFor(() => expect(preparations()).toHaveLength(3))
    expect(preparations()[2].args).toEqual({ action: 'cancel', params: { operationId: batchStatus.operationId } })
    expect(within(region).queryByRole('button', { name: 'Retry original app batch' })).toBeNull()
    expect(preparations().filter((call) => call.args.action === 'preview_upload_all')).toHaveLength(1)
    expect(calls.some((call) => call.args.query === 'software_files')).toBe(false)
  })
})

describe('rich native catalog history and pending deletions', () => {
  it('renders the actual Rust catalog fixture with explicit partial coverage, original instance, lineage and mode heads', async () => {
    const native = catalogBackendFixture()
    nativeDashboard.providers[0].id = 'fixture-provider'
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      record(args)?.query === 'bundles' ? native : original(command, args))
    await ready()
    fireEvent.click(screen.getByRole('button', { name: 'Restore' }))
    fireEvent.click(screen.getByRole('button', { name: /Test drive drive/ }))
    await screen.findAllByRole('button', { name: /Original Game/ })
    fireEvent.click(screen.getAllByRole('button', { name: /Original Game/ })[0])
    expect(screen.getByText('Selected files only — not verified as a complete application.')).toBeTruthy()
    expect(screen.getByText(/Catalog observed:/)).toBeTruthy()
    fireEvent.click(screen.getByText('Restore options and backup details'))
    expect(screen.getByTitle('desktop:original')).toBeTruthy()
    expect(screen.getByTitle('00000000-0000-0000-0000-0000000001f5')).toBeTruthy()
    expect(screen.getByTitle('00000000-0000-0000-0000-000000000065')).toBeTruthy()
    expect(screen.getByText('Complete-mode head (not completeness proof)')).toBeTruthy()
    expect(screen.queryByText('Complete-application coverage')).toBeNull()
    expect(calls.some((call) => call.args.query === 'bundle_files')).toBe(false)
  })
  it('loads all generations for an exact app on demand and never filters just the current display page as full history', async () => {
    await restore()
    expect(calls.some((call) => call.args.query === 'history')).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'View app history' }))
    await screen.findByRole('heading', { name: `App history: ${bundle.name}` })
    await screen.findByRole('button', { name: new RegExp(bundle.name) })
    const history = calls.find((call) => call.args.query === 'history')
    expect(history?.args.params).toEqual({ providerId: provider.id, appId: bundle.appId, limit: 100 })
    fireEvent.click(screen.getByRole('button', { name: 'All backups' }))
    await waitFor(() => expect(calls.filter((call) => call.args.query === 'bundles')).toHaveLength(2))
    expect(preparations()).toHaveLength(0)
  })
  it('loads bounded pending-deletion summaries only when opened, preserving unknown dependencies without execution controls', async () => {
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'pending_deletions') {
        calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
        return { pendingDeletions: [{
          planId: 'original-source-plan', names: ['Retained source backup'], nameCount: 99,
          detailsAvailable: false, dependenciesKnown: false, requiresNativePlanLoad: true,
        }] }
      }
      return original(command, args)
    })
    await restore()
    expect(calls.some((call) => call.args.query === 'pending_deletions')).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Show pending deletions' }))
    const region = await screen.findByRole('region', { name: 'Pending deletions' })
    fireEvent.click(await within(region).findByText('Plan original-source-plan'))
    expect(within(region).getByText('Unknown — load the authenticated native plan first')).toBeTruthy()
    expect(within(region).getByText('Showing 1 of 99 names.')).toBeTruthy()
    expect(within(region).getAllByTitle('original-source-plan')).toHaveLength(2)
    expect(calls.find((call) => call.args.query === 'pending_deletions')?.args.params).toEqual({ providerId: provider.id, limit: 100 })
    expect(within(region).queryByRole('button', { name: /Delete|Retry|Resume/ })).toBeNull()
    expect(preparations()).toHaveLength(0)
  })
  it('reports a stale revision cursor and refreshes from the first page instead of replaying the bad cursor', async () => {
    const original = vi.mocked(invoke).getMockImplementation()!
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'bundles') {
        calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
        if (record(record(args)?.params)?.cursor) throw new Error('Catalog cursor is stale; refresh from the first page')
        return { bundles: [bundle], nextCursor: 'revision-one-cursor' }
      }
      return original(command, args)
    })
    await restore()
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    await screen.findByText('Catalog cursor is stale; refresh from the first page')
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await screen.findByRole('button', { name: new RegExp(bundle.name) })
    expect(calls.filter((call) => call.args.query === 'bundles').map((call) => record(call.args.params)?.cursor))
      .toEqual([undefined, 'revision-one-cursor', undefined])
  })
  it('shows native total restore conflicts separately from the bounded sample without pretending the preview is exhaustive', async () => {
    nativeRestorePreview = { ...restorePreview, conflictCount: 12_000, conflicts: [{ path: 'fixture.bin', reason: 'Existing file' }] }
    await restore()
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review restore' })
    expect(within(dialog).getByText('Conflicts (12,000)')).toBeTruthy()
    expect(within(dialog).getByText('Showing 1 of 12,000 native conflicts. The frozen plan retains the complete inventory.')).toBeTruthy()
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_restore'])
  })
  it('does not treat overwrite acknowledgement as authority to resolve native blocking conflicts', async () => {
    nativeRestorePreview = { ...restorePreview, conflictCount: 1, blockingConflicts: 1, requiresOverwriteAcknowledgement: true }
    await restore()
    vi.mocked(open).mockResolvedValueOnce(paths.destination)
    fireEvent.click(screen.getByRole('button', { name: 'Download backup' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review restore' })
    fireEvent.click(within(dialog).getByRole('checkbox', { name: /I acknowledge overwriting/ }))
    expect((within(dialog).getByRole('button', { name: 'Restore with native confirmation' }) as HTMLButtonElement).disabled).toBe(true)
    expect(preparations().map((call) => call.args.action)).toEqual(['preview_restore'])
  })
})

describe('compact actual activity and scroll boundaries', () => {
  it('keeps activity details collapsed and shows only actual metrics without fake percentages', async () => {
    nativeDashboard.activity = [activity, { ...activity, id: 'connect-test', kind: 'connect', name: 'Test connection', completedBytes: undefined, totalBytes: undefined }]
    await ready()
    const section = screen.getByRole('region', { name: 'Activity' })
    expect(within(section).getByText('1 KB / 4 KB')).toBeTruthy()
    expect(section.textContent).not.toContain('%')
    expect(section.querySelector('details')?.open).toBe(false)
    expect(section.querySelectorAll('progress')).toHaveLength(1)
    expect(within(section).getByText('Test connection')).toBeTruthy()
  })
  it.each(['upload', 'autosave'] as const)('does not offer original-operation retry for failed %s', async (kind) => {
    nativeDashboard.activity = [{
      ...activity, id: 'failed-capture', kind, name: 'Failed capture',
      state: 'failed', canCancel: false, canRetry: true,
    }]
    await ready()
    const region = screen.getByRole('region', { name: 'Activity' })
    fireEvent.click(within(region).getByText('Failed capture').closest('summary')!)
    expect(within(region).queryByRole('button', { name: /Retry|Verify completed backup/ })).toBeNull()
    expect(preparations()).toHaveLength(0)
  })
  it('offers restore recovery but no original-operation retry', async () => {
    nativeDashboard.activity = [{
      ...activity, id: 'interrupted-restore', kind: 'download', name: 'Interrupted restore',
      state: 'interrupted', canCancel: false, canRetry: true, canRecover: true,
    }]
    await ready()
    const region = screen.getByRole('region', { name: 'Activity' })
    fireEvent.click(within(region).getByText('Interrupted restore').closest('summary')!)
    fireEvent.click(within(region).getByRole('button', { name: 'Recover original restore' }))
    await waitFor(() => expect(preparations()).toHaveLength(1))
    expect(preparations()[0].args).toEqual({ action: 'recover_restore', params: { operationId: 'interrupted-restore' } })
    expect(within(region).queryByRole('button', { name: 'Retry original operation' })).toBeNull()
    expect(open).not.toHaveBeenCalled()
  })
  it.each(['upload', 'autosave'] as const)('offers completion-only verification for a finished %s using only its original ID', async (kind) => {
    nativeDashboard.activity = [{
      ...activity, id: 'completed-original', kind, name: 'Finished original backup', state: 'completed',
      phase: 'reconciling', canCancel: false, canRetry: true, completionOnly: true, completedBytes: 4096,
    }]
    await ready()
    const region = screen.getByRole('region', { name: 'Activity' })
    expect(within(region).getByText('Verification needed')).toBeTruthy()
    fireEvent.click(within(region).getByText('Finished original backup').closest('summary')!)
    const verify = within(region).getByRole('button', {
      name: 'Verify completed backup', description: /No files will be uploaded/,
    })
    expect(within(region).getAllByRole('button')).toEqual([verify])
    expect(region.querySelector('progress')).toBeNull()
    expect(within(region).queryByText('Saved')).toBeNull()
    expect(preparations()).toHaveLength(0)
    fireEvent.click(verify)
    await waitFor(() => expect(calls.filter((call) => call.command === 'workspace_execute')).toEqual([
      { command: 'workspace_execute', args: { ticketId: 'ticket-retry' } },
    ]))
    expect(preparations().map((call) => call.args)).toEqual([
      { action: 'retry', params: { operationId: 'completed-original' } },
    ])
  })
  it('does not offer completion verification from the phase or full progress alone', async () => {
    nativeDashboard.activity = [{
      ...activity, name: 'Full transfer counters', state: 'completed', phase: 'reconciling',
      canCancel: false, canRetry: false, completedBytes: 4096, totalBytes: 4096,
    }]
    await ready()
    const region = screen.getByRole('region', { name: 'Activity' })
    fireEvent.click(within(region).getByText('Full transfer counters').closest('summary')!)
    expect(within(region).getByText('4 KB / 4 KB')).toBeTruthy()
    expect(within(region).queryByRole('button', { name: /Verify|Retry/ })).toBeNull()
    expect(within(region).queryByText('Saved')).toBeNull()
    expect(preparations()).toHaveLength(0)
  })
  it('does not invent cancellation, recovery or retry capabilities for a failed restore', async () => {
    nativeDashboard.activity = [{
      ...activity, kind: 'download', state: 'failed', canCancel: false, canRetry: false, canRecover: false,
      completedBytes: undefined, totalBytes: undefined, completedFiles: undefined, totalFiles: undefined,
    }]
    await ready()
    const region = screen.getByRole('region', { name: 'Activity' })
    expect(within(region).queryByRole('button', { name: /Cancel operation|Retry original operation|Recover original restore/ })).toBeNull()
    expect(region.querySelector('progress')).toBeNull()
  })
  it('defines one main scroll, stable modal gutters, ellipsis and readable mobile text', () => {
    const css = readFileSync(resolve(process.cwd(), 'src/styles.css'), 'utf8')
    expect(css).toMatch(/html, body, #root\s*\{[^}]*height: 100%[^}]*overflow: hidden/s)
    expect(css).toMatch(/\.main-scroll\s*\{[^}]*min-height: 0[^}]*overflow-y: auto[^}]*overflow-x: hidden[^}]*scrollbar-gutter: stable/s)
    expect(css).toMatch(/\.dialog-body\s*\{[^}]*min-height: 0[^}]*overflow-y: auto[^}]*scrollbar-gutter: stable/s)
    expect(css).toMatch(/\.truncate\s*\{[^}]*min-width: 0[^}]*text-overflow: ellipsis/s)
    expect(css).toContain('@media (max-width: 620px)')
    expect(css).not.toMatch(/min-width:\s*(360|880)px/)
    for (const match of css.matchAll(/font-size:\s*(\d+)px/g)) expect(Number(match[1])).toBeGreaterThanOrEqual(14)
  })
})
