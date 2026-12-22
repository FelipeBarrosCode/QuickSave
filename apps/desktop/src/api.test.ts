import { beforeEach, describe, expect, it, vi } from 'vitest'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { open, save } from '@tauri-apps/plugin-dialog'
import {
  api, chooseFiles, chooseFolder, chooseRecoveryDestination, FILE_PAGE_SIZE, MAX_SELECTION,
  normalizeActivity, normalizeAppTracking, normalizeBatchStatus, normalizeBundles, normalizeDashboard, normalizeDeletePreview,
  normalizeFiles, normalizePendingDeletions, normalizeProviderTypes, normalizeRestorePreview,
  normalizeUploadBatchPreview, normalizeVaultReadiness, type ActionParams, type RestorePlan,
} from './api'
import { retryStorageCounters, retryStorageLimitCounters, retryWaitingStages } from './operationDiagnostics'
import { activity, appTracking, batchPreview, batchStatus, dashboard, files, paths, preview, provider, providerTypes, respond, restorePreview, type Call } from './test/fixtures'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(), isTauri: vi.fn(() => true) }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))
let calls: Call[]
beforeEach(() => {
  calls = []
  vi.mocked(isTauri).mockReturnValue(true)
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
    return respond(command, args as Record<string, unknown>)
  })
})

describe('workspace gateway and native consent', () => {
  it('projects actual source DB counts independently of unsupported process observation', async () => {
    const sourceGraph = { indexedBundles: 2, sourceIndexedInstances: 1, sourceCanonicalApps: 1,
      sourceIndexedNodes: 0, incomplete: true, omittedDiagnostics: 12 }
    vi.mocked(invoke).mockResolvedValue({ ...appTracking,
      observation: { state: 'unsupported', sourceGraph: { ...sourceGraph, privateBody: 'discard', saved: true } } })
    expect((await api.appTracking()).observation).toEqual({ state: 'unsupported', sourceGraph })
    expect(normalizeAppTracking(appTracking).observation).toBeUndefined()
    for (const invalid of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, '0']) {
      expect(() => normalizeAppTracking({ ...appTracking, observation: { state: 'unsupported',
        sourceGraph: { ...sourceGraph, sourceIndexedNodes: invalid } } })).toThrow()
    }
    expect(() => normalizeAppTracking({ ...appTracking, observation: { sourceGraph: {
      ...sourceGraph, sourceIndexedInstances: 3 } } })).toThrow()
  })
  it('checks local readiness without preparing consent and drops untrusted diagnostic details', async () => {
    expect(await api.vaultReadiness()).toEqual({ ready: true })
    expect(calls).toEqual([{ command: 'workspace_query', args: { query: 'vault_readiness', params: {} } }])
    expect(normalizeVaultReadiness({ ready: false, issue: 'sensitive backend detail' }).issue).not.toContain('sensitive')
    expect(normalizeVaultReadiness({ ready: false, issueCode: 'missing_native_item', issue: 'sensitive backend detail' }).issue)
      .toBe('The QuickSave encryption-key item could not be found. No replacement key was created.')
    expect(() => normalizeVaultReadiness({ ready: 'true' })).toThrow()
    expect(() => normalizeVaultReadiness({ format: 'encrypted_state' })).toThrow()
  })
  it('uses only the existing prepare/execute commands for both parameterless local actions', async () => {
    for (const action of ['setup_local_tracking', 'authorize_tracking_storage'] as const) {
      calls = []
      await api.action(action, {})
      expect(calls).toEqual([
        { command: 'workspace_prepare', args: { action, params: {} } },
        { command: 'workspace_execute', args: { ticketId: 'test-ticket' } },
      ])
    }
  })
  it('queries only workspace_query with exact camelCase file scope and a bounded page', async () => {
    expect((await api.softwareFiles('software-test', 'cursor-test')).items).toEqual(files)
    expect(invoke).toHaveBeenCalledWith('workspace_query', {
      query: 'software_files', params: { softwareId: 'software-test', cursor: 'cursor-test', limit: FILE_PAGE_SIZE },
    })
    await api.bundleFiles('provider-test', 'bundle-test', 'app-test')
    expect(invoke).toHaveBeenLastCalledWith('workspace_query', {
      query: 'bundle_files', params: { providerId: 'provider-test', bundleId: 'bundle-test', appId: 'app-test', limit: 100 },
    })
  })
  it('prepares the exact captured subset and executes only its opaque ticket', async () => {
    let finish!: (value: unknown) => void
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
      return command === 'workspace_prepare' ? new Promise((resolve) => { finish = resolve }) : dashboard
    })
    const params = { softwareId: 'software-test', providerId: provider.id, fileIds: [files[0].id] }
    const request = api.action('upload', params)
    params.fileIds.push('unapproved-file')
    params.providerId = 'unapproved-provider'
    finish({ ticketId: 'native-one-use-ticket' })
    await request
    expect(calls).toEqual([
      { command: 'workspace_prepare', args: { action: 'upload', params: {
        softwareId: 'software-test', providerId: provider.id, fileIds: [files[0].id],
      } } },
      { command: 'workspace_execute', args: { ticketId: 'native-one-use-ticket' } },
    ])
  })
  it('prepares exactly one picked folder with an optional provider and executes only the native ticket', async () => {
    const requests: ActionParams['add_folder'][] = [
      { roots: [{ path: paths.root }] },
      { roots: [{ path: 'C:\\test-only\\Selected Folder' }], providerId: provider.id },
    ]
    for (const params of requests) {
      calls = []
      await api.action('add_folder', params)
      expect(calls).toEqual([
        { command: 'workspace_prepare', args: { action: 'add_folder', params } },
        { command: 'workspace_execute', args: { ticketId: 'test-ticket' } },
      ])
    }
  })
  it('rejects identities, names, permissions or extra roots in a folder request before native IPC', async () => {
    const roots = [{ path: paths.root }]
    for (const params of [
      { roots, appId: 'app-test' }, { roots, softwareId: 'source-test' }, { roots, name: 'Test folder' },
      { roots: [{ path: paths.root, role: 'save' }] }, { roots: [{ path: paths.root, allowedFiles: [] }] },
      { roots: [] }, { roots: [...roots, { path: paths.destination }] }, { roots: [{ path: '' }] },
    ]) {
      await expect(api.action('add_folder', params as ActionParams['add_folder'])).rejects.toThrow('exact folder path')
    }
    expect(calls).toEqual([])
  })
  it('does not execute when native preparation is cancelled or unauthorized', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native approval cancelled'))
    await expect(api.action('upload', { softwareId: 'test', providerId: 'test' })).rejects.toThrow('cancelled')
    expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).toEqual(['workspace_prepare'])
  })
  it.each([null, {}, { ticketId: '' }, { ticketId: ' ' }, { ticketId: 'x'.repeat(4097) }, { ticketId: '🦔'.repeat(1500) }])(
    'rejects an invalid ticket without executing or exposing it: %#', async (response) => {
      vi.mocked(invoke).mockResolvedValueOnce(response)
      await expect(api.action('disconnect_provider', { providerId: provider.id })).rejects.toThrow()
      expect(vi.mocked(invoke).mock.calls).toHaveLength(1)
    },
  )
  it('never retries a used ticket after execution fails', async () => {
    vi.mocked(invoke).mockResolvedValueOnce({ ticketId: 'test-ticket' }).mockRejectedValueOnce('expired')
    await expect(api.action('cancel', { operationId: 'test-operation' })).rejects.toBe('expired')
    expect(vi.mocked(invoke).mock.calls).toHaveLength(2)
  })
  it('does not execute a ticket returned after the UI has abandoned pending consent', async () => {
    const controller = new AbortController()
    let finish!: (value: unknown) => void
    vi.mocked(invoke).mockImplementationOnce(() => new Promise((resolve) => { finish = resolve }))
    const pending = api.action('upload', { softwareId: 'test', providerId: 'test' }, controller.signal)
    controller.abort()
    finish({ ticketId: 'test-unused-ticket' })
    await expect(pending).rejects.toThrow('cancelled')
    expect(vi.mocked(invoke).mock.calls).toHaveLength(1)
  })
  it.each(['enroll_faststore', 'recover_faststore'] as const)('keeps %s codes out of IPC and errors', async mode => {
    await expect(api.action(mode, { providerId: 'fs', code: 'private' } as never)).rejects.toThrow('only')
    expect(calls).toHaveLength(0)
    vi.mocked(invoke).mockRejectedValueOnce(new Error('sensitive backend detail'))
    await expect(api.action(mode, { providerId: 'fs' })).rejects.not.toThrow('sensitive')
    expect(invoke).toHaveBeenLastCalledWith('managed_key_setup', { providerId: 'fs', mode })
  })
  it('rejects ambiguous or injected FastStore key sources before IPC and hides native errors', async () => {
    for (const extra of [{}, { sourceProviderId: 'fs' }, { keyFile: '/file' }, { sourceProviderId: 'saved', keyFile: '/file' },
      { sourceProviderId: '' }, { sourceProviderId: 'saved', extra: undefined }, { sourceProviderId: 'saved', key: 'private' }]) {
      await expect(api.action('use_faststore_key', { providerId: 'fs', ...extra } as never)).rejects.toThrow()
    }
    expect(invoke).not.toHaveBeenCalled()
    vi.mocked(invoke).mockRejectedValueOnce(new Error('PRIVATE_SYNTHETIC_VALUE'))
    await expect(api.action('use_faststore_key', { providerId: 'fs', sourceProviderId: 'saved' })).rejects.toThrow('No other source was tried')
    expect(invoke).toHaveBeenCalledTimes(1)
  })
  it('only forwards exact public FastStore access failures during key selection', async () => {
    const signIn = 'FastStore sign-in could not be restored. Sign in again with the same account.'
    for (const message of [signIn, 'FastStore temporary repository access is unavailable. Check your connection and try again.']) {
      vi.mocked(invoke).mockResolvedValueOnce({ ticketId: 'test' }).mockRejectedValueOnce(message)
      await expect(api.action('use_faststore_key', { providerId: 'fs', sourceProviderId: 'saved' })).rejects.toThrow(message)
    }
    vi.mocked(invoke).mockRejectedValueOnce(signIn + ' PRIVATE_SYNTHETIC_VALUE')
    await expect(api.action('use_faststore_key', { providerId: 'fs', sourceProviderId: 'saved' })).rejects.toThrow('No other source was tried')
  })
  it('preserves the optional FastStore binding boolean without coercion', () => {
    const parse = (extra: object) => normalizeDashboard({ ...dashboard, providers: [{ ...provider, kind: 'faststore', ...extra }] }).providers[0]
    expect(parse({}).faststoreKeyBound).toBeUndefined()
    for (const faststoreKeyBound of [true, false]) expect(parse({ faststoreKeyBound }).faststoreKeyBound).toBe(faststoreKeyBound)
    expect(() => parse({ faststoreKeyBound: 'false' })).toThrow()
  })
  it('uses fresh native consent for the separate provider-write grant', async () => {
    await api.action('authorize_provider_writes', { providerId: provider.id })
    expect(calls[0]).toEqual({
      command: 'workspace_prepare', args: { action: 'authorize_provider_writes', params: { providerId: provider.id } },
    })
    expect(calls[1].args).toEqual({ ticketId: 'test-ticket' })
  })
  it('prepares a connection check for one provider and executes only its ticket', async () => {
    await api.action('verify_provider', { providerId: provider.id })
    expect(calls).toEqual([
      { command: 'workspace_prepare', args: { action: 'verify_provider', params: { providerId: provider.id } } },
      { command: 'workspace_execute', args: { ticketId: 'test-ticket' } },
    ])
  })
  it('does not execute a connection check after native consent is cancelled', async () => {
    vi.mocked(invoke).mockImplementationOnce(async (command, args) => {
      calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
      throw new Error('Native provider confirmation cancelled')
    })
    await expect(api.action('verify_provider', { providerId: provider.id })).rejects.toThrow('cancelled')
    expect(calls).toEqual([
      { command: 'workspace_prepare', args: { action: 'verify_provider', params: { providerId: provider.id } } },
    ])
  })
  it('reads app tracking only through the native workspace query', async () => {
    expect(await api.appTracking()).toEqual(appTracking)
    expect(calls).toEqual([{ command: 'workspace_query', args: { query: 'app_tracking', params: {} } }])
  })
  it('captures a restore preview plan before consent and downloads only its opaque frozen preview ID', async () => {
    let finish!: (value: unknown) => void
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      calls.push({ command, args: structuredClone(args ?? {}) as Record<string, unknown> })
      return command === 'workspace_prepare' ? new Promise((resolve) => { finish = resolve }) : restorePreview
    })
    const plan: RestorePlan = {
      providerId: provider.id, bundleId: 'original-bundle', appId: 'original-app',
      destination: paths.destination, mode: 'replace', fileIds: [files[0].id],
    }
    const preparing = api.action('preview_restore', plan)
    plan.destination = '/isolated-test/unapproved'
    plan.mode = 'merge'
    plan.fileIds!.push('unapproved-file')
    finish({ ticketId: 'restore-plan-ticket' })
    await preparing
    expect(calls[0]).toEqual({ command: 'workspace_prepare', args: { action: 'preview_restore', params: {
      providerId: provider.id, bundleId: 'original-bundle', appId: 'original-app',
      destination: paths.destination, mode: 'replace', fileIds: [files[0].id],
    } } })
    const acknowledgement = { restorePreviewId: restorePreview.previewId, overwriteAcknowledgement: true }
    const downloading = api.action('download', acknowledgement)
    acknowledgement.overwriteAcknowledgement = false
    acknowledgement.restorePreviewId = 'unapproved-preview'
    finish({ ticketId: 'frozen-download-ticket' })
    await downloading
    expect(calls.slice(2)).toEqual([
      { command: 'workspace_prepare', args: { action: 'download', params: {
        restorePreviewId: restorePreview.previewId, overwriteAcknowledgement: true,
      } } },
      { command: 'workspace_execute', args: { ticketId: 'frozen-download-ticket' } },
    ])
  })
  it('rejects legacy direct downloads, missing acknowledgements and replacement restore paths before IPC', async () => {
    for (const input of [
      { providerId: provider.id, bundleId: 'test', appId: 'test', destination: paths.destination },
      { restorePreviewId: restorePreview.previewId },
      { restorePreviewId: restorePreview.previewId, overwriteAcknowledgement: 'true' },
      { restorePreviewId: restorePreview.previewId, overwriteAcknowledgement: true, destination: paths.destination },
    ]) {
      await expect(api.action('download', input as unknown as ActionParams['download'])).rejects.toThrow()
    }
    expect(invoke).not.toHaveBeenCalled()
  })
  it('bounds selected-file IDs and never turns an empty subset into a whole upload', async () => {
    for (const fileIds of [[], Array.from({ length: MAX_SELECTION + 1 }, (_, index) => `file-${index}`)]) {
      await expect(api.action('upload', { softwareId: 'test', providerId: 'test', fileIds })).rejects.toThrow('512')
    }
    expect(invoke).not.toHaveBeenCalled()
  })
  it('does not reflect native credential errors into the webview', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('sensitive-credential-test-only'))
    await expect(api.action('connect_provider', {
      kind: 'test', name: 'test', credentials: { type: 'test', value: { password: 'sensitive-credential-test-only' } },
    })).rejects.not.toThrow('sensitive-credential')
  })
  it('rejects manual or extended FastStore requests before IPC', async () => {
    const params = { kind: 'faststore', name: 'FastStore (staging)' }
    for (const extra of [{ name: 'FastStore' }, { clientId: 'test' }, { clientSecret: 'test' }, { fields: {} },
      { bucket: 'test' }, { providerId: provider.id }, { credentials: { type: 'test', value: {} } }]) {
      await expect(api.action('connect_oauth', { ...params, ...extra })).rejects.toThrow('staging browser sign-in')
    }
    await expect(api.action('connect_provider', params)).rejects.toThrow('staging browser sign-in')
    expect(invoke).not.toHaveBeenCalled()
  })
  it('does not suggest entering credentials or a folder when FastStore approval fails', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('test-private-detail'))
    await expect(api.action('connect_oauth', { kind: 'faststore', name: 'FastStore (staging)' }))
      .rejects.toThrow('QuickSave could not prepare FastStore sign-in. Check that staging access is enabled.')
  })
  it('reports unsupported native OAuth explicitly without echoing arbitrary error content', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('Native OAuth with private handling is not available. test-private-secret'))
    await expect(api.action('connect_oauth', { kind: 'test', name: 'test', clientSecret: 'test-private-secret' }))
      .rejects.toThrow('Native OAuth is not available in this runtime. No account was connected.')
  })
  it('has no browser action, native picker, fake data, or browser-storage fallback', async () => {
    vi.mocked(isTauri).mockReturnValue(false)
    await expect(api.dashboard()).rejects.toThrow('desktop')
    await expect(api.action('verify_provider', { providerId: provider.id })).rejects.toThrow('desktop')
    await expect(chooseFolder('Test picker')).rejects.toThrow('desktop')
    await expect(chooseFiles()).rejects.toThrow('desktop')
    expect(invoke).not.toHaveBeenCalled()
    expect(open).not.toHaveBeenCalled()
  })
})

describe('bounded, sanitized workspace DTOs', () => {
  it('preserves native statuses and omits unexpected secret fields', () => {
    const parsed = normalizeDashboard({ ...dashboard, masterKey: 'should-not-be-in-webview', providers: [
      { ...provider, status: 'error', credentials: { password: 'test-only' } },
    ] })
    expect(parsed.providers[0].status).toBe('error')
    expect(JSON.stringify(parsed)).not.toContain('test-only')
    expect(JSON.stringify(parsed)).not.toContain('masterKey')
  })
  it('rejects missing safety-relevant statuses, booleans, counts, and duplicate IDs', () => {
    expect(() => normalizeDashboard({ ...dashboard, providers: [{ ...provider, status: 'ready' }] })).toThrow()
    expect(() => normalizeDashboard({ ...dashboard, software: [{ ...dashboard.software[0], autosave: 'true' }] })).toThrow()
    expect(() => normalizeDashboard({ ...dashboard, summary: { ...dashboard.summary, needsBackup: -1 } })).toThrow()
    expect(() => normalizeDashboard({ ...dashboard, providers: [provider, provider] })).toThrow('duplicate')
  })
  it('accepts only bounded file pages, so 186k entries cannot mount', () => {
    expect(() => normalizeFiles({ files: Array.from({ length: 186_000 }, () => files[0]) })).toThrow('bounded')
    expect(() => normalizeFiles({ files, nextCursor: {} })).toThrow()
    expect(() => normalizeFiles({ files: [{ ...files[0], size: -1 }] })).toThrow()
  })

  it('preserves exact Unix filenames instead of interpreting Windows separators', () => {
    const page = normalizeFiles({ files: [
      { ...files[0], id: 'literal', name: 'a\\b', path: 'a\\b' },
      { ...files[0], id: 'nested', name: 'b', path: 'a/b' },
      { ...files[0], id: 'colon', name: 'a:b', path: 'a:b' },
    ] })
    expect(page.items.map((file) => file.path)).toEqual(['a\\b', 'a/b', 'a:b'])
    expect(page.items.map((file) => file.id)).toEqual(['literal', 'nested', 'colon'])
  })
  it('keeps missing bundle counts unknown and validates operation identity', async () => {
    expect(normalizeBundles({ bundles: [{
      id: 'test', appId: 'test', name: 'test', providerId: 'test',
    }] }).items[0].fileCount).toBeUndefined()
    vi.mocked(invoke).mockResolvedValueOnce(activity)
    await expect(api.operation('different-operation')).rejects.toThrow('does not match')
    expect(() => normalizeActivity({ ...activity, state: 'pretend_success' })).toThrow()
  })
  it('renders provider definitions dynamically and rejects undocumented auth', () => {
    expect(normalizeProviderTypes(providerTypes).map((type) => [type.kind, type.name, type.auth]))
      .toEqual([['drive', 'Google Drive', 'oauth'], ['onedrive', 'OneDrive', 'oauth'], ['s3', 'S3', 'credentials']])
    expect(() => normalizeProviderTypes([{ ...providerTypes[0], isOauth: 'browser-token' }])).toThrow()
  })
  it('requires a real frozen deletion preview and acknowledges reported dependencies', () => {
    expect(normalizeDeletePreview(preview).requiresDependencyAcknowledgement).toBe(true)
    expect(normalizeDeletePreview({ ...preview, dependentBundleCount: 0, dependentBundles: [] }).requiresDependencyAcknowledgement).toBe(false)
    expect(() => normalizeDeletePreview({ ...preview, providerId: 'another-provider' }, {
      providerId: provider.id, bundleId: preview.bundleId, appId: preview.appId,
    })).toThrow('different backup scope')
    expect(() => normalizeDeletePreview({ ...preview, dependentBundleCount: 0 })).toThrow('counts do not match')
    expect(() => normalizeDeletePreview({ files: 100 })).toThrow()
  })
  it('keeps whole-application deletion distinct from an exact backup preview', () => {
    const application = { ...preview, bundleId: null, entireApplication: true }
    const scope = { providerId: preview.providerId, appId: preview.appId, entireApplication: true as const }
    expect(normalizeDeletePreview(application, scope).entireApplication).toBe(true)
    expect(() => normalizeDeletePreview(application, {
      providerId: preview.providerId, appId: preview.appId, bundleId: preview.bundleId,
    })).toThrow('different backup scope')
    expect(() => normalizeDeletePreview(preview, scope)).toThrow('different backup scope')
    expect(() => normalizeDeletePreview({ ...application, bundleId: preview.bundleId }, scope)).toThrow('mixes')
  })
  it('preserves only actual local roots, file roles and reported counts without inventing a file index', () => {
    const parsed = normalizeDashboard({
      ...dashboard,
      software: [{ ...dashboard.software[0], roots: [{
        id: 'actual-root', path: paths.root, roles: ['installation', 'runtime'],
        nativeProof: 'must-not-enter-webview',
      }], fileCount: undefined, logicalBytes: undefined }],
    })
    expect(parsed.software[0].fileCount).toBeUndefined()
    expect(parsed.software[0].logicalBytes).toBeUndefined()
    expect(parsed.software[0].roots).toEqual([{
      id: 'actual-root', path: paths.root, roles: ['installation', 'runtime'],
    }])
    expect(JSON.stringify(parsed)).not.toContain('nativeProof')
    expect(normalizeFiles({ files }).items.map((file) => file.role)).toEqual(['config', 'save'])
    expect(() => normalizeDashboard({
      ...dashboard, software: [{ ...dashboard.software[0], roots: [{ id: 'test', role: 'config' }] }],
    })).toThrow()
  })
  it('projects only declared source attribution without inventing an app identity or readiness', () => {
    const [row] = dashboard.software
    const unassigned = { ...row, id: 'native-manual-source', appId: undefined, attribution: 'unassigned' }
    const parsed = normalizeDashboard({ ...dashboard, software: [{ ...row, attribution: 'software' }, unassigned] })
    expect(parsed.software[0].attribution).toBe('software')
    expect(parsed.software[1]).toMatchObject({ id: unassigned.id, attribution: 'unassigned', tracked: true })
    expect(parsed.software[1].appId).toBeUndefined()
    expect(normalizeDashboard(dashboard).software[0].attribution).toBeUndefined()
    expect(normalizeDashboard({ ...dashboard, software: [{ ...row, attribution: 'other' }] }).software[0].attribution).toBeUndefined()
    const pending = normalizeDashboard({ ...dashboard, software: [{ ...unassigned, verificationPending: true, manualUploadReady: true }] }).software[0]
    expect(pending).toMatchObject({ attribution: 'unassigned', tracked: false, verificationPending: true })
    expect(pending.manualUploadReady).toBeUndefined()
    expect(pending.roots).toBeUndefined()
  })
  it('accepts optional native file kinds without replacing the legacy directory flag', () => {
    const parsed = normalizeFiles({ files: [files[0], { ...files[1], directory: true, kind: 'file' },
      { ...files[1], id: 'folder', kind: 'directory' }, { ...files[1], id: 'link', kind: 'symlink' }] }).items
    expect(parsed.map(({ kind }) => kind)).toEqual([undefined, 'file', 'directory', 'symlink'])
    expect(parsed[1].directory).toBe(true)
    expect(() => normalizeFiles({ files: [{ ...files[0], kind: 'special' }] })).toThrow('unsupported state')
    expect(() => normalizeFiles({ files: [{ ...files[0], directory: undefined, kind: 'file' }] })).toThrow('invalid setting')
  })
  it('preserves the native browse-only flag without promoting pending rows', () => {
    const ready = { ...dashboard.software[0], startupReadOnly: true }
    const pending = { ...ready, id: 'pending', verificationPending: true }
    const parsed = normalizeDashboard({ ...dashboard, software: [ready, pending] })
    expect(parsed.software[0]).toMatchObject({ startupReadOnly: true, tracked: true, status: 'needs_backup' })
    expect(parsed.software[1]).toMatchObject({ verificationPending: true, tracked: false, status: 'checking' })
    expect(parsed.software[1].roots).toBeUndefined()
    expect(() => normalizeDashboard({ ...dashboard, software: [{ ...ready, startupReadOnly: 'true' }] })).toThrow()
  })
  it('keeps index history only on pending rows without exposing file details or readiness', () => {
    const row = dashboard.software[0]
    const pending = { ...row, verificationPending: true, status: 'saved', autosave: true,
      startupReadOnly: true, localIndexReady: true, manualUploadReady: true }
    const normalizeRow = (raw: unknown) => normalizeDashboard({ ...dashboard, software: [raw] }).software[0]
    const bounded = { id: row.id, name: row.name, status: 'checking', verificationPending: true,
      tracked: false, autosave: false, dirty: false }
    expect(normalizeRow(pending)).toEqual(bounded)
    expect(normalizeRow({ ...pending, previouslyIndexed: true })).toEqual({ ...bounded, previouslyIndexed: true })
    expect(normalizeRow({ ...pending, previouslyIndexed: false })).toEqual({ ...bounded, previouslyIndexed: false })
    expect(normalizeRow({ ...pending, previouslyIndexed: 'true' })).toEqual(bounded)
    expect(normalizeRow({ ...row, previouslyIndexed: true })).not.toHaveProperty('previouslyIndexed')
  })
  it('keeps only the native full-scope capture boolean without altering manual upload readiness', () => {
    const row = { ...dashboard.software[0], manualUploadReady: true }
    const normalizeRow = (raw: unknown) => normalizeDashboard({ ...dashboard, software: [raw] }).software[0]
    const blocked = normalizeRow({ ...row, fullScopeCaptureBlocked: true,
      autoEnrollment: { unresolvedRoots: [{ nativeError: 'private details' }] },
    })
    expect(blocked).toMatchObject({ fullScopeCaptureBlocked: true, manualUploadReady: true })
    expect(blocked).not.toHaveProperty('autoEnrollment')
    expect(normalizeRow({ ...row, fullScopeCaptureBlocked: false }).fullScopeCaptureBlocked).toBe(false)
    expect(normalizeRow({ ...row, tracked: false, fullScopeCaptureBlocked: true }).fullScopeCaptureBlocked).toBe(true)
    expect(normalizeRow(row).fullScopeCaptureBlocked).toBeUndefined()
    expect(normalizeRow({ ...row, verificationPending: true, fullScopeCaptureBlocked: true }).fullScopeCaptureBlocked).toBeUndefined()
    expect(() => normalizeRow({ ...row, fullScopeCaptureBlocked: 'true' })).toThrow('invalid setting')
  })
  it('validates native tracking progress and bounded diagnostics without generating bundle rows', () => {
    const result = normalizeAppTracking({
      enabled: true, scanning: true, completedApps: 3, totalApps: 8,
      indexedApplications: 2, softwareRevision: 9, currentApp: 'Synthetic app',
      diagnostics: [{ appId: 'actual-app', code: 'missing_permission', message: 'Permission is missing.', secret: 'not-public' }],
    })
    expect(result.completedApps).toBe(3)
    expect(result.totalApps).toBe(8)
    expect(result.indexedApplications).toBe(2)
    expect(result.softwareRevision).toBe(9)
    expect(result.currentApp).toBe('Synthetic app')
    for (const fields of [{ indexedApplications: 4 }, { indexedApplications: -1 },
      { softwareRevision: -1 }, { softwareRevision: 0.5 }, { softwareRevision: Number.MAX_SAFE_INTEGER + 1 },
      { currentApp: 'é'.repeat(257) }, { currentApp: 'unsafe\nname' }]) {
      expect(() => normalizeAppTracking({ ...result, ...fields })).toThrow()
    }
    expect(result.diagnostics).toHaveLength(1)
    expect(JSON.stringify(result)).not.toContain('not-public')
    expect(() => normalizeAppTracking({ ...appTracking, completedApps: 2, totalApps: 1 })).toThrow()
    expect(() => normalizeAppTracking({ ...appTracking, scanning: 'clock-progress' })).toThrow()
    expect(() => normalizeAppTracking({ ...appTracking, diagnostics: Array.from({ length: 257 }, () => ({ message: 'test' })) })).toThrow('bounded')
  })
  it('safely projects optional detected app metadata without blocking normal scan status', () => {
    const scanning = { ...appTracking, scanning: true, completedApps: 0 }
    const checking = { id: 'checking-app', name: '<b>Checking app</b>', status: 'checking' }
    const indexed = { id: 'indexed-app', name: 'Indexed app', status: 'indexed' }
    const unavailable = { id: 'unavailable-app', name: 'Unavailable app', status: 'unavailable', reason: 'No verified roots.' }
    const parsed = normalizeAppTracking({ ...scanning, detectedApps: [
      { ...checking, privateGrant: 'discard', reason: 'unsafe\nreason' }, indexed, unavailable,
      { ...checking, name: 'Duplicate detected identity' },
      { ...indexed, id: 'invalid-status', status: 'private native diagnostic' },
      { ...unavailable, id: 'invalid-name', name: 'x'.repeat(4_097) }, null,
    ], omittedDetectedApps: 4 })
    expect(parsed).toMatchObject({ scanning: true, completedApps: 0, omittedDetectedApps: 4 })
    expect(parsed.detectedApps).toEqual([checking, indexed, unavailable])
    expect(normalizeAppTracking(scanning)).toEqual(scanning)
    expect(normalizeAppTracking({ ...scanning, detectedApps: {}, omittedDetectedApps: '4' })).toEqual(scanning)
    expect(normalizeAppTracking({ ...scanning, omittedDetectedApps: 5 })).toEqual({ ...scanning, omittedDetectedApps: 5 })
  })
  it('projects at most 256 detected apps and keeps the native omission count separate', () => {
    const detectedApps = Array.from({ length: 257 }, (_, index) => ({
      id: `detected-${index}`, name: `Fixture app ${index}`, status: 'checking',
    }))
    const parsed = normalizeAppTracking({ ...appTracking, detectedApps, omittedDetectedApps: 12 })
    expect(parsed.detectedApps).toEqual(detectedApps.slice(0, 256))
    expect(parsed.omittedDetectedApps).toBe(12)
  })
  it('allowlists the optional refresh recommendation as a strict boolean', () => {
    expect(normalizeAppTracking(appTracking)).toEqual(appTracking)
    for (const refreshRecommended of [true, false]) {
      expect(normalizeAppTracking({ ...appTracking, refreshRecommended, refreshReason: 'private detail' }))
        .toEqual({ ...appTracking, refreshRecommended })
    }
    for (const refreshRecommended of ['true', 1, null, {}]) {
      expect(() => normalizeAppTracking({ ...appTracking, refreshRecommended })).toThrow('invalid setting')
    }
  })
  it('preserves public scan failure fields and rejects malformed or unbounded status', () => {
    const status = { ...appTracking, state: 'error', phase: 'reconciliation_required',
      error: 'Native application indexing could not complete safely. Existing revisions are retained; no placeholder bundles were created.', incomplete: true }
    expect(normalizeAppTracking({ ...status, rawError: 'private worker output' })).toEqual(status)
    for (const fields of [
      { state: 'invented' }, { state: {} }, { error: {} }, { error: 'x'.repeat(100_000) },
      { phase: 'x'.repeat(100_000) }, { phase: 'unsafe\nphase' }, { incomplete: 'true' },
    ]) expect(() => normalizeAppTracking({ ...status, ...fields })).toThrow()
    expect(normalizeAppTracking({ ...appTracking, state: null, error: null, phase: null, incomplete: null })).toEqual(appTracking)
  })
  it.each([
    'Some saved local indexes could not be verified. Existing records are retained.',
    'App tracking policy could not be verified. Source database registration was not started.',
    'No application indexes could be verified. Review the discovery diagnostics before refreshing.',
  ])('only exposes the exact public reconciliation message: %s', (error) => {
    const status = { ...appTracking, state: 'failed', phase: 'reconciliation_required', error }
    expect(normalizeAppTracking(status).error).toBe(error)
    for (const modified of [`${error} private worker details`, ` ${error}`]) {
      expect(normalizeAppTracking({ ...status, error: modified }).error)
        .toBe('Native app scanning could not complete safely. Review native permissions and approved roots before refreshing.')
    }
  })
  it('does not expose arbitrary bounded scan errors or phase text', () => {
    const result = normalizeAppTracking({ ...appTracking, error: 'private-path secret-token worker failure' })
    expect(result.error).toBe('Native app scanning could not complete safely. Review native permissions and approved roots before refreshing.')
    expect(JSON.stringify(result)).not.toContain('secret-token')
    expect(() => normalizeAppTracking({ ...appTracking, phase: 'secret-token' })).toThrow('unsupported state')
    const error = 'Native indexing or persistence failed. Existing revisions are retained; review approved roots and filesystem permissions.'
    expect(normalizeAppTracking({ ...appTracking, error, phase: 'materializing_real_file_indices' }).error).toBe(error)
  })
  it('requires frozen restore counts, conflicts and an explicit native acknowledgement policy', () => {
    expect(normalizeRestorePreview(restorePreview)).toEqual(restorePreview)
    for (const invalid of [
      { ...restorePreview, previewId: undefined },
      { ...restorePreview, files: undefined },
      { ...restorePreview, bytes: -1 },
      { ...restorePreview, conflicts: undefined },
      { ...restorePreview, conflicts: [{ reason: 'Missing path' }] },
      { ...restorePreview, requiresOverwriteAcknowledgement: undefined },
      { ...restorePreview, requiresOverwriteAcknowledgement: 'true' },
    ]) expect(() => normalizeRestorePreview(invalid)).toThrow()
    expect(() => normalizeRestorePreview({
      ...restorePreview, conflicts: Array.from({ length: 257 }, () => ({ path: 'settings.json' })),
    })).toThrow('bounded')
  })
  it('only accepts local removals for an opted-in whole-backup replace preview', () => {
    const plan: RestorePlan = { providerId: provider.id, bundleId: 'test-bundle', appId: 'test-app',
      destination: paths.destination, mode: 'replace' }
    const preview = { ...restorePreview, removalCount: 1, conflictCount: 2 }
    expect(() => normalizeRestorePreview(preview, plan)).toThrow()
    expect(() => normalizeRestorePreview(preview, { ...plan, applyDeletionState: true, fileIds: ['one'] })).toThrow()
    expect(normalizeRestorePreview(preview, { ...plan, applyDeletionState: true }).removalCount).toBe(1)
  })
  it('rejects any mismatched native restore scope echo, including the selected file IDs', () => {
    const plan: RestorePlan = {
      providerId: provider.id, bundleId: 'test-bundle', appId: 'test-app',
      destination: paths.destination, mode: 'create_new', fileIds: [files[0].id],
    }
    for (const key of ['providerId', 'bundleId', 'appId', 'destination', 'mode'] as const) {
      expect(() => normalizeRestorePreview({ ...restorePreview, [key]: 'changed-scope' }, plan)).toThrow('different restore plan')
    }
    expect(() => normalizeRestorePreview({ ...restorePreview, fileIds: [files[1].id] }, plan)).toThrow('different file selection')
  })
  it('preserves only fixed retry-storage fields through repeated activity and dashboard normalization', () => {
    const retry_storage = { format: 'retry_storage_v5', replay_policy: 'verified_remote_prefix',
      replay_local_bytes: 0, replay_remote_bytes: 512, remote_reserved_bytes: 1024 }
    const input = { ...activity, diagnostics: { retry_storage: { ...retry_storage,
      path: '/private/path', error: 'private error', provider_id: 'private identity',
      blocked_on: 'disk', quota_blocked: true, disk_limit: 1024, capture_complete: 'true' }, secret: 'private' },
      detail_json: { retry_storage: { policy: 'private', downloads: 99 } } }
    const parsed = normalizeActivity(input)
    expect(parsed.diagnostics).toEqual({ retry_storage })
    expect(normalizeActivity(parsed).diagnostics).toEqual({ retry_storage })
    expect(normalizeDashboard({ ...dashboard, activity: [input] }).activity[0].diagnostics).toEqual({ retry_storage })
    expect(JSON.stringify(parsed)).not.toContain('private')
  })
  it('bounds every retry numeric key and preserves zero and the exact integer ceiling', () => {
    for (const key of Object.keys(retryStorageCounters)) {
      for (const count of [0, Number.MAX_SAFE_INTEGER]) {
        const diagnostics = { retry_storage: { [key]: count } }
        expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toEqual(diagnostics)
      }
      for (const count of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, '3', true, null, [], {}]) {
        expect(normalizeActivity({ ...activity, diagnostics: { retry_storage: { [key]: count } } }).diagnostics).toBeUndefined()
      }
    }
  })
  it('projects periodic Unix counters and Windows nested limits without aliases or private fields', () => {
    const unix = { policy: 'verified_remote_prefix', disk_limit_bytes: 4096, cache_limit_bytes: 1024,
      replay_headroom_bytes: 1024, working_disk_limit_bytes: 3072, working_disk_reserved_bytes: 512,
      cache_pack_limit: 2, remote_limit_bytes: 8192, core_memory_limit_bytes: 2048,
      replay_worker_limit: 1, replay_queue_limit: 1, remote_reserved: 0, reserved_unwritten_bytes: 0,
      retained_disk_allocated_bytes: 512, download_bytes: 64, download_reservations: 2,
      resource_waiting: false, capture_complete: false, checkpoint_healthy: true, waiting_on: 'remote_replay' }
    const limits = { disk_bytes: 4096, memory_bytes: 2048, cache_bytes: 1024, cache_packs: 2,
      workers: 1, queued_requests: 1, max_references: 256, max_artifacts: 32, remote_bytes: 8192 }
    const windows = { format: 'retry_storage_v5', replay_policy: 'verified_remote_prefix',
      fresh_source_bytes: 100, remote_reserved_bytes: 0, limits }
    for (const retry_storage of [unix, windows]) {
      const dirty = { ...retry_storage, path: '/private/path', error: 'private error', operation_id: 'private id',
        ...('limits' in retry_storage && { limits: { ...limits, path: 'private', header: { secret: 'private' },
          disk_limit_bytes: 99, resource_waiting: true } }) }
      const parsed = normalizeActivity({ ...activity, diagnostics: { retry_storage: dirty } })
      expect(parsed.diagnostics).toEqual({ retry_storage })
      expect(normalizeActivity(parsed).diagnostics).toEqual({ retry_storage })
      expect(JSON.stringify(parsed)).not.toContain('private')
    }
    expect(normalizeActivity({ ...activity, diagnostics: { retry_storage: {
      remote_reserved: null, checkpoint_healthy: false, limits: {}, resource_waiting: null,
    } } }).diagnostics).toEqual({ retry_storage: { checkpoint_healthy: false } })
  })
  it('bounds every nested frozen limit independently and omits empty or malformed limits', () => {
    for (const key of Object.keys(retryStorageLimitCounters)) {
      for (const count of [0, Number.MAX_SAFE_INTEGER]) {
        const diagnostics = { retry_storage: { limits: { [key]: count } } }
        expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toEqual(diagnostics)
      }
      for (const count of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity, '3', true, false, null, [], {}]) {
        expect(normalizeActivity({ ...activity, diagnostics: {
          retry_storage: { limits: { [key]: count } },
        } }).diagnostics).toBeUndefined()
      }
    }
    for (const limits of [null, [], {}, true, 0, 'private', { header: { disk_bytes: 1 } }]) {
      expect(normalizeActivity({ ...activity, diagnostics: { retry_storage: { limits } } }).diagnostics).toBeUndefined()
    }
  })
  it('keeps boolean tokens distinct from integers and admits only exact scheduler stages', () => {
    for (const key of ['resource_waiting', 'capture_complete', 'checkpoint_healthy']) {
      for (const value of [false, true]) {
        const diagnostics = { retry_storage: { [key]: value } }
        expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toEqual(diagnostics)
      }
      for (const value of [0, 1, -1, 1.5, 'true', 'false', null, [], {}]) {
        expect(normalizeActivity({ ...activity, diagnostics: { retry_storage: { [key]: value } } }).diagnostics).toBeUndefined()
      }
    }
    for (const waiting_on of Object.keys(retryWaitingStages)) {
      const diagnostics = { retry_storage: { waiting_on } }
      expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toEqual(diagnostics)
    }
    for (const waiting_on of [true, false, 0, 1, null, [], {}, 'disk_full', 'network_starved',
      'provider_revoked', 'retained_disk/private', ' upload_capacity', 'UPLOAD_CAPACITY', '__proto__', 'constructor']) {
      expect(normalizeActivity({ ...activity, diagnostics: { retry_storage: { waiting_on } } }).diagnostics).toBeUndefined()
    }
  })
  it('accepts only exact retry policy/format literals and never promotes private engine documents', () => {
    for (const key of ['policy', 'replay_policy']) {
      const diagnostics = { retry_storage: { [key]: 'verified_remote_prefix' } }
      expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toEqual(diagnostics)
    }
    for (const format of ['quicksave-unix-capture-v4', 'retry_storage_v4', 'retry_storage_v5']) {
      const diagnostics = { retry_storage: { format } }
      expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toEqual(diagnostics)
    }
    for (const invalid of [null, true, 0, [], {}, 'legacy_fixed_v1', 'retry_storage_v6',
      'verified_remote_prefix/private', ' verified_remote_prefix', 'VERIFIED_REMOTE_PREFIX']) {
      expect(normalizeActivity({ ...activity, diagnostics: { retry_storage: {
        policy: invalid, replay_policy: invalid, format: invalid,
      } } }).diagnostics).toBeUndefined()
    }
    for (const diagnostics of [{ retry_storage: [] }, { retry_storage: {} },
      { detail_json: { retry_storage: { replay_remote_bytes: 3 } } },
      { retry_storage: { detail_json: { replay_remote_bytes: 3 }, waiting_on: 'private' } }]) {
      expect(normalizeActivity({ ...activity, diagnostics }).diagnostics).toBeUndefined()
    }
    expect(normalizeActivity({ ...activity, detail_json: { retry_storage: {
      policy: 'verified_remote_prefix', replay_remote_bytes: 3,
    } } }).diagnostics).toBeUndefined()
  })
  it('allowlists completion-only activity only for a completed retryable backup', () => {
    const completed = { ...activity, kind: 'upload', state: 'completed', canRetry: true, completionOnly: true }
    for (const kind of ['upload', 'autosave']) {
      const row = { ...completed, kind }
      const normalized = normalizeActivity(row)
      expect(normalized.completionOnly).toBe(true)
      expect(normalizeActivity(normalized)).toEqual(normalized)
      expect(normalizeDashboard({ ...dashboard, activity: [row] }).activity[0].completionOnly).toBe(true)
    }
    for (const patch of [
      { kind: 'download' }, { kind: 'delete' }, { kind: 'connect' },
      { state: 'running' }, { state: 'failed' }, { state: 'cancelled' }, { state: 'interrupted' },
      { canRetry: false }, { canRetry: 'true' },
      ...[false, 'true', 1, null, {}, undefined].map((completionOnly) => ({ completionOnly })),
      { completionOnly: undefined, phase: 'reconciling', completedBytes: 4096, totalBytes: 4096,
        diagnostics: { completionOnly: true } },
    ]) expect(normalizeActivity({ ...completed, ...patch }).completionOnly).toBeUndefined()
  })
  it('does not infer recovery or retry capability from operation kind, failure, or truthy text', () => {
    expect(normalizeActivity({ ...activity, kind: 'download', state: 'interrupted' }).canRecover).toBe(false)
    expect(normalizeActivity({ ...activity, canRecover: 'true', canRetry: 'true' }).canRecover).toBe(false)
    expect(normalizeActivity({ ...activity, canRecover: true }).canRecover).toBe(true)
  })
})

describe('frozen batch and catalog boundaries', () => {
  it('uses bounded on-demand history/pending pages and exact batch-status scope', async () => {
    await api.history(provider.id, 'app-test', 'native-history-cursor')
    await api.pendingDeletions(provider.id, 'native-pending-cursor')
    await api.batchStatus(batchPreview.planSetId, batchStatus.operationId)
    expect(calls.map((call) => call.args)).toEqual([
      { query: 'history', params: { providerId: provider.id, appId: 'app-test', cursor: 'native-history-cursor', limit: 100 } },
      { query: 'pending_deletions', params: { providerId: provider.id, cursor: 'native-pending-cursor', limit: 100 } },
      { query: 'batch_status', params: { planSetId: batchPreview.planSetId } },
    ])
  })
  it('requires a frozen plan ID for final batch execution, never a wildcard, replacement selection or JS authority flag', async () => {
    for (const input of [
      { planSetId: '*' }, { softwareIds: ['native-app'] }, { planSetId: 'native-plan', providerId: provider.id },
      { planSetId: 'native-plan', softwareIds: ['native-app'] }, { planSetId: 'native-plan', approved: true },
    ]) await expect(api.action('upload_all', input as unknown as ActionParams['upload_all'])).rejects.toThrow()
    expect(invoke).not.toHaveBeenCalled()
    await api.action('upload_all', { planSetId: batchPreview.planSetId })
    expect(calls[0].args).toEqual({ action: 'upload_all', params: { planSetId: batchPreview.planSetId } })
    expect(calls[1].args).toEqual({ ticketId: 'test-ticket' })
  })
  it('bounds selected apps without silently treating an empty or oversized selection as all apps', async () => {
    for (const softwareIds of [[], ['duplicate', 'duplicate'], ['*'], ['_all'],
      Array.from({ length: 513 }, (_, index) => `app-${index}`)]) {
      await expect(api.action('preview_upload_all', { providerId: provider.id, softwareIds })).rejects.toThrow('512')
    }
    expect(invoke).not.toHaveBeenCalled()
  })
  it('preserves native unknown batch file totals and rejects a preview for a different provider or selected-app count', () => {
    const result = normalizeUploadBatchPreview(batchPreview, { providerId: provider.id })
    expect(result.fileCount).toBeUndefined()
    expect(result.logicalBytes).toBeUndefined()
    expect(result.sampleNames).toEqual(batchPreview.sampleNames)
    expect(() => normalizeUploadBatchPreview(batchPreview, { providerId: 'other-provider' })).toThrow()
    expect(() => normalizeUploadBatchPreview(batchPreview, { providerId: provider.id, softwareIds: ['one', 'two'] })).toThrow()
    expect(() => normalizeUploadBatchPreview({ ...batchPreview, softwareCount: 0 }, { providerId: provider.id })).toThrow()
  })
  it('accepts real finalizing/unknown batch state without inventing percentages, totals or cancellation capability', () => {
    const status = normalizeBatchStatus({ ...batchStatus, state: 'unknown', canCancel: 'true' }, batchStatus.operationId)
    expect(status.state).toBe('unknown')
    expect(status.canCancel).toBe(false)
    expect(status.progress[0].total).toBeUndefined()
    expect(() => normalizeBatchStatus(batchStatus, 'different-operation')).toThrow('identifier')
    expect(() => normalizeBatchStatus({ ...batchStatus, childCount: 5000 }, batchStatus.operationId)).toThrow('bounded')
    expect(() => normalizeBatchStatus({ ...batchStatus, completed: 2 }, batchStatus.operationId)).toThrow('counts')
  })
  it('keeps legacy catalog counts, coverage and freshness unknown, and accepts the actual 8192-byte cursor bound', () => {
    const parsed = normalizeBundles({ bundles: [{
      id: 'actual-bundle', appId: 'actual-app', providerId: provider.id, name: 'Actual backup',
      mode: 'complete_application',
    }], nextCursor: 'a'.repeat(8192) })
    expect(parsed.items[0].completeness).toBeUndefined()
    expect(parsed.items[0].completeApplication).toBeUndefined()
    expect(parsed.items[0].fileCount).toBeUndefined()
    expect(parsed.freshness).toBeUndefined()
    expect(parsed.nextCursor).toHaveLength(8192)
    expect(() => normalizeBundles({ bundles: [], nextCursor: 'a'.repeat(8193) })).toThrow('cursor')
  })
  it('refuses to display a catalog page as execution authority or accept another app/provider history', () => {
    const row = { id: 'real-bundle', appId: 'real-app', providerId: provider.id, name: 'Real backup' }
    expect(() => normalizeBundles({ bundles: [row], authoritativeForExecution: true })).toThrow('authorize')
    expect(() => normalizeBundles({ bundles: [row] }, 'other-provider')).toThrow('different')
    expect(() => normalizeBundles({ bundles: [row] }, provider.id, 'other-app')).toThrow('different')
  })
  it('does not invent pending deletion dependencies from names, ordering or requested counts', () => {
    const page = normalizePendingDeletions({ pendingDeletions: [{
      planId: 'native-pending-plan', names: ['Retained backup'], detailsAvailable: false,
      requiresNativePlanLoad: true, dependenciesKnown: false, nameCount: 4,
    }] })
    expect(page.items[0].dependentCount).toBeUndefined()
    expect(page.items[0].affectedCount).toBeUndefined()
    expect(() => normalizePendingDeletions({ pendingDeletions: [{ ...page.items[0], dependenciesKnown: true }] })).toThrow('count')
    expect(() => normalizePendingDeletions({ pendingDeletions: [page.items[0], page.items[0]] })).toThrow('duplicate')
  })
})

describe('existing provider reauthorization and recovery export privacy', () => {
  it('uses native tickets for OAuth reauthorization without replacing client configuration or providing tokens', async () => {
    await api.action('reauthorize_provider', { providerId: provider.id })
    expect(calls).toEqual([
      { command: 'workspace_prepare', args: { action: 'reauthorize_provider', params: { providerId: provider.id } } },
      { command: 'workspace_execute', args: { ticketId: 'test-ticket' } },
    ])
  })
  it('refuses routing/client/root mutation fields before IPC for an existing provider', async () => {
    for (const extra of [{ kind: 'other-kind' }, { clientId: 'other-client' }, { bucket: 'other-bucket' },
      { prefix: 'other-folder' }, { root: '/isolated-test/other-root' }]) {
      await expect(api.action('reauthorize_provider', {
        providerId: provider.id, ...extra,
      } as unknown as ActionParams['reauthorize_provider'])).rejects.toThrow('cannot change')
    }
    expect(invoke).not.toHaveBeenCalled()
  })
  it('clears credentials after capture and suppresses secret-bearing native reauthorization errors', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('backend echoed synthetic-new-secret'))
    await expect(api.action('reauthorize_provider', {
      providerId: provider.id, credentials: { type: 's3', value: { secret_access_key: 'synthetic-new-secret' } },
    })).rejects.not.toThrow('synthetic-new-secret')
    expect(calls.filter((call) => call.command === 'workspace_execute')).toHaveLength(0)
  })
  it('exports only an exact provider/destination plan with native confirmation, never JS overwrite or key bytes', async () => {
    await api.action('export_recovery_key', { providerId: provider.id, destination: '/isolated-test/external/recovery.key' })
    expect(calls[0].args).toEqual({ action: 'export_recovery_key', params: {
      providerId: provider.id, destination: '/isolated-test/external/recovery.key',
    } })
    expect(calls[1].args).toEqual({ ticketId: 'test-ticket' })
    await expect(api.action('export_recovery_key', {
      providerId: provider.id, destination: '/isolated-test/external/recovery.key', overwrite: true,
    } as unknown as ActionParams['export_recovery_key'])).rejects.toThrow('only')
    expect(calls).toHaveLength(2)
  })
})

describe('native file pickers', () => {
  it('uses a native Save dialog for a new external recovery-key file, never reading key bytes', async () => {
    vi.mocked(save).mockResolvedValueOnce('/isolated-test/external/fixture-recovery.key')
    expect(await chooseRecoveryDestination()).toBe('/isolated-test/external/fixture-recovery.key')
    expect(save).toHaveBeenCalledWith({
      title: 'Export recovery key to a new external private file', defaultPath: 'QuickSave-recovery.key',
      filters: [{ name: 'Recovery key', extensions: ['key'] }],
    })
    expect(invoke).not.toHaveBeenCalled()
  })
  it('does not accept a relative recovery-key destination or synthesize a path after Save cancellation', async () => {
    vi.mocked(save).mockResolvedValueOnce(null).mockResolvedValueOnce('relative/recovery.key')
    expect(await chooseRecoveryDestination()).toBeNull()
    await expect(chooseRecoveryDestination()).rejects.toThrow('absolute')
    expect(invoke).not.toHaveBeenCalled()
  })
  it('bounds manual selections and uses the directory/file picker modes', async () => {
    vi.mocked(open).mockResolvedValueOnce(paths.root).mockResolvedValueOnce([paths.file])
    expect(await chooseFolder('Test folder')).toBe(paths.root)
    expect(await chooseFiles()).toEqual([paths.file])
    expect(open).toHaveBeenNthCalledWith(1, { title: 'Test folder', directory: true, multiple: false })
    expect(open).toHaveBeenNthCalledWith(2, { title: 'Add files to QuickSave', directory: false, multiple: true })
    vi.mocked(open).mockResolvedValueOnce(null)
    expect(await chooseFolder()).toBeNull()
    expect(open).toHaveBeenNthCalledWith(3, { directory: true, multiple: false })
    vi.mocked(open).mockResolvedValueOnce(Array.from({ length: 513 }, () => paths.file))
    await expect(chooseFiles()).rejects.toThrow('512')
  })
})
