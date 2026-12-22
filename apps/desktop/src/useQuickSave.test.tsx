import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { POLL_INTERVAL_MS, useQuickSave } from './useQuickSave'
import { providerSelectable, record } from './api'
import { activity, appTracking, dashboard, provider, respond } from './test/fixtures'

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(), isTauri: vi.fn(() => true) }))
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn(), save: vi.fn() }))

beforeEach(() => {
  vi.useFakeTimers()
  vi.mocked(isTauri).mockReturnValue(true)
  vi.mocked(invoke).mockImplementation(async (command, args) => respond(command, args as Record<string, unknown>))
})
afterEach(() => { cleanup(); vi.useRealTimers() })
async function ready() {
  const hook = renderHook(useQuickSave)
  await act(async () => { await Promise.resolve() })
  return hook
}
async function tick() { await act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL_MS) }) }

it('offers saved connections for native verification on use without probing on startup', async () => {
  const oauth = { ...provider, kind: 'google_drive', status: 'connecting' }
  vi.mocked(invoke).mockImplementation(async (command, args) =>
    record(args)?.query === 'dashboard' ? {
      ...dashboard, providers: [
        { ...oauth, verifyOnUse: true },
        { ...oauth, id: 'new-provider' },
        { ...oauth, id: 'failed-provider', status: 'error', verifyOnUse: true },
      ],
    } : respond(command, args as Record<string, unknown>))
  const { result } = await ready()
  expect(result.current.ready).toBe(true)
  expect(result.current.dashboard?.providers[0].status).toBe('connecting')
  expect(result.current.dashboard?.providers.filter(providerSelectable).map((item) => item.id)).toEqual([provider.id])
  await tick(); await tick()
  expect(vi.mocked(invoke).mock.calls.map(([, args]) => record(args)?.query)).toEqual(['dashboard', 'app_tracking', 'activity'])
})

it('does not reread an idle dashboard in a loop for pending index rows', async () => {
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    if (record(args)?.query === 'dashboard') return { ...dashboard, software: [
      { ...dashboard.software[0], startupReadOnly: true },
    ] }
    if (record(args)?.query === 'app_tracking') return { ...appTracking, state: 'ready' }
    return respond(command, args as Record<string, unknown>)
  })
  const { result } = await ready()
  expect(result.current.trackedSoftware[0].startupReadOnly).toBe(true)
  await act(async () => { await vi.advanceTimersByTimeAsync(60_000) })
  const reads = () => vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'dashboard').length
  expect(reads()).toBe(1)
  await act(async () => { await result.current.refresh() })
  expect(reads()).toBe(2)
})

describe('activity polling', () => {
  it('refreshes completed inventory revisions even when the scan finished between observations', async () => {
    let revision = 1
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') return {
        ...appTracking, scanning: false, state: 'ready', softwareRevision: revision,
      }
      if (record(args)?.query === 'dashboard') return {
        ...dashboard, software: revision === 1 ? dashboard.software : [
          ...dashboard.software,
          { id: 'retained-index', name: 'Previously indexed app', status: 'checking',
            tracked: false, verificationPending: true, previouslyIndexed: true },
        ],
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    expect(result.current.trackedSoftware.some((app) => app.id === 'retained-index')).toBe(false)
    revision = 2
    await act(async () => { await result.current.refreshTracking() })
    expect(result.current.trackedSoftware.find((app) => app.id === 'retained-index')?.verificationPending).toBe(true)
    const reads = () => vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'dashboard').length
    const settledReads = reads()
    await act(async () => { await result.current.refreshTracking() })
    expect(reads()).toBe(settledReads)
  })

  it('does not queue tracking or activity reads while startup waits for Keychain consent', async () => {
    let finish!: (value: unknown) => void
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'dashboard') return new Promise((resolve) => { finish = resolve })
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await act(async () => { await vi.advanceTimersByTimeAsync(30 * POLL_INTERVAL_MS) })
    expect(result.current.loading).toBe(true)
    expect(vi.mocked(invoke).mock.calls.map(([, args]) => record(args)?.query)).toEqual(['dashboard'])
    expect(result.current.pollIssue).toBeNull()
    await act(async () => { finish(dashboard) })
    expect(result.current.loading).toBe(false)
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'app_tracking')).toHaveLength(1)
    await tick()
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'activity')).toHaveLength(1)
  })

  it('keeps background reads paused when startup authorization fails', async () => {
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'dashboard') throw new Error('Native vault access denied')
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await act(async () => { await vi.advanceTimersByTimeAsync(30 * POLL_INTERVAL_MS) })
    expect(result.current.error).toBeTruthy()
    expect(vi.mocked(invoke).mock.calls.map(([, args]) => record(args)?.query)).toEqual(['dashboard'])
    expect(result.current.pollIssue).toBeNull()
  })

  it('polls every two seconds and never overlaps a slow request', async () => {
    let finish!: (value: unknown) => void
    let count = 0
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'activity') {
        count += 1
        return new Promise((resolve) => { finish = resolve })
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await tick()
    await act(async () => { await vi.advanceTimersByTimeAsync(10 * POLL_INTERVAL_MS) })
    expect(count).toBe(1)
    await act(async () => { finish({ activity: [activity] }) })
    expect(result.current.activity[0].state).toBe('running')
    await tick()
    expect(count).toBe(2)
  })
  it('pauses after three errors without inventing cancelled or completed state', async () => {
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'activity') throw new Error('offline-test')
      if (record(args)?.query === 'dashboard') return { ...dashboard, activity: [activity] }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await tick(); await tick(); await tick()
    expect(result.current.pollIssue).toContain('three checks')
    expect(result.current.activity[0].state).toBe('running')
    expect(vi.getTimerCount()).toBe(0)
    act(() => result.current.resumePolling())
    await tick()
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'activity')).toHaveLength(4)
  })
  it('observes completion after more than 600 activity checks without manual resumption', async () => {
    let state = 'running'
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      const items = [{ ...activity, state }]
      if (record(args)?.query === 'activity') return { activity: items }
      if (record(args)?.query === 'dashboard') return { ...dashboard, activity: items }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await act(async () => { await vi.advanceTimersByTimeAsync(601 * POLL_INTERVAL_MS) })
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'activity')).toHaveLength(601)
    expect(result.current.pollIssue).toBeNull()
    state = 'completed'
    await tick()
    expect(result.current.activity[0].state).toBe('completed')
    await tick()
    expect(vi.getTimerCount()).toBe(0)
  })
  it('stops activity checks while the workspace is idle', async () => {
    const { result } = await ready()
    await act(async () => { await vi.advanceTimersByTimeAsync(30 * 60_000) })
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'activity')).toHaveLength(1)
    expect(result.current.pollIssue).toBeNull()
    expect(vi.getTimerCount()).toBe(0)
    expect(vi.mocked(invoke).mock.calls.some(([command]) => command === 'workspace_execute')).toBe(false)
  })
  it('resumes status checks after an accepted user action in an idle workspace', async () => {
    const { result } = await ready()
    await tick()
    expect(vi.getTimerCount()).toBe(0)
    await act(async () => { await result.current.run('refresh_app_tracking', {}) })
    await tick()
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'activity')).toHaveLength(2)
    expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === 'workspace_execute')).toHaveLength(1)
    expect(result.current.pollIssue).toBeNull()
    expect(vi.getTimerCount()).toBe(0)
  })
  it('shares an in-flight activity request when a user resumes checks', async () => {
    let finish!: (value: unknown) => void
    let count = 0
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'activity') {
        count += 1
        if (count === 1) return new Promise((resolve) => { finish = resolve })
        return { activity: [activity] }
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await tick()
    act(() => result.current.resumePolling())
    await tick(); await tick()
    expect(count).toBe(1)
    await act(async () => { finish({ activity: [activity] }) })
    expect(result.current.activity[0].state).toBe('running')
    await tick()
    expect(count).toBe(2)
    expect(vi.mocked(invoke).mock.calls.some(([command]) => command === 'workspace_execute')).toBe(false)
  })
  it('retains missing unfinished work instead of treating absence as completion', async () => {
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      record(args)?.query === 'dashboard' ? { ...dashboard, activity: [activity] }
        : respond(command, args as Record<string, unknown>))
    const { result } = await ready()
    await tick(); await tick()
    expect(result.current.activity).toHaveLength(1)
    expect(result.current.activity[0]).toMatchObject(activity)
    expect(result.current.pollIssue).toContain('last known state')
    expect(vi.getTimerCount()).toBe(0)
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'activity')).toHaveLength(1)
  })
  it('keeps unfinished known work when a full native page would otherwise evict it', async () => {
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      record(args)?.query === 'dashboard' ? { ...dashboard, activity: [activity] }
        : record(args)?.query === 'activity' ? {
          activity: Array.from({ length: 128 }, (_, index) => ({ ...activity, id: `later-operation-${index}` })),
        } : respond(command, args as Record<string, unknown>))
    const { result } = await ready()
    await tick(); await tick()
    expect(result.current.activity).toHaveLength(128)
    expect(result.current.activity[0]).toMatchObject(activity)
    expect(result.current.pollIssue).toContain('128 rows')
    expect(vi.getTimerCount()).toBe(0)
  })
  it('refreshes software state only after native completion', async () => {
    let completed = false
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'activity') return { activity: [{ ...activity, state: completed ? 'completed' : 'running' }] }
      if (record(args)?.query === 'dashboard') return { ...dashboard, software: [
        { ...dashboard.software[0], status: completed ? 'saved' : 'needs_backup' },
      ] }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await tick()
    expect(result.current.dashboard?.software[0].status).toBe('needs_backup')
    completed = true
    await tick()
    expect(result.current.dashboard?.software[0].status).toBe('saved')
  })
  it('cancels future timers and ignores an activity response after unmount', async () => {
    let finish!: (value: unknown) => void
    vi.mocked(invoke).mockImplementation(async (command, args) => record(args)?.query === 'activity'
      ? new Promise((resolve) => { finish = resolve }) : respond(command, args as Record<string, unknown>))
    const { unmount } = await ready()
    await tick()
    unmount()
    await act(async () => { finish({ activity: [activity] }) })
    expect(vi.getTimerCount()).toBe(0)
  })
})

describe('native state remains authoritative', () => {
  it('treats local restore recovery as a rollback report, never a completed replacement download operation', async () => {
    const interrupted = { ...activity, id: 'original-interrupted-restore', kind: 'download', state: 'interrupted', canRecover: true }
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === 'workspace_execute') return { recovery: { retained: 1, recovered: true } }
      if (record(args)?.query === 'dashboard') return { ...dashboard, activity: [interrupted] }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await act(async () => { await result.current.run('recover_restore', { operationId: interrupted.id }) })
    expect(result.current.activity[0].id).toBe(interrupted.id)
    expect(result.current.activity[0].state).toBe('interrupted')
    expect(vi.mocked(invoke).mock.calls.some(([, args]) => record(args)?.query === 'operation')).toBe(false)
  })
  it('reattaches native-reported batch identities after startup without rebuilding a plan or polling large catalogs', async () => {
    const group = { ...activity, id: 'native-batch-operation', planSetId: 'native-batch-plan' }
    vi.mocked(invoke).mockImplementation(async (command, args) =>
      record(args)?.query === 'dashboard' ? { ...dashboard, activity: [group] }
        : respond(command, args as Record<string, unknown>))
    const { result } = await ready()
    expect(result.current.batches).toEqual([{ operationId: group.id, planSetId: group.planSetId, providerId: provider.id }])
    await tick(); await tick()
    expect(vi.mocked(invoke).mock.calls.some(([command]) => command === 'workspace_prepare')).toBe(false)
    expect(vi.mocked(invoke).mock.calls.some(([, args]) =>
      ['bundles', 'history', 'catalog_apps', 'pending_deletions', 'software_files'].includes(String(record(args)?.query)))).toBe(false)
  })
  it('does not optimistically enable autosave when consent or network fails', async () => {
    const { result } = await ready()
    vi.mocked(invoke).mockRejectedValueOnce(new Error('native grant denied'))
    await act(async () => { await result.current.run('set_autosave', {
      softwareId: 'software-test', providerId: provider.id, enabled: true,
    }) })
    expect(result.current.dashboard?.software[0].autosave).toBe(false)
    expect(result.current.notice).toContain('denied')
  })
  it('serializes preparations and never repeats an execution after a failure', async () => {
    let finish!: (value: unknown) => void
    const { result } = await ready()
    vi.mocked(invoke).mockImplementation(async (command, args) => command === 'workspace_prepare'
      ? new Promise((resolve) => { finish = resolve }) : respond(command, args as Record<string, unknown>))
    let first!: Promise<unknown>
    act(() => { first = result.current.run('upload', { softwareId: 'software-test', providerId: provider.id }) })
    await act(async () => { await result.current.run('upload', { softwareId: 'software-test', providerId: provider.id }) })
    expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === 'workspace_prepare')).toHaveLength(1)
    await act(async () => { finish({ ticketId: 'test-ticket' }); await first })
    expect(result.current.busy).toBeNull()
  })
  it('fails closed when workspace metadata cannot be read', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('workspace unavailable'))
    const { result } = await ready()
    expect(result.current.ready).toBe(false)
    await act(async () => { await result.current.run('upload', { softwareId: 'test', providerId: provider.id }) })
    expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === 'workspace_prepare')).toHaveLength(0)
  })
  it('releases accepted actions before dashboard refresh and keeps controls usable if it fails', async () => {
    let failRefresh!: (error: Error) => void
    let reads = 0
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'dashboard') {
        if (++reads === 1) return dashboard
        return new Promise((_, reject) => { failRefresh = reject })
      }
      if (command === 'workspace_execute') return { operationId: activity.id }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await act(async () => { await result.current.run('upload', { softwareId: 'software-test', providerId: provider.id }) })
    expect(reads).toBe(2)
    expect(result.current.busy).toBeNull()
    expect(result.current.activity[0].id).toBe(activity.id)
    await act(async () => { failRefresh(new Error('dashboard unavailable')) })
    expect(result.current.error).toContain('dashboard unavailable')
    expect(result.current.ready).toBe(true)
    await act(async () => { await result.current.run('cancel', { operationId: activity.id }) })
    expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === 'workspace_execute')).toHaveLength(2)
  })
  it('abandons pending consent on unmount without executing a late ticket or cancelling running work', async () => {
    const { result, unmount } = await ready()
    let finish!: (value: unknown) => void
    vi.mocked(invoke).mockImplementationOnce(() => new Promise((resolve) => { finish = resolve }))
    let request!: Promise<unknown>
    act(() => { request = result.current.run('upload', { softwareId: 'software-test', providerId: provider.id }) })
    unmount()
    await act(async () => { finish({ ticketId: 'late-ticket' }); await request })
    expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === 'workspace_execute')).toHaveLength(0)
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.action === 'cancel')).toHaveLength(0)
  })
})

describe('finite native app-tracking checks', () => {
  it('publishes accepted scan status and releases busy without awaiting the terminal dashboard refresh', async () => {
    let scanStarted = false
    let scanning = true
    let dashboardRequests = 0
    let finishDashboard!: (value: unknown) => void
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (command === 'workspace_execute') {
        scanStarted = true
        return { appTracking: { ...appTracking, scanning: true, state: 'scanning', completedApps: 0, totalApps: 0,
          phase: 'discovering_verified_roots' } }
      }
      if (record(args)?.query === 'dashboard') {
        dashboardRequests += 1
        if (dashboardRequests > 1) return new Promise((resolve) => { finishDashboard = resolve })
        return dashboard
      }
      if (record(args)?.query === 'app_tracking') return scanStarted
        ? { ...appTracking, scanning, state: scanning ? 'scanning' : 'ready', completedApps: scanning ? 0 : 1,
          phase: scanning ? 'discovering_verified_roots' : 'indexed' }
        : appTracking
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await act(async () => { await result.current.run('refresh_app_tracking', {}) })
    expect(result.current.busy).toBeNull()
    expect(result.current.tracking).toMatchObject({ scanning: true, phase: 'discovering_verified_roots' })
    expect(dashboardRequests).toBe(1)

    await tick()
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'app_tracking')).toHaveLength(2)
    expect(dashboardRequests).toBe(1)

    scanning = false
    await tick()
    expect(result.current.tracking).toMatchObject({ scanning: false, state: 'ready', phase: 'indexed' })
    expect(result.current.busy).toBeNull()
    expect(dashboardRequests).toBe(2)
    await act(async () => { finishDashboard(dashboard) })
  })

  it('uses changed indexed counts as a fallback without inventing inventory rows', async () => {
    let checked = 0
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') return {
        ...appTracking, scanning: true, completedApps: checked, totalApps: 78,
        indexedApplications: Math.min(checked, 3), currentApp: 'Synthetic app',
      }
      if (record(args)?.query === 'dashboard') return { ...dashboard, software: [] }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    expect(result.current.dashboard?.software).toEqual([])
    checked = 5
    await tick()
    expect(result.current.tracking?.completedApps).toBe(5)
    expect(result.current.tracking?.indexedApplications).toBe(3)
    expect(result.current.tracking?.currentApp).toBe('Synthetic app')
    expect(result.current.dashboard?.software).toEqual([])
    checked = 6
    await tick()
    expect(result.current.tracking?.completedApps).toBe(6)
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'dashboard')).toHaveLength(2)
    expect(vi.mocked(invoke).mock.calls.some(([command]) => command === 'workspace_execute')).toBe(false)
    expect(vi.mocked(invoke).mock.calls.some(([, args]) => ['software', 'software_files'].includes(String(record(args)?.query)))).toBe(false)
  })
  it('loads a newly verified row on revision change while the next app is still checking', async () => {
    let softwareRevision = 0
    const [app] = dashboard.software
    const pending = { ...app, id: 'app-two', name: 'Second app', verificationPending: true }
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') return {
        ...appTracking, scanning: true, completedApps: 1, totalApps: 2,
        indexedApplications: 1, softwareRevision, phase: 'verifying_saved_indices',
      }
      if (record(args)?.query === 'dashboard') return { ...dashboard, software: [
        softwareRevision ? { ...app, startupReadOnly: true } : { ...app, verificationPending: true }, pending,
      ] }
      return respond(command, args as Record<string, unknown>)
    })
    const countReads = () => vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'dashboard').length
    const { result } = await ready()
    expect(result.current.trackedSoftware[0]).toMatchObject({ verificationPending: true })
    await tick()
    expect(countReads()).toBe(1)

    softwareRevision = 1
    await tick()
    expect(result.current.tracking).toMatchObject({ scanning: true, completedApps: 1, totalApps: 2 })
    expect(result.current.trackedSoftware[0]).toMatchObject({ startupReadOnly: true, status: 'needs_backup' })
    expect(result.current.trackedSoftware[1]).toMatchObject({ verificationPending: true, status: 'checking' })
    await tick(); await tick()
    expect(countReads()).toBe(2)
  })
  it('refreshes once when the source DB acknowledgement changes without an inventory count change', async () => {
    let manualUploadRevision = 0
    const [app] = dashboard.software
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') return {
        ...appTracking, scanning: true, completedApps: 1, totalApps: 2, indexedApplications: 1,
        softwareRevision: 0, manualUploadRevision,
      }
      if (record(args)?.query === 'dashboard') return { ...dashboard, software: [
        { ...app, manualUploadReady: manualUploadRevision === 1 },
      ] }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    const reads = () => vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'dashboard').length
    expect(reads()).toBe(1)
    expect(result.current.trackedSoftware[0].manualUploadReady).toBeUndefined()
    manualUploadRevision = 1
    await tick()
    expect(result.current.trackedSoftware[0].manualUploadReady).toBe(true)
    await tick()
    expect(reads()).toBe(2)
    manualUploadRevision = 2
    await tick()
    expect(result.current.trackedSoftware[0].manualUploadReady).toBeUndefined()
    expect(reads()).toBe(3)
    expect(vi.mocked(invoke).mock.calls.every(([command]) => command === 'workspace_query')).toBe(true)
  })
  it('keeps an acknowledged app ready while another app registers, then applies an actual revocation', async () => {
    let revision = 1
    let finishDashboard!: (value: unknown) => void
    const [first] = dashboard.software
    const second = { ...first, id: 'app-two', name: 'Second app' }
    const rows = (firstReady: boolean, secondReady: boolean) => ({ ...dashboard, software: [
      { ...first, manualUploadReady: firstReady }, { ...second, manualUploadReady: secondReady },
    ] })
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') return {
        ...appTracking, scanning: true, completedApps: 1, totalApps: 3, manualUploadRevision: revision,
      }
      if (record(args)?.query === 'dashboard') {
        if (revision === 1) return rows(true, false)
        return new Promise((resolve) => { finishDashboard = resolve })
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    const readiness = () => result.current.trackedSoftware.map((app) => app.manualUploadReady === true)
    expect(readiness()).toEqual([true, false])

    revision = 2
    await tick()
    expect(result.current.tracking?.manualUploadRevision).toBe(2)
    expect(readiness()).toEqual([true, false])
    await act(async () => finishDashboard(rows(true, true)))
    expect(readiness()).toEqual([true, true])

    revision = 3
    await tick()
    expect(readiness()).toEqual([true, true])
    await act(async () => finishDashboard(rows(false, true)))
    expect(readiness()).toEqual([false, true])
  })
  it('keeps tracking responsive during a slow dashboard read and coalesces progress into a fresh terminal read', async () => {
    let softwareRevision = 0
    let scanning = true
    let reads = 0
    let finishProgress!: (value: unknown) => void
    let finishTerminal!: (value: unknown) => void
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') return {
        ...appTracking, scanning, completedApps: scanning ? 1 : 2, totalApps: 2, softwareRevision,
      }
      if (record(args)?.query === 'dashboard') {
        reads += 1
        if (reads === 1) return { ...dashboard, software: [] }
        if (reads === 2) return new Promise((resolve) => { finishProgress = resolve })
        return new Promise((resolve) => { finishTerminal = resolve })
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    softwareRevision = 1
    await tick()
    const shared = result.current.refresh()
    softwareRevision = 2
    await tick()
    softwareRevision = 3
    await tick()
    expect(result.current.tracking?.softwareRevision).toBe(3)
    expect(reads).toBe(2)

    scanning = false
    await tick()
    expect(result.current.tracking?.scanning).toBe(false)
    expect(reads).toBe(2)
    await act(async () => finishProgress({ ...dashboard, software: [
      { ...dashboard.software[0], startupReadOnly: true },
    ] }))
    expect(result.current.dashboard?.software).toEqual([])
    expect(reads).toBe(3)
    await act(async () => { finishTerminal(dashboard); await shared })
    expect(result.current.dashboard?.software).toEqual(dashboard.software)
    await tick()
    expect(reads).toBe(3)
  })
  it('does not poll an idle scan or manufacture clock-based app progress', async () => {
    const { result } = await ready()
    await tick(); await tick()
    expect(result.current.tracking).toEqual(appTracking)
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'app_tracking')).toHaveLength(1)
  })
  it('serializes slow tracking checks and shares an in-flight request with manual status refresh', async () => {
    let finish!: (value: unknown) => void
    let requests = 0
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') {
        requests += 1
        if (requests === 1) return { ...appTracking, scanning: true, completedApps: 0, totalApps: 2 }
        return new Promise((resolve) => { finish = resolve })
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await tick()
    act(() => { void result.current.refreshTracking() })
    await act(async () => { await vi.advanceTimersByTimeAsync(10 * POLL_INTERVAL_MS) })
    expect(requests).toBe(2)
    expect(result.current.tracking?.completedApps).toBe(0)
    await act(async () => { finish({ ...appTracking, scanning: true, completedApps: 1, totalApps: 2 }) })
    expect(result.current.tracking?.completedApps).toBe(1)
    await tick()
    expect(requests).toBe(3)
  })
  it('refreshes actual local inventory and stops scan polling only when native scanning finishes', async () => {
    let scanning = true
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') return {
        ...appTracking, scanning, completedApps: scanning ? 0 : 1,
      }
      if (record(args)?.query === 'dashboard') return { ...dashboard, software: scanning ? [] : dashboard.software }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    expect(result.current.dashboard?.software).toEqual([])
    await tick()
    expect(result.current.tracking?.completedApps).toBe(0)
    scanning = false
    await tick()
    expect(result.current.tracking?.scanning).toBe(false)
    expect(result.current.dashboard?.software).toEqual(dashboard.software)
    const requests = vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'app_tracking').length
    await tick(); await tick()
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) => record(args)?.query === 'app_tracking')).toHaveLength(requests)
  })
  it('pauses scan checks after three failures without calling an unfinished scan complete', async () => {
    let requests = 0
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') {
        requests += 1
        if (requests === 1) return { ...appTracking, scanning: true, completedApps: 0 }
        throw new Error('isolated scan status unavailable')
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    await tick(); await tick(); await tick()
    expect(result.current.trackingPollIssue).toContain('three checks')
    expect(result.current.tracking?.scanning).toBe(true)
    expect(result.current.tracking?.completedApps).toBe(0)
    await tick(); await tick()
    expect(requests).toBe(4)
    act(() => result.current.resumeTrackingPolling())
    await act(async () => { await Promise.resolve() })
    expect(requests).toBe(5)
  })
  it('keeps long native scans observable beyond the old twenty-minute request budget', async () => {
    vi.mocked(invoke).mockImplementation(async (command, args) => record(args)?.query === 'app_tracking'
      ? { ...appTracking, scanning: true, completedApps: 0 }
      : respond(command, args as Record<string, unknown>))
    const { result } = await ready()
    await act(async () => { await vi.advanceTimersByTimeAsync(20 * 60_000) })
    const requestsAtTwentyMinutes = vi.mocked(invoke).mock.calls.filter(([, args]) =>
      record(args)?.query === 'app_tracking').length
    expect(requestsAtTwentyMinutes).toBeGreaterThan(1)
    expect(result.current.trackingPollIssue).toBeNull()
    expect(result.current.tracking?.scanning).toBe(true)
    expect(vi.getTimerCount()).toBeGreaterThan(0)

    await act(async () => { await vi.advanceTimersByTimeAsync(2 * 60_000) })
    expect(vi.mocked(invoke).mock.calls.filter(([, args]) =>
      record(args)?.query === 'app_tracking').length).toBeGreaterThan(requestsAtTwentyMinutes)
    expect(result.current.trackingPollIssue).toBeNull()
  })
  it('does not pretend tracking is disabled when the native tracking query is unsupported', async () => {
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') throw new Error('App tracking is unsupported')
      return respond(command, args as Record<string, unknown>)
    })
    const { result } = await ready()
    expect(result.current.ready).toBe(true)
    expect(result.current.tracking).toBeNull()
    expect(result.current.trackingError).toBe('App tracking is unsupported')
    expect(result.current.dashboard?.software).toEqual(dashboard.software)
  })
  it('cancels future scan timers on unmount without cancelling native scanning or accepting a late response', async () => {
    let finish!: (value: unknown) => void
    let requests = 0
    vi.mocked(invoke).mockImplementation(async (command, args) => {
      if (record(args)?.query === 'app_tracking') {
        requests += 1
        if (requests === 1) return { ...appTracking, scanning: true, completedApps: 0 }
        return new Promise((resolve) => { finish = resolve })
      }
      return respond(command, args as Record<string, unknown>)
    })
    const { unmount } = await ready()
    await tick()
    unmount()
    await act(async () => { finish(appTracking) })
    expect(vi.getTimerCount()).toBe(0)
    expect(vi.mocked(invoke).mock.calls.some(([command]) => command === 'workspace_prepare')).toBe(false)
  })
})
