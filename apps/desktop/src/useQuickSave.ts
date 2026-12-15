// SPDX-License-Identifier: GPL-3.0-only
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  api, nativeRuntime, normalizeAppTracking, normalizeDashboard, normalizeProviderDisconnect, providerSelectable, record, safeError, terminal,
  type Action, type ActionParams, type Activity, type AppTracking, type BatchReference, type Dashboard,
} from './api'

export const POLL_INTERVAL_MS = 2_000
export const MAX_POLL_REQUESTS = 600
export const MAX_TRACKING_POLL_INTERVAL_MS = 15_000
const TRACKING_POLL_MEDIUM_INTERVAL_MS = 5_000
const TRACKING_POLL_FAST_WINDOW_MS = 60_000
const TRACKING_POLL_MEDIUM_WINDOW_MS = 10 * 60_000
const MAX_POLL_ERRORS = 3

function trackingPollInterval(elapsedMs: number) {
  if (elapsedMs < TRACKING_POLL_FAST_WINDOW_MS) return POLL_INTERVAL_MS
  if (elapsedMs < TRACKING_POLL_MEDIUM_WINDOW_MS) return TRACKING_POLL_MEDIUM_INTERVAL_MS
  return MAX_TRACKING_POLL_INTERVAL_MS
}

function mergeActivity(previous: Activity[], next: Activity[]) {
  const missing = previous.filter((item) => !terminal(item.state)
    && !next.some((current) => current.id === item.id))
  // Do not let a full page of newer history evict unfinished known work.
  const combined = [...missing, ...next.filter((item) => !terminal(item.state)),
    ...next.filter((item) => terminal(item.state))]
  return { items: combined.slice(0, 128), missing: missing.length > 0, truncated: combined.length > 128 }
}

export function useQuickSave() {
  const [native] = useState(nativeRuntime)
  const [dashboard, setDashboard] = useState<Dashboard | null>(null)
  const [loading, setLoading] = useState(native)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [busy, setBusy] = useState<Action | 'picker' | null>(null)
  const [checkingProviderId, setCheckingProviderId] = useState<string | null>(null)
  const [activity, setActivity] = useState<Activity[]>([])
  const [batches, setBatches] = useState<BatchReference[]>([])
  const [tracking, setTracking] = useState<AppTracking | null>(null)
  const [trackingError, setTrackingError] = useState<string | null>(null)
  const [trackingPollIssue, setTrackingPollIssue] = useState<string | null>(null)
  const [trackingRound, setTrackingRound] = useState(0)
  const [pollIssue, setPollIssue] = useState<string | null>(null)
  const [pollRound, setPollRound] = useState(0)
  const mounted = useRef(false)
  const lock = useRef(false)
  const pendingConsent = useRef<AbortController | null>(null)
  const providerCheck = useRef<AbortController | null>(null)
  const dashboardRefresh = useRef({ pending: null as Promise<void> | null, queued: false, superseded: false })
  const lastTracking = useRef<AppTracking | null>(null)
  const trackingPromise = useRef<Promise<AppTracking> | null>(null)
  const activityPromise = useRef<Promise<Activity[]> | null>(null)
  const lastActivity = useRef<Activity[]>([])
  const activityBudget = useRef({ round: -1, requests: 0, errors: 0 })

  const rememberBatches = useCallback((references: BatchReference[]) => {
    if (!mounted.current || !references.length) return
    setBatches((previous) => [...references, ...previous.filter((item) =>
      !references.some((reference) => reference.planSetId === item.planSetId))].slice(0, 64))
  }, [])
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      pendingConsent.current?.abort()
      providerCheck.current?.abort()
    }
  }, [])

  const acceptDashboard = useCallback((next: Dashboard) => {
    if (!mounted.current) return
    const merged = mergeActivity(lastActivity.current, next.activity)
    const nextActivity = next.activityUnavailable ? lastActivity.current : merged.items
    setDashboard({ ...next, activity: nextActivity })
    setActivity(nextActivity)
    if (next.activityUnavailable) setPollIssue(next.activityIssue ?? 'History is unavailable; existing work is retained. Local tracking can continue.')
    else if (merged.missing) setPollIssue('Some unfinished work is absent from the latest status. Its last known state is retained; nothing was cancelled.'
      + (merged.truncated ? ' The display is limited to 128 rows; native history is retained.' : ''))
    else if (merged.truncated) setPollIssue('Activity exceeds the 128-row display limit. Native history is retained; no completion is inferred from omitted rows.')
    rememberBatches(nextActivity.filter((item) => item.planSetId).map((item) => ({
      planSetId: item.planSetId!, operationId: item.id, providerId: item.providerId,
    })))
    lastActivity.current = nextActivity
    setError(null)
  }, [rememberBatches])
  const readTracking = useCallback(() => {
    if (trackingPromise.current) return trackingPromise.current
    const pending = api.appTracking().finally(() => { trackingPromise.current = null })
    trackingPromise.current = pending
    return pending
  }, [])
  const readActivity = useCallback(() => {
    if (activityPromise.current) return activityPromise.current
    const pending = api.activity().finally(() => { activityPromise.current = null })
    activityPromise.current = pending
    return pending
  }, [])
  const refresh = useCallback(async (kind: 'shared' | 'progress' | 'fresh' = 'shared') => {
    if (!native || !mounted.current) return
    const work = dashboardRefresh.current
    if (work.pending) {
      if (kind !== 'shared') work.queued = true
      if (kind === 'fresh') work.superseded = true
      return work.pending
    }
    work.pending = (async () => {
      try {
        do {
          // Coalesce progress into one follow-up. A terminal transition fences off
          // any request started before it, even if that request has not resolved yet.
          work.queued = false
          work.superseded = false
          try {
            const next = await api.dashboard()
            if (!work.superseded) acceptDashboard(next)
          } catch (reason) {
            if (mounted.current && !work.superseded) setError(safeError(reason))
          } finally {
            if (mounted.current) setLoading(false)
          }
        } while (mounted.current && work.queued)
      } finally {
        work.pending = null
      }
    })()
    return work.pending
  }, [acceptDashboard, native])
  const acceptTracking = useCallback((next: AppTracking, newScan = false) => {
    if (!mounted.current) return
    const previous = lastTracking.current
    lastTracking.current = next
    setTracking(next)
    setTrackingError(null)
    if (!next.scanning) {
      const inventoryChanged = next.softwareRevision !== undefined
        && next.softwareRevision !== previous?.softwareRevision
      const readinessChanged = next.manualUploadRevision !== undefined
        && next.manualUploadRevision !== previous?.manualUploadRevision
      if (newScan || previous?.scanning || inventoryChanged || readinessChanged) void refresh('fresh')
      return
    }
    const scanStarted = newScan || previous?.scanning === false
    const baseline = !scanStarted && previous?.scanning ? previous : null
    // Detection is displayed directly from status. Only native inventory and readiness
    // revisions (or the legacy indexed count) are reasons to reread sources.
    const changed = next.softwareRevision !== undefined
      ? next.softwareRevision > (baseline?.softwareRevision ?? 0)
      : next.indexedApplications !== undefined && next.indexedApplications !== (baseline?.indexedApplications ?? 0)
    const ackChanged = next.manualUploadRevision !== undefined
      && next.manualUploadRevision !== (baseline?.manualUploadRevision ?? 0)
    if (scanStarted && next.manualUploadRevision !== undefined) {
      // Native now retains independent source readiness. Fetch the new
      // projection without making unrelated verified sources disappear.
      void refresh('fresh')
    } else if (ackChanged || changed) {
      void refresh('progress')
    }
  }, [refresh])
  const refreshTracking = useCallback(async () => {
    if (!native || !mounted.current) return
    try {
      acceptTracking(await readTracking())
    } catch (reason) {
      if (mounted.current) setTrackingError(safeError(reason))
    }
  }, [native, readTracking, acceptTracking])

  useEffect(() => { void refresh() }, [refresh])
  // The initial dashboard may be waiting on native Keychain consent. Do not
  // queue independent reads behind that dialog or exhaust the native workers.
  const workspaceReady = dashboard !== null && !loading
  useEffect(() => {
    if (workspaceReady) void refreshTracking()
  }, [workspaceReady, refreshTracking])


  useEffect(() => {
    if (!native || !tracking?.scanning) return
    let disposed = false
    let errors = 0
    let timer: ReturnType<typeof setTimeout> | undefined
    const startedAt = Date.now()
    async function poll() {
      if (disposed) return
      try {
        const next = await readTracking()
        if (disposed) return
        errors = 0
        acceptTracking(next)
        setTrackingPollIssue(null)
        if (!next.scanning) return
      } catch (reason) {
        if (disposed) return
        errors += 1
        if (errors >= MAX_POLL_ERRORS) {
          setTrackingPollIssue(`App-tracking status is unavailable after three checks. Native scanning may still be running. ${safeError(reason)}`)
          return
        }
      }
      // Keep long native scans observable without maintaining a hot two-second loop forever.
      // Scheduling happens only after the previous request settles, so checks never overlap.
      if (!disposed) timer = setTimeout(() => { void poll() }, trackingPollInterval(Date.now() - startedAt))
    }
    timer = setTimeout(() => { void poll() }, trackingPollInterval(0))
    return () => {
      disposed = true
      if (timer !== undefined) clearTimeout(timer)
    }
  }, [native, tracking?.scanning, trackingRound, acceptTracking, readTracking])

  const hasActiveActivity = activity.some((item) => !terminal(item.state))
  useEffect(() => {
    if (!native || !workspaceReady) return
    let disposed = false
    if (activityBudget.current.round !== pollRound) {
      activityBudget.current = { round: pollRound, requests: 0, errors: 0 }
    }
    const budget = activityBudget.current
    let timer: ReturnType<typeof setTimeout> | undefined
    async function poll() {
      if (disposed) return
      if (budget.requests >= MAX_POLL_REQUESTS) {
        setPollIssue('Activity checks paused after 600 requests. Resume to check native work; nothing was cancelled.')
        return
      }
      budget.requests += 1
      try {
        const next = await readActivity()
        if (disposed) return
        budget.errors = 0
        setPollIssue(null)
        const completed = next.some((item) => terminal(item.state)
          && lastActivity.current.find((previous) => previous.id === item.id)?.state !== item.state)
        const merged = mergeActivity(lastActivity.current, next)
        lastActivity.current = merged.items
        setActivity(merged.items)
        rememberBatches(next.filter((item) => item.planSetId).map((item) => ({
          planSetId: item.planSetId!, operationId: item.id, providerId: item.providerId,
        })))
        if (completed) await refresh('fresh')
        if (merged.missing) {
          setPollIssue('Some unfinished work is absent from the latest status. Its last known state is retained; resume checks to review it. Nothing was cancelled.'
            + (merged.truncated ? ' The display is limited to 128 rows; native history is retained.' : ''))
          return
        }
        if (merged.truncated) {
          setPollIssue('Activity exceeds the 128-row display limit. Native history is retained; no completion is inferred from omitted rows.')
          return
        }
        // An idle/terminal workspace needs no 20-minute request countdown.
        // Poll again only for native-reported unfinished work, a new operation,
        // an explicit resume, or a new dashboard that discovers active work.
        if (!next.some((item) => !terminal(item.state))) return
      } catch (reason) {
        if (disposed) return
        budget.errors += 1
        if (budget.errors >= MAX_POLL_ERRORS) {
          setPollIssue(`Activity is unavailable after three checks. Native work may still be running. ${safeError(reason)}`)
          return
        }
      }
      // Schedule only after the previous request/refresh settles: no overlap.
      if (!disposed) timer = setTimeout(() => { void poll() }, POLL_INTERVAL_MS)
    }
    timer = setTimeout(() => { void poll() }, POLL_INTERVAL_MS)
    return () => {
      disposed = true
      if (timer !== undefined) clearTimeout(timer)
    }
  }, [native, workspaceReady, hasActiveActivity, pollRound, refresh, rememberBatches, readActivity])

  const reportError = useCallback((reason: unknown) => {
    if (mounted.current) setNotice(safeError(reason))
  }, [])

  const ready = native && workspaceReady

  async function checkProvider(providerId: string) {
    if (!mounted.current || !ready || lock.current || providerCheck.current) return
    if (!dashboard?.providers.some((provider) => provider.id === providerId
      && (provider.status === 'connecting' || provider.status === 'error'))) return
    const consent = new AbortController()
    providerCheck.current = consent
    setCheckingProviderId(providerId)
    setNotice(null)
    try {
      const result = await api.action('verify_provider', { providerId }, consent.signal)
      if (!mounted.current) return
      const checked = normalizeDashboard(result).providers.find((provider) => provider.id === providerId)
      if (!checked) throw new Error('The selected provider was missing from the native check result.')
      // Other actions can finish while a provider is being checked. Apply only
      // the selected provider, not an older snapshot of software or activity.
      setDashboard((current) => {
        if (!current?.providers.some((provider) => provider.id === providerId)) return current
        const providers = current.providers.map((provider) => provider.id === providerId ? checked : provider)
        return { ...current, providers, summary: { ...current.summary,
          connectedProviders: providers.filter(providerSelectable).length } }
      })
      if (dashboardRefresh.current.pending) void refresh('fresh')
    } catch (reason) {
      reportError(reason)
      void refresh('fresh')
    } finally {
      providerCheck.current = null
      if (mounted.current) setCheckingProviderId(null)
    }
  }

  async function run<A extends Action>(action: A, params: ActionParams[A]): Promise<unknown | undefined> {
    if (!mounted.current || !ready || lock.current) return undefined
    lock.current = true
    const consent = new AbortController()
    pendingConsent.current = consent
    setBusy(action)
    setNotice(null)
    try {
      const result = await api.action(action, params, consent.signal)
      if (!mounted.current) return undefined
      if (action === 'preview_delete' || action === 'preview_restore' || action === 'preview_upload_all'
        || action === 'discover_noland_import' || action === 'copy_connection_token') return result
      // A newly accepted user operation gets its own bounded status budget.
      setPollIssue(null)
      setPollRound((round) => round + 1)
      if (action === 'enable_app_tracking' || action === 'refresh_app_tracking') {
        setTrackingPollIssue(null)
        setTrackingRound((round) => round + 1)
        try {
          const returned = record(result)?.appTracking
          if (returned === undefined) throw new Error('The native tracking action did not return scan status.')
          acceptTracking(normalizeAppTracking(returned), true)
        } catch (reason) {
          setTrackingError(safeError(reason))
          // Execution was accepted, so recover from the authoritative lightweight endpoint without
          // blocking this action on the full software inventory.
          void refreshTracking()
        }
        return result
      }
      if (action === 'upload_all') {
        const operationId = record(result)?.operationId
        if (typeof operationId === 'string' && operationId.length > 0 && operationId.length <= 4_096
          && !/[\u0000-\u001f\u007f]/.test(operationId)) {
          const planSetId = (params as ActionParams['upload_all']).planSetId
          rememberBatches([{ planSetId, operationId }])
        } else {
          reportError('The batch request was accepted, but its original operation ID is unavailable. Check native Activity; do not resubmit the plan.')
        }
        void refresh('fresh')
        return result
      }
      if (action === 'disconnect_provider') {
        const id = (params as ActionParams['disconnect_provider']).providerId
        const receipt = normalizeProviderDisconnect(result, id)
        const affected = new Set(receipt.affectedSoftwareIds)
        setDashboard((current) => {
          if (!current) return current
          const providers = current.providers.map((row) => row.id === id ? receipt.provider : row)
          const software = current.software.map((app) =>
            affected.has(app.id) && app.providerId === id ? { ...app, autosave: false } : app)
          return { ...current, providers, software, summary: { ...current.summary,
            connectedProviders: providers.filter(providerSelectable).length,
            autosaveEnabled: software.filter((app) => app.autosave).length } }
        })
        setError(null)
        // A dashboard request already in flight might still have the old row.
        if (dashboardRefresh.current.pending) void refresh('fresh')
        return result
      }
      if (record(result)?.summary) {
        const next = normalizeDashboard(result)
        acceptDashboard(next)
        if (dashboardRefresh.current.pending) void refresh('fresh')
      } else {
        const id = record(result)?.operationId
        const batchControl = (action === 'cancel' || action === 'retry')
          && batches.some((batch) => batch.operationId === (params as ActionParams['cancel']).operationId)
        if (typeof id === 'string' && !batchControl) {
          try {
            const operation = await api.operation(id)
            if (mounted.current) {
              const merged = mergeActivity([], [operation, ...lastActivity.current.filter((item) => item.id !== operation.id)])
              lastActivity.current = merged.items
              setActivity(merged.items)
              if (merged.truncated) setPollIssue('Activity exceeds the 128-row display limit. Native history is retained; no completion is inferred from omitted rows.')
            }
          } catch (reason) {
            reportError(`The request was accepted; its status is unknown. ${safeError(reason)}`)
          }
        }
        void refresh('fresh')
      }
      return result
    } catch (reason) {
      reportError(reason)
      if (action === 'enable_app_tracking' || action === 'refresh_app_tracking') {
        // Tracking failures may follow policy changes; recover lightweight native status without
        // retaining global UI busy state behind a full inventory read.
        void refreshTracking()
        return undefined
      }
      // A native failure can follow configuration but precede health verification.
      // Refresh sanitized state so an unverified profile is shown as such, not
      // hidden or optimistically treated as connected.
      void refresh('fresh')
      return undefined
    } finally {
      lock.current = false
      pendingConsent.current = null
      if (mounted.current) setBusy(null)
    }
  }

  async function pick<T>(picker: () => Promise<T>): Promise<T | undefined> {
    if (!mounted.current || !ready || lock.current) return undefined
    lock.current = true
    setBusy('picker')
    try {
      const result = await picker()
      return mounted.current ? result : undefined
    } catch (reason) { reportError(reason); return undefined }
    finally { lock.current = false; if (mounted.current) setBusy(null) }
  }

  const trackedSources = useMemo(() => dashboard?.software.filter((item) =>
    item.verificationPending || item.startupReadOnly || (item.tracked && item.status !== 'not_tracked')) ?? [], [dashboard?.software])
  const trackedSoftware = useMemo(() => trackedSources.filter((item) => item.attribution !== 'unassigned'), [trackedSources])
  const connectedProviders = useMemo(() => dashboard?.providers.filter(providerSelectable) ?? [], [dashboard?.providers])
  const writableProviders = useMemo(() => connectedProviders.filter((provider) => !provider.readOnly), [connectedProviders])

  return {
    native, dashboard, trackedSources, trackedSoftware, connectedProviders, writableProviders,
    activity, batches, tracking, trackingError, trackingPollIssue,
    loading, error, notice, busy, pollIssue, ready, checkingProviderId,
    refresh, refreshTracking, run, pick, checkProvider, reportError,
    dismissNotice: () => setNotice(null),
    resumePolling: () => { setPollIssue(null); setPollRound((round) => round + 1); void refresh() },
    resumeTrackingPolling: () => {
      setTrackingPollIssue(null); setTrackingRound((round) => round + 1); void refreshTracking()
    },
  }
}
export type QuickSave = ReturnType<typeof useQuickSave>
