// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useRef, useState } from 'react'
import { record, terminal, type ActionParams } from './api'
import type { QuickSave } from './useQuickSave'

type ProviderAction = 'connect_provider' | 'connect_oauth' | 'reauthorize_provider'
type Attempt = { action: ProviderAction; providerKind?: string; operationId?: string }

function progressMessage(phase?: string): string | undefined {
  switch (phase) {
    case 'checking_native_prerequisites': return 'Checking the native storage helper…'
    case 'authorizing_oauth': return 'Waiting for sign-in in your browser…'
    case 'storing_native_credentials': return 'Saving the connection to the native vault…'
    case 'verifying_provider_access': return 'Checking access to the saved destination…'
  }
}

export function useProviderAttempt(model: QuickSave, onCompleted: (action: ProviderAction, providerKind?: string) => void) {
  const current = useRef<Attempt | null>(null)
  const [attempt, setAttempt] = useState<Attempt | null>(null)
  const [feedback, setFeedback] = useState<{ error?: string; success?: string } | null>(null)
  useEffect(() => () => { current.current = null }, [])

  async function start<A extends ProviderAction>(action: A, params: ActionParams[A]) {
    if (current.current) return
    const requesting = { action, providerKind: 'kind' in params ? params.kind : undefined }
    current.current = requesting
    setAttempt(requesting)
    setFeedback(null)
    const result = await model.run(action, params)
    if (current.current !== requesting) return
    const operationId = record(result)?.operationId
    if (typeof operationId === 'string' && operationId.trim() && operationId.length <= 4_096
      && !/[\u0000-\u001f\u007f]/.test(operationId)) {
      const accepted = { ...requesting, operationId }
      current.current = accepted
      setAttempt(accepted)
      // The model's initial lookup can fail even when Activity already has the result.
      model.dismissNotice()
      return
    }
    current.current = null
    setAttempt(null)
    // A rejected run reports its error through model.notice. A malformed receipt is not success.
    if (result !== undefined) setFeedback({ error: 'The native operation ID is unavailable. Check Activity before trying again.' })
  }

  // Consult the current list, including terminal work published before run() returned.
  const operation = attempt?.operationId ? model.activity.find((item) =>
    item.id === attempt.operationId && item.kind === 'connect') : undefined
  useEffect(() => {
    if (!attempt || current.current !== attempt || !operation || !terminal(operation.state)) return
    current.current = null
    setAttempt(null)
    if (operation.state === 'completed') {
      setFeedback({ success: attempt.action === 'reauthorize_provider'
        ? 'Credentials updated and read access verified.'
        : 'Connection saved and read access verified. Connect does not upload backups.' })
      onCompleted(attempt.action, attempt.providerKind)
    } else {
      const label = attempt.action === 'reauthorize_provider' ? 'Reauthorization' : 'Connection'
      // Activity errors are allowlisted by the native workspace boundary, not raw IPC exceptions.
      const fallback = attempt.providerKind === 'faststore' ? 'FastStore sign-in failed. Check your staging access and try again.'
        : `${label} failed. Review the provider settings and try again.`
      const failure = operation.state === 'failed' ? operation.error ?? fallback
        : `${label} was ${operation.state}.`
      const saved = attempt.action !== 'reauthorize_provider' && operation.providerId
      setFeedback({ error: saved ? `${failure} The profile was saved; use the existing connection rather than adding it again.` : failure })
    }
  }, [attempt, operation, onCompleted])

  const unverified = !!attempt?.operationId && (!operation || (!terminal(operation.state) && !!model.pollIssue))
  const notice = unverified ? 'Native provider status could not be verified. Retry checks status without submitting again.'
    : feedback?.error ?? model.notice
  const progress = attempt && operation && !unverified && !terminal(operation.state) ? progressMessage(operation.phase) : undefined
  const success = notice ? undefined : feedback?.success
  return { start, pending: attempt?.action, pendingKind: attempt?.providerKind, progress, notice, unverified, success, clearFeedback: () => setFeedback(null) }
}
