// SPDX-License-Identifier: GPL-3.0-only
import { useEffect, useRef, useState } from 'react'
import { record, terminal, type ActionParams } from './api'
import type { QuickSave } from './useQuickSave'

type ProviderAction = 'connect_provider' | 'connect_oauth' | 'reauthorize_provider'
type Attempt = { action: ProviderAction; operationId?: string }

export function useProviderAttempt(model: QuickSave, onCompleted: (action: ProviderAction) => void) {
  const current = useRef<Attempt | null>(null)
  const [attempt, setAttempt] = useState<Attempt | null>(null)
  const [error, setError] = useState<string | null>(null)
  useEffect(() => () => { current.current = null }, [])

  async function start<A extends ProviderAction>(action: A, params: ActionParams[A]) {
    if (current.current) return
    const requesting = { action }
    current.current = requesting
    setAttempt(requesting)
    setError(null)
    const result = await model.run(action, params)
    if (current.current !== requesting) return
    const operationId = record(result)?.operationId
    if (typeof operationId === 'string' && operationId.trim() && operationId.length <= 4_096
      && !/[\u0000-\u001f\u007f]/.test(operationId)) {
      const accepted = { action, operationId }
      current.current = accepted
      setAttempt(accepted)
      // The model's initial lookup can fail even when Activity already has the result.
      model.dismissNotice()
      return
    }
    current.current = null
    setAttempt(null)
    // A rejected run reports its error through model.notice. A malformed receipt is not success.
    if (result !== undefined) setError('The native operation ID is unavailable. Check Activity before trying again.')
  }

  // Consult the current list, including terminal work published before run() returned.
  const operation = attempt?.operationId ? model.activity.find((item) =>
    item.id === attempt.operationId && item.kind === 'connect') : undefined
  useEffect(() => {
    if (!attempt || current.current !== attempt || !operation || !terminal(operation.state)) return
    current.current = null
    setAttempt(null)
    if (operation.state === 'completed') {
      onCompleted(attempt.action)
    } else {
      const label = attempt.action === 'reauthorize_provider' ? 'Reauthorization' : 'Connection'
      // Activity errors are allowlisted by the native workspace boundary, not raw IPC exceptions.
      setError(operation.state === 'failed' ? operation.error ?? `${label} failed. Review the provider settings and try again.`
        : `${label} was ${operation.state}.`)
    }
  }, [attempt, operation, onCompleted])

  const unverified = !!attempt?.operationId && (!operation || (!terminal(operation.state) && !!model.pollIssue))
  const notice = unverified ? 'Native provider status could not be verified. Retry checks status without submitting again.'
    : error ?? model.notice
  return { start, pending: attempt?.action, notice, unverified, dismissError: () => setError(null) }
}
