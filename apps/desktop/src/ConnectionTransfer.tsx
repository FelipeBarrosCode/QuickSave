// SPDX-License-Identifier: GPL-3.0-only
import { useState } from 'react'
import { record } from './api'
import { Button } from './ui'
import type { QuickSave } from './useQuickSave'

export function ConnectionTransfer({ model, onConnect, blocked }: { model: QuickSave; onConnect?: () => void; blocked?: boolean }) {
  const [mode, setMode] = useState<'copy' | 'import' | null>(null)
  const [message, setMessage] = useState('')
  const [review, setReview] = useState(false)
  const disabled = blocked || !model.ready || !!model.busy || model.dashboard?.cloudConnectionsDisabled === true
  const saved = model.dashboard?.providers.some((provider) => provider.kind !== 'faststore' && provider.status !== 'disconnected')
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
        : `Added ${count} read/write connection${count === 1 ? '' : 's'}. Check access before uploading or restoring.`)
  }

  return <section className="card connection-transfer" aria-label="Transfer connections">
    <div className="section-heading">
      <div><h3>Transfer connections</h3>
        <p className="muted">Transfer cloud sign-ins and backup keys between QuickSave and No Land with an encrypted token. The token does not include FastStore. Sign in to FastStore separately.</p></div>
      {!mode && <div className="row-actions">
        <Button variant="secondary" disabled={disabled || !saved} onClick={() => { setMessage(''); setReview(false); setMode('copy') }}>Copy token</Button>
        <Button variant="secondary" disabled={disabled} onClick={() => { setMessage(''); setReview(false); setMode('import') }}>Import token</Button>
      </div>}
    </div>
    {mode && <form autoComplete="off" onSubmit={(event) => { event.preventDefault(); void submit(event.currentTarget) }}>
      <p className="muted">{importing
        ? 'Importing allows QuickSave to read and write backups on new connections. Each keeps its own key. Your main key and existing connections stay in place.'
        : 'Choose a new passphrase. Anyone with both the token and passphrase can access all included accounts and backups.'}</p>
      <div className="row-actions">
        {importing && <label className="field">Transfer token
          <input type="password" name="token" required autoComplete="off" spellCheck={false} placeholder="Paste encrypted token" /></label>}
        <label className="field">{importing ? 'Transfer passphrase' : 'New transfer passphrase'}
          <input type="password" required name="passphrase" minLength={12} maxLength={256} autoComplete="new-password" placeholder="At least 12 characters" /></label>
      </div>
      <div className="row-actions">
        <Button variant="ghost" disabled={disabled} onClick={() => { setMode(null); setMessage('') }}>Cancel</Button>
        <Button type="submit" disabled={disabled}>{importing ? 'Add connections' : 'Encrypt and copy'}</Button>
      </div>
    </form>}
    {message && <div className="row-actions" role="status">{message}
      {review && onConnect && <Button variant="secondary" onClick={onConnect} disabled={disabled}>Review connections</Button>}
    </div>}
  </section>
}
