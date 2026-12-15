import { useState, type FormEvent } from 'react'
import type { IdentityView, Navigation } from '../App'
import { createIdentity, importIdentity, unlockIdentity } from '../scripts/storage'

type FormProps = Navigation & { view: Exclude<IdentityView, { page: 'choose' }>; title: string }

/** Collect credentials for generation, backup import or unlock. */
export function IdentityForm({ view, aliases, title, navigate }: FormProps) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const generating = view.page === 'generate'
  const unlocking = view.page === 'unlock'

  /** Navigate only after a successful save or password check. */
  async function enter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const alias = unlocking ? view.alias : String(data.get('alias') ?? '').trim()
    if (generating && !alias) return setError('Enter an alias.')
    if (generating && aliases.includes(alias)) return setError('This alias is already in use.')
    if (!crypto.subtle) return setError('Use HTTPS or localhost for encrypted storage.')
    setBusy(true)
    setError('')
    try {
      const password = String(data.get('password') ?? '')
      const identity = unlocking
        ? await unlockIdentity(alias, password)
        : generating
          ? await createIdentity(alias, password)
          : await importIdentity(data.get('backup') as File, password)
      navigate({ page: 'wallets', identity })
    } catch (error) {
      setBusy(false)
      if (error instanceof DOMException && error.name === 'ConstraintError')
        return setError('This alias already exists. Nothing was overwritten.')
      if (error instanceof DOMException && error.name === 'QuotaExceededError')
        return setError('Browser storage is full.')
      if (error instanceof DOMException && error.name === 'NotSupportedError')
        return setError('This browser needs Web Crypto support for Ed25519 and X25519.')
      if (view.page === 'import')
        return setError('Check the backup file and its original password.')
      setError(
        unlocking
          ? 'Incorrect password or damaged identity.'
          : 'Could not save identity. Check browser storage and try again.',
      )
    }
  }
  return (
    <form onSubmit={enter} autoComplete="off">
      <fieldset disabled={busy} className="grid gap-4">
        {view.page === 'generate' && (
          <label>
            Alias
            <input name="alias" required maxLength={48} placeholder="e.g. Personal" />
          </label>
        )}
        {view.page === 'import' && (
          <label>
            Encrypted backup
            <input name="backup" type="file" accept=".mpc,application/octet-stream" required />
          </label>
        )}
        <label>
          Identity password
          <input
            name="password"
            type="password"
            required
            minLength={generating ? 12 : 1}
            autoComplete={generating ? 'new-password' : 'current-password'}
            placeholder={generating ? 'At least 12 characters' : 'Enter password'}
          />
        </label>
        {error && (
          <p role="alert" className="text-sm text-red-300">
            {error}
          </p>
        )}
        <button className="primary disabled:opacity-40">{busy ? 'Please wait…' : title}</button>
        <button type="button" onClick={() => navigate({ page: 'choose' })}>
          Back
        </button>
      </fieldset>
    </form>
  )
}
