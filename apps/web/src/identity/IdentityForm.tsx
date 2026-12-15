import { useState, type FormEvent } from 'react'
import type { IdentityView, Navigation } from '../App'
import { createIdentity, unlockIdentity } from '../scripts/storage'

type FormProps = Navigation & { view: Exclude<IdentityView, { page: 'choose' }>; title: string }

/** Collect demo credentials for generation, sample import or unlock. */
export function IdentityForm({ view, aliases, title, navigate }: FormProps) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const available = ['Atlas', 'Juniper', 'Orion'].filter((alias) => !aliases.includes(alias))
  const unlocking = view.page === 'unlock'

  /** Navigate only after a successful save or password check. */
  async function enter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const alias = unlocking ? view.alias : String(data.get('alias') ?? '').trim()
    if (!alias) return setError('Enter an alias.')
    if (!unlocking && aliases.includes(alias)) return setError('This alias is already in use.')
    if (!crypto.subtle) return setError('Use HTTPS or localhost for encrypted storage.')
    setBusy(true)
    setError('')
    try {
      const submit = unlocking ? unlockIdentity : createIdentity
      const { publicKeys } = await submit(alias, String(data.get('password') ?? ''))
      navigate({ page: 'wallets', alias, publicKeys })
    } catch (error) {
      setBusy(false)
      if (error instanceof DOMException && error.name === 'NotSupportedError')
        return setError('This browser needs Web Crypto support for Ed25519 and X25519.')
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
            Sample identity
            <select name="alias" className="mt-2 w-full bg-canvas">
              {available.map((alias) => (
                <option key={alias}>{alias}</option>
              ))}
              {!available.length && <option disabled>All samples in use</option>}
            </select>
          </label>
        )}
        <label>
          Identity password
          <input
            name="password"
            type="password"
            required
            minLength={unlocking ? 1 : 12}
            autoComplete={unlocking ? 'current-password' : 'new-password'}
            placeholder={unlocking ? 'Enter password' : 'At least 12 characters'}
          />
        </label>
        {error && (
          <p role="alert" className="text-sm text-red-300">
            {error}
          </p>
        )}
        <button
          className="primary disabled:opacity-40"
          disabled={view.page === 'import' && !available.length}
        >
          {busy ? 'Please wait…' : title}
        </button>
        <button type="button" onClick={() => navigate({ page: 'choose' })}>
          Back
        </button>
      </fieldset>
    </form>
  )
}
