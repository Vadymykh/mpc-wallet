import { useEffect, useRef, useState } from 'react'
import { configure, participant, type Keys, type Wallet, type Configuration } from './protocol'
import type { Coordinator } from './coordinator'

/** Configure or inspect a wallet before explicitly joining it. */
export function WalletDialog({
  mode,
  initial,
  keys,
  wallets,
  client,
  close,
  confirm,
}: {
  mode: 'Create' | 'Join'
  initial?: { config: Configuration; name: string }
  keys: Keys
  wallets: Wallet[]
  client: Coordinator
  close: () => void
  confirm: (config: Configuration, name: string) => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const joining = mode === 'Join'
  const [name, setName] = useState(initial?.name ?? '')
  const [id, setId] = useState('')
  const [members, setMembers] = useState([keys])
  const [threshold, setThreshold] = useState(2)
  const [entry, setEntry] = useState('')
  const [error, setError] = useState('')
  const [review, setReview] = useState<Configuration | undefined>(initial?.config)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    dialog.current?.showModal()
  }, [])
  useEffect(() => {
    dialog.current?.scrollTo(0, 0)
    dialog.current?.focus()
  }, [review])

  /** Validate each pasted pair before including it in the roster. */
  function add(value: string) {
    try {
      setMembers([...members, participant(value, members)])
      setEntry('')
      setError('')
    } catch (e) {
      setError((e as Error).message)
    }
  }

  /** Pin the reviewed configuration until the coordinator confirms membership. */
  async function next() {
    if (busy) return
    setError('')
    setBusy(true)
    try {
      if (review) {
        confirm(review, name.trim())
        return
      }
      if (!name.trim()) throw new Error('Enter a wallet name.')
      if (entry.trim()) throw new Error('Add the participant or clear the enrollment field.')
      if (!joining && members.length < 2) throw new Error('Add at least one other participant.')
      const config = joining ? await client.inspect(id) : configure(members, threshold)
      if (wallets.some((w) => w.id === config.id))
        throw new Error('You already joined this wallet.')
      if ('status' in config && config.status !== 'Pending')
        throw new Error('This wallet is no longer pending.')
      setReview(config)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const roster = review?.members ?? members

  return (
    <dialog
      ref={dialog}
      onCancel={(e) => (busy ? e.preventDefault() : close())}
      aria-labelledby="wallet-title"
      className="m-auto w-[calc(100%-2rem)] max-w-xl rounded-3xl border border-line bg-panel p-6 text-slate-100 backdrop:bg-black/75"
    >
      <form
        onSubmit={(e) => {
          e.preventDefault()
          next()
        }}
      >
        <fieldset disabled={busy} className="grid min-w-0 gap-5">
          <header className="flex items-center justify-between">
            <div>
              <p className="text-xs font-medium uppercase tracking-widest text-accent">
                Step {review ? 2 : 1} of 2
              </p>
              <h2 id="wallet-title" className="mt-1 text-xl font-semibold">
                {review ? 'Review wallet' : mode + ' wallet'}
              </h2>
            </div>
            <button type="button" aria-label="Close" onClick={close}>
              ×
            </button>
          </header>
          {review ? (
            <div className="rounded-xl bg-canvas p-4">
              <h3 className="break-words text-lg font-semibold">{name.trim()}</h3>
              <p className="break-all font-mono text-xs text-muted">{review.id}</p>
              <p className="mt-2 text-sm">
                All {roster.length} participants must join to create this wallet. Any{' '}
                {review.threshold} can sign together afterwards.
              </p>
            </div>
          ) : (
            <>
              {joining && (
                <label>
                  Wallet ID
                  <input
                    required
                    value={id}
                    onChange={(e) => setId(e.target.value)}
                    placeholder="Paste wallet ID"
                  />
                </label>
              )}
              <label>
                Wallet name <span className="text-muted">· local only</span>
                <input
                  required
                  maxLength={48}
                  placeholder="Treasury"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </label>
            </>
          )}
          {(!joining || review) && (
            <section>
              <h3 className="mb-2 font-medium">Participants · {roster.length}</h3>
              {roster.map((m, i) => (
                <div
                  key={m.signing}
                  className="mb-2 flex items-center gap-2 rounded-xl border border-line p-3 text-sm"
                >
                  <div className="min-w-0 flex-1">
                    <strong>{m.signing === keys.signing ? 'You' : 'Participant ' + (i + 1)}</strong>
                    {(['signing', 'encryption'] as const).map((k) => (
                      <p key={k} className="break-all font-mono text-xs text-muted">
                        {k === 'signing' ? 'Ed25519' : 'X25519 '}{' '}
                        {review ? m[k] : m[k].slice(0, 10) + '…' + m[k].slice(-8)}
                      </p>
                    ))}
                  </div>
                  {!review && i > 0 && (
                    <button
                      type="button"
                      className="p-2 text-xs"
                      onClick={() => {
                        setMembers(members.filter((item) => item !== m))
                        setThreshold(Math.max(2, Math.min(threshold, members.length - 1)))
                        setError('')
                      }}
                    >
                      Remove
                    </button>
                  )}
                </div>
              ))}
              {!review && members.length < 16 && (
                <>
                  <label className="mt-4">
                    Enrollment string
                    <input
                      value={entry}
                      placeholder="mpc1:…"
                      onChange={(e) => setEntry(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault()
                          add(entry)
                        }
                      }}
                    />
                  </label>
                  <div className="mt-2 flex flex-wrap gap-2">
                    <button type="button" onClick={() => add(entry)}>
                      Add participant
                    </button>
                  </div>
                </>
              )}
            </section>
          )}
          {!review && !joining && members.length >= 2 && (
            <label className="flex items-center justify-between">
              Signing threshold
              <select value={threshold} onChange={(e) => setThreshold(Number(e.target.value))}>
                {members.slice(1).map((m, i) => (
                  <option key={m.signing} value={i + 2}>
                    {i + 2} of {members.length}
                  </option>
                ))}
              </select>
            </label>
          )}
          {review && (
            <p className="text-sm text-muted">
              Check both keys for each participant. Your browser will generate four safe primes
              before joining. This can take several minutes. Keep this tab open and unlocked.
            </p>
          )}
          {error && (
            <p role="alert" className="text-sm text-red-300">
              {error}
            </p>
          )}
          <footer className="flex gap-3 border-t border-line pt-4">
            <button
              type="button"
              onClick={() => (review && !initial ? (setReview(undefined), setError('')) : close())}
            >
              {review && !initial ? 'Back' : 'Cancel'}
            </button>
            <button className="primary">
              {busy
                ? 'Waiting…'
                : review
                  ? joining
                    ? 'Prepare and join'
                    : 'Prepare and create'
                  : 'Review wallet'}
            </button>
          </footer>
        </fieldset>
      </form>
    </dialog>
  )
}
