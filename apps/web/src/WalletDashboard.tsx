import { SigningAttempts } from './mpc/signing'
import { Transactions } from './wallet/Transactions'
import type { Transaction } from './wallet/transactions'
import { useEffect, useState, useRef } from 'react'
import { listWallets, type Identity, type SavedWallet } from './scripts/storage'
import { enrollment, type Configuration, type Wallet } from './wallet/protocol'
import { Coordinator } from './wallet/coordinator'
import { WalletDialog } from './wallet/WalletDialog'
import { Attempt, type Stage } from './mpc/attempt'
import { CreationProgress } from './wallet/CreationProgress'

const url =
  import.meta.env.VITE_COORDINATOR_URL ||
  (import.meta.env.DEV
    ? `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/v1/wallets/ws`
    : 'ws://127.0.0.1:8080/v1/wallets/ws')

/** Offer a selectable fallback when clipboard access is unavailable. */
function Copy({ value, label }: { value: string; label: string }) {
  const [status, setStatus] = useState('')
  return (
    <div>
      <button
        className="px-3 py-2 text-xs"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value)
            setStatus('Copied')
          } catch {
            setStatus('Select to copy')
          }
        }}
      >
        {status || label}
      </button>
      {status === 'Select to copy' && <code className="block select-all break-all">{value}</code>}
    </div>
  )
}

/** Synchronize membership for one unlocked identity. */
export function WalletDashboard({ identity }: { identity: Identity }) {
  const { publicKeys: keys, signing, alias } = identity
  const [mode, setMode] = useState<'Create' | 'Join' | Wallet | null>(null)
  const active = useRef<Attempt | null>(null)
  const [progress, setProgress] = useState<{ stage: Stage; name: string; count: number } | null>(
    null,
  )
  /** Stop the worker before allowing a new preparation. */
  function stop() {
    active.current?.close()
    active.current = null
    setProgress(null)
  }
  const [connection, setClient] = useState<Coordinator>()
  // Fast Refresh can preserve an instance of the previous coordinator class.
  const client = connection instanceof Coordinator ? connection : undefined
  const [wallets, setWallets] = useState<Wallet[]>([])
  const [transactions, setTransactions] = useState<Record<string, Transaction[]>>({})
  const [error, setError] = useState('')
  const [attempt, retry] = useState(0)
  const [names, setNames] = useState<Record<string, string>>({})
  const [warning, setWarning] = useState('')
  const [saved, setSaved] = useState<SavedWallet[]>([])
  useEffect(() => {
    let active = true
    listWallets(identity).then(
      (local) => {
        if (active) {
          setNames((current) => ({ ...local.names, ...current }))
          setSaved(local.wallets)
        }
      },
      () => {
        if (active) setWarning('Unable to read encrypted wallets.')
      },
    )
    return () => {
      active = false
    }
  }, [identity])
  useEffect(() => {
    const signingAttempts = new SigningAttempts()
    setClient(undefined)
    setMode(null)
    setError('')
    setWallets([])
    setTransactions({})
    stop()
    // Skip the temporary mount that Strict Mode cleans up synchronously.
    let disposed = false
    let connection: Coordinator | undefined
    queueMicrotask(() => {
      if (disposed) return
      try {
        const session = new Coordinator(
          url,
          keys,
          signing,
          (wallet) => {
            active.current?.update(wallet)
            setWallets((current) => [wallet, ...current.filter((w) => w.id !== wallet.id)])
          },
          () => setClient(session),
          (reason) => {
            signingAttempts.close()
            stop()
            setError(reason)
            setClient(undefined)
            setMode(null)
          },
          (session) => active.current?.start(session),
          (id, items) => setTransactions((current) => ({ ...current, [id]: items })),
          (session, id) => signingAttempts.start(session, id, identity, url, setWarning),
        )
        connection = session
      } catch {
        setError('Check the coordinator WebSocket URL.')
      }
    })
    return () => {
      disposed = true
      active.current?.close()
      signingAttempts.close()
      connection?.close()
    }
  }, [keys, signing, attempt, Coordinator])
  /** One dedicated worker per explicit review, cancelled on lock or disconnect. */
  function confirm(config: Configuration, name: string) {
    if (!client || active.current) return
    setMode(null)
    setWarning('')
    setNames((current) => ({ ...current, [config.id]: name }))
    const show = (stage: Stage) => setProgress({ name, count: config.members.length, stage })
    try {
      show({ kind: 'primes', count: 0 })
      active.current = new Attempt(config, name, client, identity, url, {
        progress: show,
        complete: (wallet) => {
          stop()
          setSaved((current) => [
            wallet,
            ...current.filter((w) => w.config.id !== wallet.config.id),
          ])
        },
        failed: (reason) => {
          stop()
          setWarning(reason)
        },
      })
    } catch {
      stop()
      setWarning('Could not start the wallet creation worker.')
    }
  }
  /** Show empty history only after membership replay completes. */
  function history(id: string) {
    const synced = client && wallets.find((w) => w.id === id && w.status === 'Created')
    const local = saved.find((w) => w.config.id === id && w.confirmed)
    if (local && synced?.status === 'Created' && synced.publicKey !== local.publicKey)
      return (
        <p role="alert" className="mt-4 text-red-300">
          Transactions unavailable. The coordinator key differs from the saved wallet key.
        </p>
      )
    const enabled = client && local && synced
    return (
      <Transactions
        wallet={synced || local?.config}
        signer={keys.signing}
        submit={enabled ? (form) => client.submit(local.config, form) : undefined}
        approve={enabled ? (tx) => client.approve(local.config, tx) : undefined}
        items={synced ? (transactions[id] ?? []) : undefined}
      />
    )
  }
  return (
    <main className="mx-auto max-w-6xl px-5 py-10">
      <p className="break-words text-sm text-accent">{alias}</p>
      <section className="mt-2 flex flex-wrap items-start justify-between gap-3 rounded-2xl border border-line bg-panel p-5">
        <details className="min-w-0 flex-1 basis-56">
          <summary className="cursor-pointer font-semibold marker:text-accent">Public keys</summary>
          {(['signing', 'encryption'] as const).map((k) => (
            <div key={k} className="mt-4 text-sm">
              {k === 'signing' ? 'Ed25519 signing key' : 'X25519 key agreement'}
              <code className="block select-all break-all text-accent">{keys[k]}</code>
            </div>
          ))}
        </details>
        <Copy label="Copy enrollment string" value={enrollment(keys)} />
      </section>
      <header className="mt-10 mb-4 flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-2xl font-semibold">Wallets</h1>
        {client && !progress && (
          <>
            <button onClick={() => setMode('Join')}>Join wallet</button>
            <button className="primary w-auto" onClick={() => setMode('Create')}>
              + Create wallet
            </button>
          </>
        )}
      </header>
      {progress && <CreationProgress {...progress} cancel={stop} />}
      {warning && <p role="alert">{warning}</p>}
      {saved.map(({ config, address, confirmed }, index) => (
        <details
          key={config.id}
          open={index === 0}
          className="mb-4 rounded-2xl border border-line bg-panel p-5"
        >
          <summary className="cursor-pointer marker:text-accent break-all text-lg font-semibold">
            {names[config.id] || 'Wallet'}
            <span className="ml-3 text-sm font-normal text-muted">
              {confirmed
                ? address.slice(0, 8) + '…' + address.slice(-6)
                : 'Unconfirmed · Do not fund'}
            </span>
          </summary>
          <p className="text-sm text-muted">
            {confirmed ? 'Encrypted share saved' : 'Unconfirmed share · Do not fund this wallet'} ·{' '}
            {config.threshold} of {config.members.length} signatures required
          </p>
          {confirmed && (
            <div className="my-3 flex flex-wrap items-center gap-2">
              <code className="break-all text-accent">{address}</code>
              <Copy value={address} label="Copy address" />
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 text-sm">
            Wallet ID <code className="break-all">{config.id}</code>
            <Copy value={config.id} label="Copy ID" />
          </div>
          {(confirmed || wallets.some((w) => w.id === config.id && w.status === 'Created')) &&
            history(config.id)}
        </details>
      ))}
      {error ? (
        <div role="alert" className="flex items-center gap-3 text-red-300">
          {error}
          <button onClick={() => retry(attempt + 1)}>Reconnect</button>
        </div>
      ) : !client ? (
        <p>Connecting to coordinator…</p>
      ) : (
        <>
          <p className="mb-5 text-sm text-muted">
            Connected · Shares are encrypted on this device. Export a fresh backup after creation.
          </p>

          {!progress && !wallets.length && !saved.length && (
            <p className="rounded-2xl border border-dashed border-line p-10 text-center text-muted">
              No wallets yet. Create one or join with a wallet ID.
            </p>
          )}
          {wallets
            .filter((w) => !saved.some((local) => local.config.id === w.id))
            .map((w, index) => (
              <details
                key={w.id}
                open={saved.length === 0 && index === 0}
                className="mb-4 rounded-2xl border border-line bg-panel p-5"
              >
                <summary className="cursor-pointer marker:text-accent break-all text-lg font-semibold">
                  {names[w.id] || 'Wallet'}
                  <span className="ml-3 text-sm text-accent">
                    {w.status} · {w.id.slice(0, 8)}…
                  </span>
                </summary>
                <p className="text-sm text-muted">
                  {w.threshold} of {w.members.length} signatures required · {w.joined.length} joined
                </p>
                <div className="my-4 flex flex-wrap items-center gap-2 text-sm">
                  Wallet ID <code className="select-all break-all">{w.id}</code>
                  <Copy label="Copy ID" value={w.id} />
                </div>
                {w.members.map((m, i) => (
                  <div
                    key={m.signing}
                    className="flex flex-wrap gap-2 border-t border-line py-3 text-sm"
                  >
                    <span>{m.signing === keys.signing ? 'You' : 'Participant ' + (i + 1)}</span>
                    <code className="mr-auto text-muted">
                      {m.signing.slice(0, 8)}…{m.signing.slice(-8)}
                    </code>
                    <span>{w.joined.includes(i) ? 'Joined' : 'Waiting'}</span>
                  </div>
                ))}
                {w.status === 'Pending' && !progress && (
                  <button className="text-accent" onClick={() => setMode(w)}>
                    Review and rejoin
                  </button>
                )}
                {w.status === 'Created' && !progress && (
                  <p className="text-amber-300">
                    No confirmed local share. Restore your latest backup.
                  </p>
                )}
                {w.status === 'Failed' && (
                  <p className="text-sm text-muted">
                    Creation failed. Create a new wallet to retry.
                  </p>
                )}
                {!progress && w.status === 'Pending' && w.joined.length === w.members.length && (
                  <p className="text-sm text-muted">
                    Everyone has joined. Waiting for all signers to be ready on their current
                    connections.
                  </p>
                )}
                {w.status === 'Created' && history(w.id)}
              </details>
            ))}
          {mode && (
            <WalletDialog
              mode={typeof mode === 'string' ? mode : 'Join'}
              initial={
                typeof mode === 'string'
                  ? undefined
                  : { config: mode, name: names[mode.id] || 'Wallet' }
              }
              keys={keys}
              wallets={wallets}
              client={client}
              close={() => setMode(null)}
              confirm={confirm}
            />
          )}
        </>
      )}
    </main>
  )
}
