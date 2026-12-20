import { useState, useEffect } from 'react'
import type { Identity } from '../storage/vault'
import { enrollment, type Wallet } from '../wallet/protocol'
import { CopyButton } from '../CopyButton'
import { WalletDialog } from '../wallet/WalletDialog'
import { CreationProgress } from '../wallet/CreationProgress'

import { useWalletSession } from './useWalletSession'
import { WalletCard } from './WalletCard'
import { RemoteWalletCard } from './RemoteWalletCard'
import { WalletHistory } from './WalletHistory'

/** Show local wallets even while coordinator membership is syncing. */
export function WalletDashboard({ identity }: { identity: Identity }) {
  const { publicKeys: keys, alias } = identity
  const [mode, setMode] = useState<'Create' | 'Join' | Wallet | null>(null)

  const {
    client,
    wallets,
    saved,
    names,
    transactions,
    progress,
    warning,
    error,
    confirm,
    stop,
    reconnect,
  } = useWalletSession(identity)
  useEffect(() => {
    if (!client) setMode(null)
  }, [client])
  const remoteById = new Map(wallets.map((wallet) => [wallet.id, wallet]))
  const savedIds = new Set(saved.map((wallet) => wallet.config.id))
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
        <CopyButton label="Copy enrollment string" value={enrollment(keys)} />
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

      {saved.map((wallet, index) => (
        <WalletCard
          key={wallet.config.id}
          wallet={wallet}
          name={names[wallet.config.id]}
          open={index === 0}
        >
          <WalletHistory
            client={client}
            saved={wallet}
            remote={remoteById.get(wallet.config.id)}
            signer={keys.signing}
            items={transactions[wallet.config.id]}
          />
        </WalletCard>
      ))}
      {error ? (
        <div role="alert" className="flex items-center gap-3 text-red-300">
          {error}
          <button onClick={reconnect}>Reconnect</button>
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

            .filter((wallet) => !savedIds.has(wallet.id))
            .map((wallet, index) => (
              <RemoteWalletCard
                key={wallet.id}
                wallet={wallet}
                name={names[wallet.id]}
                open={!saved.length && index === 0}
                signer={keys.signing}
                busy={!!progress}
                rejoin={() => setMode(wallet)}
              >
                <WalletHistory
                  client={client}
                  remote={wallet}
                  signer={keys.signing}
                  items={transactions[wallet.id]}
                />
              </RemoteWalletCard>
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
              confirm={(config, name) => {
                setMode(null)
                confirm(config, name)
              }}
            />
          )}
        </>
      )}
    </main>
  )
}
