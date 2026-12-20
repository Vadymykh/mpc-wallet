import { SigningAttempts } from '../mpc/signing'
import type { Transaction } from '../transactions/protocol'
import { useEffect, useState, useRef } from 'react'
import { listWallets, type Identity, type SavedWallet } from '../storage/vault'
import { type Configuration, type Wallet } from '../wallet/protocol'
import { Coordinator } from '../wallet/coordinator'
import { Attempt, type Stage } from '../mpc/attempt'

const url =
  import.meta.env.VITE_COORDINATOR_URL ||
  (import.meta.env.DEV
    ? `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/v1/wallets/ws`
    : 'ws://127.0.0.1:8080/v1/wallets/ws')

/** Own the coordinator and its creation and signing workers for one unlocked identity. */
export function useWalletSession(identity: Identity) {
  const { publicKeys: keys, signing } = identity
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
  }, [keys, signing, attempt, identity, Coordinator])
  /** One dedicated worker per explicit review, cancelled on lock or disconnect. */
  function confirm(config: Configuration, name: string) {
    if (!client || active.current) return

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

  return {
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
    reconnect: () => retry((current) => current + 1),
  }
}
