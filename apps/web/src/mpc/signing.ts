import { walletId } from '../wallet/protocol'
import type { Identity } from '../storage/vault'
import type { SigningSession } from '../transactions/protocol'
import type { SigningJob } from './signing.worker'

/** Own disposable signing workers for a single unlocked wallet connection. */
export class SigningAttempts {
  /** Cancellation by wallet and request, including queued requests across wallets. */
  private readonly active = new Map<string, () => void>()

  /** Start a selected attempt only after the coordinator client verifies local consent. */
  start(
    session: SigningSession,
    id: string,
    identity: Identity,
    url: string,
    warn: (reason: string) => void,
  ) {
    const key = walletId(session.manifest.wallet_id) + ':' + id
    if (this.active.has(key)) throw new Error('Overlapping signing attempts.')
    const worker = new Worker(new URL('./signing.worker.ts', import.meta.url), { type: 'module' })
    const finish = (verified: boolean) => {
      if (!this.active.delete(key)) return
      clearTimeout(timer)
      worker.terminate()
      if (!verified)
        warn('Signing could not be confirmed. Check the transaction status and rejoin if pending.')
    }
    const timer = setTimeout(() => finish(false), 315000)
    this.active.set(key, () => finish(true))
    worker.onerror = () => finish(false)
    worker.onmessage = ({ data }) => finish(data === 'verified')
    worker.postMessage({ session, identity, url } satisfies SigningJob)
  }

  /** Dispose all private state immediately on lock or wallet disconnect. */
  close() {
    for (const cancel of this.active.values()) cancel()
  }
}
