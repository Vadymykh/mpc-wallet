import {
  confirmWallet,
  saveWalletName,
  type Identity,
  type SavedWallet,
} from '../scripts/storage.ts'
import type { Coordinator } from '../wallet/coordinator'
import { walletId, type Configuration, type Wallet } from '../wallet/protocol.ts'
import type { Creation } from './creation'
import type { Command, Report } from './creation.worker'

/** Visible stages of a single creation attempt. */
export type Stage =
  Exclude<Report, { kind: 'error' | 'verified' }> | { kind: 'waiting' | 'finalizing' }

/** Dashboard notifications scoped to one attempt. */
type Callbacks = {
  /** Display the current phase or completed units. */
  progress: (stage: Stage) => void
  /** Reveal a confirmed, locally saved wallet. */
  complete: (wallet: SavedWallet) => void
  /** Show a terminal error after disposing of worker state. */
  failed: (message: string) => void
}

/** Own one worker from local preparation through both independent confirmations. */
export class Attempt {
  /** Isolate secret state and synchronous computations from the UI thread. */
  private readonly worker = new Worker(new URL('./creation.worker.ts', import.meta.url), {
    type: 'module',
  })
  /** Reviewed configuration used to authorize the session. */
  private readonly config: Configuration
  /** Unlocked handles for this signer. */
  private readonly identity: Identity
  /** Wallet socket URL used to derive the MPC endpoint. */
  private readonly url: string
  /** Dashboard actions for this attempt. */
  private readonly callbacks: Callbacks
  /** Public key from the final wallet snapshot. */
  private coordinatorKey?: string
  /** Local public key backed by all peer receipts. */
  private verifiedKey?: string
  /** Readiness can only follow successful preparation. */
  private state: 'preparing' | 'joining' | 'running' | 'confirming' | 'closed' = 'preparing'
  /** Allow 15 seconds beyond the coordinator’s five-minute creation window. */
  private deadline?: ReturnType<typeof setTimeout>

  /** Prepare before sending any signed readiness command. */
  constructor(
    config: Configuration,
    name: string,
    client: Coordinator,
    identity: Identity,
    url: string,
    callbacks: Callbacks,
  ) {
    this.callbacks = callbacks
    this.config = config
    this.identity = identity
    this.url = url
    this.worker.onerror = () => this.fail('The creation worker stopped unexpectedly.')
    this.worker.onmessage = async ({ data }: MessageEvent<Report>) => {
      if (this.state === 'closed') return
      try {
        if (data.kind === 'error') return this.fail(data.message)
        if (data.kind === 'verified') {
          this.verifiedKey = data.publicKey
          this.finish()
          return
        }
        callbacks.progress(data)
        if (data.kind === 'ready' && this.state === 'preparing') {
          await saveWalletName(identity, config.id, name)
          if (this.state !== 'preparing') return
          this.state = 'joining'
          await client.join(config)
          if (this.state === 'joining') callbacks.progress({ kind: 'waiting' })
        }
      } catch (e) {
        this.fail(e instanceof Error ? e.message : 'Could not join wallet.')
      }
    }
    this.worker.postMessage({ kind: 'prepare' } satisfies Command)
  }

  /** The coordinator client has verified the exact manifest and every consent. */
  start(session: Creation) {
    if (this.state !== 'joining' || walletId(session.manifest.wallet_id) !== this.config.id) return
    this.state = 'running'
    this.deadline = setTimeout(
      () => this.fail('Creation timed out. Check the wallet status before retrying.'),
      315000,
    )
    this.worker.postMessage({
      kind: 'start',
      session,
      identity: this.identity,
      config: this.config,
      url: this.url,
    } satisfies Command)
  }

  /** Wallet and MPC channels can deliver their final messages in either order. */
  update(wallet: Wallet) {
    if (this.state === 'closed' || wallet.id !== this.config.id) return
    if (wallet.status === 'Failed') this.fail('Creation failed. Use a fresh wallet ID.')
    if (wallet.status === 'Created') {
      if (this.state !== 'running' && this.state !== 'confirming')
        return this.fail('This wallet has already been created.')
      this.coordinatorKey = wallet.publicKey
      this.finish()
    }
  }

  /** Terminate synchronous WASM work even during a long prime search. */
  close() {
    this.state = 'closed'
    clearTimeout(this.deadline)
    this.worker.terminate()
  }

  /** Persist confirmation only when both channels agree on our saved share. */
  private finish() {
    if (this.state !== 'running') return
    if (this.verifiedKey === undefined || this.coordinatorKey === undefined) return
    if (this.verifiedKey !== this.coordinatorKey)
      return this.fail('Coordinator and peers reported different wallet keys.')
    this.state = 'confirming'
    this.callbacks.progress({ kind: 'finalizing' })
    this.worker.terminate()
    void confirmWallet(this.identity, this.config.id, this.verifiedKey).then(
      (wallet) => {
        if (this.state === 'confirming') {
          this.close()
          this.callbacks.complete(wallet)
        }
      },
      () => this.fail('Unable to confirm the saved wallet.'),
    )
  }

  /** Discard all volatile attempt material on failure. */
  private fail(reason: string) {
    if (this.state === 'closed') return
    this.close()
    this.callbacks.failed(reason)
  }
}
