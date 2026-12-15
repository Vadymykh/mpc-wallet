import { signingRequest } from './eip1559.ts'
import { updateTransactions, type Transaction } from './transactions.ts'
import { verifyCreation, type Creation } from '../mpc/creation.ts'
import { hexToBytes } from '@noble/hashes/utils.js'
import {
  encode,
  commitmentOf,
  manifestFor,
  sign,
  walletId,
  login,
  joinCommand,
  snapshot,
  enrollment,
  type Configuration,
  type Keys,
  type Wallet,
} from './protocol.ts'

/** Responses share a single command slot because errors have no request ID. */
type Pending = { id: string; reject: (error: Error) => void } & (
  | { kind: 'Preview' | 'WalletUpdated'; resolve: (wallet: Wallet) => void }
  | {
      kind: 'Transaction'
      request: ReturnType<typeof signingRequest>
      index: number
      signature: number[]
      resolve: () => void
    }
)

/** One authenticated connection with a single outstanding command. */
export class Coordinator {
  /** Enrollment bound to this connection. */
  private readonly keys: Keys
  /** Non-exportable signing handle. */
  private readonly key: CryptoKey
  /** Binary wallet channel. */
  private readonly socket: WebSocket
  /** Only an explicit join on this connection can authorize creation. */
  private readonly authorized = new Map<string, Configuration>()
  /** Command awaiting acknowledgement. */
  private pending?: Pending
  private timer?: ReturnType<typeof setTimeout>

  /** Authenticate, replay membership snapshots and then deliver live changes. */
  constructor(
    url: string,
    keys: Keys,
    key: CryptoKey,
    update: (w: Wallet) => void,
    ready: () => void,
    offline: (reason: string) => void,
    onCreation?: (session: Creation) => void,
    onTransactions?: (id: string, transactions: Transaction[]) => void,
  ) {
    this.keys = keys
    this.key = key
    const socket = (this.socket = new WebSocket(url))
    socket.binaryType = 'arraybuffer'
    let state: 'challenge' | 'sync' | 'ready' = 'challenge'
    // Create carries no nonce. Retain the last validated pending snapshot to verify it.
    const pendingWallets = new Map<string, Wallet>()
    const created = new Map<string, { memberCount: number; transactions: Transaction[] }>()
    const fail = (reason: string) => {
      this.close()
      offline(reason)
    }
    this.timer = setTimeout(() => fail('Coordinator connection timed out.'), 15000)
    socket.onclose = () => fail('Coordinator disconnected.')
    // Consent verification must finish before a later wallet event is processed.
    let queue = Promise.resolve()
    socket.onmessage = ({ data }) => {
      queue = queue
        .then(() => processFrame(data))
        .catch((error: Error) => {
          if (socket.onmessage) fail(error.message)
        })
    }
    /** Serialize coordinator events across asynchronous signatures and consent checks. */
    const processFrame = async (data: unknown) => {
      if (socket.readyState !== WebSocket.OPEN) return
      if (!(data instanceof ArrayBuffer) || data.byteLength > 2097152)
        throw new Error('Invalid coordinator frame.')
      const message = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data))
      if (typeof message?.Error === 'string') {
        if (!this.pending) return fail(message.Error)
        if (this.pending.kind === 'WalletUpdated') this.authorized.delete(this.pending.id)
        this.pending.reject(new Error(message.Error))
        this.finish()
        return
      }
      if (state === 'challenge') {
        state = 'sync'
        socket.send(encode(await login(keys, key, message.Challenge)))
        return
      }
      if (message === 'Synced') {
        clearTimeout(this.timer)
        state = 'ready'
        ready()
        return
      }
      if (message.Transaction) {
        const id = walletId(message.Transaction.wallet_id)
        const wallet = created.get(id)
        if (!wallet) throw new Error('Unexpected wallet transaction.')
        wallet.transactions = updateTransactions(
          wallet.transactions,
          wallet.memberCount,
          message.Transaction,
        )
        const pending = this.pending
        if (
          pending?.kind === 'Transaction' &&
          pending.id === id &&
          walletId(message.Transaction.request.id) === walletId(pending.request.id)
        ) {
          const { request, approvals } = message.Transaction
          if (
            walletId(request.digest) !== walletId(pending.request.digest) ||
            request.json !== pending.request.json ||
            !approvals.some(
              (approval: { wallet_index: number; signature: number[] }) =>
                approval.wallet_index === pending.index &&
                JSON.stringify(approval.signature) === JSON.stringify(pending.signature),
            )
          )
            throw new Error('Transaction acknowledgement mismatch.')
          pending.resolve()
          this.finish()
        }
        onTransactions?.(id, wallet.transactions)
        return
      }
      if (message.Create) {
        const [manifest] = message.Create
        const id = walletId(manifest.wallet_id)
        const prior = pendingWallets.get(id)
        const reviewed = this.authorized.get(id)
        if (!reviewed || !prior || prior.joined.length !== prior.members.length)
          throw new Error('Unexpected creation event.')
        this.authorized.delete(id)
        const session = await verifyCreation(reviewed, keys, message.Create)
        if (socket.readyState !== WebSocket.OPEN) return
        pendingWallets.delete(id)
        update({ ...prior, status: 'Creating' })
        onCreation?.(session)
        return
      }
      if (message.WalletUpdated || message.Preview) {
        const kind = message.Preview ? 'Preview' : 'WalletUpdated'
        const wallet = snapshot(message[kind], keys)
        if (kind === 'WalletUpdated') {
          if (!wallet.joined.some((i) => enrollment(wallet.members[i]) === enrollment(keys)))
            throw new Error('Unexpected membership update.')
          if (wallet.status === 'Pending') pendingWallets.set(wallet.id, wallet)
          else {
            pendingWallets.delete(wallet.id)
            this.authorized.delete(wallet.id)
          }
          if (wallet.status === 'Created' && !created.has(wallet.id))
            created.set(wallet.id, { memberCount: wallet.members.length, transactions: [] })
          update(wallet)
        }
        if (this.pending?.kind === kind && this.pending.id === wallet.id) {
          this.pending.resolve(wallet)
          this.finish()
        } else if (kind === 'Preview') throw new Error('Unexpected wallet preview.')
      }
    }
  }

  /** Request a private preview by wallet ID. */
  inspect(value: string) {
    const id = value.trim().toLowerCase().replace(/^0x/, '')
    if (!/^[a-f0-9]{64}$/.test(id)) throw new Error('Enter a 64-character hexadecimal wallet ID.')
    return new Promise<Wallet>((resolve, reject) =>
      this.send(
        { InspectWallet: Array.from(hexToBytes(id)) },
        { kind: 'Preview', id, resolve, reject },
      ),
    )
  }

  /** Wait for the coordinator to acknowledge membership. */
  async join(config: Configuration) {
    const reviewed = structuredClone(config)
    const command = await joinCommand(reviewed, this.keys, this.key)
    return new Promise<Wallet>((resolve, reject) => {
      this.send(command, { kind: 'WalletUpdated', id: reviewed.id, resolve, reject })
      this.authorized.set(reviewed.id, reviewed)
    })
  }

  /** Submit a new request with the member's explicit, wallet-bound approval. */
  async submit(config: Configuration, form: FormData) {
    const request = signingRequest(form)
    const manifest = manifestFor(config)
    const index = config.members.findIndex((member) => enrollment(member) === enrollment(this.keys))
    if (index < 0) throw new Error('Not a wallet participant.')
    const signature = await sign(this.key, [
      'mpc-wallet/v1/approve-transaction',
      commitmentOf(manifest),
      request,
    ])
    const command = {
      ApproveTransaction: {
        wallet_id: manifest.wallet_id,
        request,
        consent: { wallet_index: index, signature },
      },
    }
    return new Promise<void>((resolve, reject) =>
      this.send(command, {
        kind: 'Transaction',
        id: config.id,
        request,
        index,
        signature,
        resolve,
        reject,
      }),
    )
  }

  /** Reject any pending action on lock or disconnect. */
  close() {
    this.authorized.clear()
    this.socket.onclose = null
    this.socket.onmessage = null
    this.socket.close()
    this.pending?.reject(new Error('Connection closed.'))
    this.finish()
  }

  /** Reserve the reply slot until acknowledgement, rejection or disconnect. */
  private send(command: unknown, pending: Pending) {
    if (this.pending || this.socket.readyState !== WebSocket.OPEN)
      throw new Error('Coordinator unavailable or busy.')
    this.socket.send(encode(command))
    this.pending = pending
    this.timer = setTimeout(() => {
      pending.reject(new Error('Coordinator timed out. Reconnect to check the result.'))
      this.socket.close()
    }, 15000)
  }

  /** Release the outstanding command slot. */
  private finish() {
    clearTimeout(this.timer)
    this.pending = undefined
  }
}
