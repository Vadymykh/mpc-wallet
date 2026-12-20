import { reviewTransfer, signingRequest } from '../transactions/eip1559.ts'
import {
  approvalTranscript,
  readTransaction,
  signingSession,
  updateTransactions,
  type SigningSession,
  type Request,
  type Transaction,
} from '../transactions/protocol.ts'
import { verifyCreation, type Creation } from '../mpc/creation.ts'
import { hexToBytes } from '@noble/hashes/utils.js'
import {
  encode,
  manifestFor,
  readManifest,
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
      request: Request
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
    onSigning?: (session: SigningSession, requestId: string) => void,
  ) {
    this.keys = keys
    this.key = key
    const socket = (this.socket = new WebSocket(url))
    socket.binaryType = 'arraybuffer'
    let state: 'challenge' | 'sync' | 'ready' = 'challenge'
    // Check creation events against the last reviewed pending wallet.
    const pendingWallets = new Map<string, Wallet>()
    const created = new Map<
      string,
      {
        config: Extract<Wallet, { status: 'Created' }>
        transactions: Transaction[]
        authorized: Set<string>
      }
    >()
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
        const tx = await readTransaction(wallet.config, message.Transaction)
        if (socket.readyState !== WebSocket.OPEN) return
        wallet.transactions = updateTransactions(wallet.transactions, tx)
        const pending = this.pending
        if (
          pending?.kind === 'Transaction' &&
          pending.id === id &&
          tx.id === walletId(pending.request.id) &&
          tx.ready.includes(pending.index)
        ) {
          if (
            tx.digest !== walletId(pending.request.digest) ||
            tx.request.json !== pending.request.json ||
            !message.Transaction.approvals.some(
              (a: { wallet_index: number; signature: number[] }) =>
                a.wallet_index === pending.index &&
                JSON.stringify(a.signature) === JSON.stringify(pending.signature),
            )
          )
            throw new Error('Transaction acknowledgement mismatch.')
          wallet.authorized.add(tx.id)
          pending.resolve()
          this.finish()
        }
        const local = wallet.config.members.findIndex((m) => enrollment(m) === enrollment(keys))
        // A replayed approval is never consent to participate on this connection.
        if (
          tx.status === 'Signing' &&
          wallet.authorized.delete(tx.id) &&
          tx.context.wallet_indices.includes(local)
        ) {
          onSigning?.(signingSession(wallet.config, tx.context, local), tx.id)
        } else if (!tx.ready.includes(local) || tx.status === 'Signed')
          wallet.authorized.delete(tx.id)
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
          const prior = created.get(wallet.id)
          if (prior && (wallet.status !== 'Created' || wallet.publicKey !== prior.config.publicKey))
            throw new Error('Wallet public key changed.')
          if (wallet.status === 'Created' && !prior)
            created.set(wallet.id, { config: wallet, transactions: [], authorized: new Set() })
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
    return this.authorize(config, signingRequest(form))
  }

  /** Reuse the exact peer proposal only after independently matching the digest. */
  async approve(config: Configuration, tx: Transaction) {
    if (tx.status !== 'Pending' || !reviewTransfer(tx.request.json, walletId(tx.request.digest)))
      throw new Error('Cannot approve this transaction.')
    return this.authorize(config, structuredClone(tx.request))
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

  /** Submit and approve use the same signed command and acknowledgement. */
  private async authorize(config: Configuration, request: Request) {
    const manifest = manifestFor(config)
    const reviewed = readManifest(manifest, this.keys)
    const index = reviewed.members.findIndex((member) => enrollment(member) === enrollment(this.keys))
    const signature = await sign(this.key, approvalTranscript(reviewed, request))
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
