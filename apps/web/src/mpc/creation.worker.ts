//! One disposable worker for one reviewed creation. Private material stays here.
import { bytesToHex } from '@noble/hashes/utils.js'
import init, { assemble_primes, type Primes } from '../../wasm/signer_wasm.js'
import { reserveCreation, saveWallet, type Identity } from '../scripts/storage'
import { encode, type Configuration, walletId } from '../wallet/protocol'
import { authenticateCreation, type Creation } from './creation'
import { Engine } from './engine'
import { preparePrimes } from './primes'
import { ethereumAddress, Receipts } from './result'

/** The wallet connection authorizes start only after verifying all consents. */
export type Command =
  | { kind: 'prepare' }
  | { kind: 'start'; session: Creation; config: Configuration; identity: Identity; url: string }

/** Only public progress and the agreed public key leave this worker. */
export type Report =
  | { kind: 'primes'; count: number }
  | { kind: 'ready' | 'connecting' | 'auxiliary' | 'barrier' | 'keygen' | 'saving' }
  | { kind: 'receipts'; count: number }
  | { kind: 'verified'; publicKey: string }
  | { kind: 'error'; message: string }

/** Send a public status update to the dashboard. */
function report(message: Report) {
  postMessage(message)
}

/** Fresh single-use primes awaiting the verified roster. */
let prepared: Primes | undefined
self.onmessage = async ({ data }: MessageEvent<Command>) => {
  try {
    if (data.kind === 'prepare') {
      await init()
      prepared = await preparePrimes(assemble_primes, (count) => report({ kind: 'primes', count }))
      report({ kind: 'ready' })
      return
    }
    if (!prepared) throw new Error('Missing fresh primes.')
    self.onmessage = null
    const primes = prepared
    prepared = undefined
    await run(data, primes)
  } catch (e) {
    report({ kind: 'error', message: e instanceof Error ? e.message : 'Creation failed.' })
  }
}

/** Authenticate the MPC connection and process phase changes in wire order. */
async function run(
  { identity, config, session, url }: Extract<Command, { kind: 'start' }>,
  primes: Primes,
) {
  if (config.id !== walletId(session.manifest.wallet_id)) throw new Error('Session mismatch.')
  report({ kind: 'connecting' })
  const token = await reserveCreation(identity, config.id)
  const engine = new Engine(primes, session, identity)
  const receipts = new Receipts(session.members.length)
  const socket = new WebSocket(url + '/mpc')
  socket.binaryType = 'arraybuffer'
  let phase: 'challenge' | 'joining' | 'auxiliary' | 'barrier' | 'keygen' | 'receipts' = 'challenge'
  let localKey: string | undefined

  /** Encode binary JSON frames, failing instead of silently dropping writes on close. */
  function send(message: unknown) {
    const bytes = encode(message)
    if (socket.readyState !== WebSocket.OPEN || bytes.length > 2097152)
      throw new Error('Cannot deliver MPC message.')
    socket.send(bytes)
  }

  /** Persist the share before sending a signed storage confirmation. */
  async function advance() {
    const result = await engine.advance(send)
    if (result.kind === 'wait') return
    if (result.kind === 'auxiliary') {
      phase = 'barrier'
      report({ kind: 'barrier' })
      send(await engine.relay.auxiliaryComplete())
      return
    }
    report({ kind: 'saving' })
    const publicKey = bytesToHex(result.publicKey)
    receipts.check(publicKey)
    const address = ethereumAddress(engine.machine.uncompressed_public_key())
    const share = engine.machine.take_share() as Uint8Array<ArrayBuffer>
    try {
      await saveWallet(identity, token, { config, address, publicKey }, share)
    } finally {
      share.fill(0)
    }
    localKey = publicKey
    phase = 'receipts'
    send(await engine.relay.stored(result.publicKey))
  }

  /** Fail closed on unexpected barriers, stale messages or mismatched receipts. */
  async function processFrame(data: unknown) {
    if (!(data instanceof ArrayBuffer) || data.byteLength > 2097152)
      throw new Error('Invalid MPC frame.')
    const msg = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data))
    if (typeof msg?.Error === 'string') throw new Error(msg.Error)
    if (phase === 'challenge') {
      send(await authenticateCreation(session, identity.signing, msg.Challenge))
      phase = 'joining'
    } else if (phase === 'joining' && msg.Start === 'Auxiliary') {
      phase = 'auxiliary'
      report({ kind: 'auxiliary' })
      await advance()
    } else if (phase === 'barrier' && msg.Start === 'Keygen') {
      phase = 'keygen'
      report({ kind: 'keygen' })
      engine.startKeygen()
      await advance()
    } else if (msg.Relay && (phase === 'auxiliary' || phase === 'keygen' || phase === 'receipts')) {
      const receipt = await engine.receive(msg.Relay)
      if (receipt) receipts.accept(receipt.sender, receipt.publicKey)
      else await advance()
    } else throw new Error('Unexpected MPC event.')
    if (localKey) {
      report({ kind: 'receipts', count: receipts.count + 1 })
      if (receipts.complete) report({ kind: 'verified', publicKey: localKey })
    }
  }

  let queue = Promise.resolve()
  /** Stop processing queued frames when a message fails validation. */
  function fail(error: unknown) {
    if (!socket.onmessage) return
    socket.onmessage = null
    socket.onclose = null
    socket.close()
    report({
      kind: 'error',
      message: error instanceof Error ? error.message : 'MPC session failed.',
    })
  }
  socket.onmessage = ({ data }) => {
    queue = queue.then(() => (socket.onmessage ? processFrame(data) : undefined)).catch(fail)
  }
  socket.onclose = () => {
    void queue.then(() => {
      if (!localKey || !receipts.complete)
        fail(new Error('MPC connection closed before confirmation.'))
    })
  }
}
