//! Execute one authorized signing attempt without exporting the share or intermediate secrets.
import { bytesToHex } from '@noble/hashes/utils.js'
import init, { Signing, Action } from '../../wasm/signer_wasm.js'
import { loadShare, reserveSigning, type Identity } from '../scripts/storage'
import { encode, walletId, sign, bytes } from '../wallet/protocol'
import type { SigningSession } from '../wallet/transactions'
import { SessionEnvelopes } from './envelope'
import { Receipts } from './result'

/** Inputs supplied once by the authenticated wallet channel. */
export type SigningJob = { session: SigningSession; identity: Identity; url: string }

self.onmessage = ({ data }: MessageEvent<SigningJob>) => {
  self.onmessage = null
  void run(data).catch(() => postMessage('failed'))
}

/** Authenticate the session and advance only after signed, ordered peer messages. */
async function run({ session, identity, url }: SigningJob) {
  const { manifest, commitment, index, context, members } = session
  const id = walletId(manifest.wallet_id)
  await init()
  await reserveSigning(identity, id, walletId(context.nonce))
  const share = await loadShare(identity, id)
  let machine: Signing
  try {
    machine = new Signing(share, Uint8Array.from(commitment), index, JSON.stringify(context))
  } finally {
    share.fill(0)
  }
  const relay = new SessionEnvelopes(session, identity)
  const receipts = new Receipts(members.length)
  const socket = new WebSocket(url + '/mpc')
  socket.binaryType = 'arraybuffer'
  let phase: 'challenge' | 'joining' | 'signing' | 'confirming' = 'challenge'
  let queue = Promise.resolve()
  /** Send binary JSON only over the active session. */
  function send(message: unknown) {
    if (socket.readyState !== WebSocket.OPEN) throw new Error('Disconnected.')
    socket.send(encode(message))
  }
  /** Keep private round bytes in this worker until they have been encrypted. */
  async function advance() {
    for (;;) {
      const step = machine.proceed()
      const { action, recipient } = step
      const data = step.take_data()
      if (action === Action.Receive) return
      if (action === Action.Complete) {
        receipts.check(bytesToHex(data))
        phase = 'confirming'
        send(await relay.signed(data))
        return
      }
      try {
        if (action === Action.Broadcast) send(await relay.round('Signing', 'Broadcast', data))
        else if (action === Action.Private && recipient !== undefined)
          send(await relay.round('Signing', recipient, data))
        else throw new Error('Invalid signing step.')
      } finally {
        data.fill(0)
      }
    }
  }
  /** Require matching results from all selected peers, including early receipts. */
  async function processFrame(data: unknown) {
    if (!(data instanceof ArrayBuffer) || data.byteLength > 2097152)
      throw new Error('Invalid frame.')
    const msg = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data))
    if (phase === 'challenge') {
      const signature = await sign(identity.signing, [
        'mpc-wallet/v1/session-authentication',
        commitment,
        index,
        bytes(msg.Challenge),
      ])
      send({ manifest, purpose: { Signing: context }, session_index: index, signature })
      phase = 'joining'
    } else if (phase === 'joining' && msg.Start === 'Signing') {
      phase = 'signing'
      await advance()
    } else if ((phase === 'signing' || phase === 'confirming') && msg.Relay) {
      const message = await relay.receive('Signing', msg.Relay)
      if (message.kind === 'signed') receipts.accept(message.sender, message.signature)
      else if (message.kind === 'round' && phase === 'signing') {
        try {
          machine.receive(message.id, message.sender, message.delivery === 'private', message.bytes)
        } finally {
          message.bytes.fill(0)
        }
        await advance()
      } else throw new Error('Unexpected signing message.')
    } else throw new Error('Unexpected signing event.')
    if (phase === 'confirming' && receipts.complete) finish('verified')
  }
  /** Report only public completion, never worker exceptions or decrypted inputs. */
  function finish(result: 'verified' | 'failed') {
    if (!socket.onmessage) return
    socket.onmessage = null
    socket.onclose = null
    socket.close()
    postMessage(result)
  }
  socket.onmessage = ({ data }) => {
    queue = queue
      .then(() => (socket.onmessage ? processFrame(data) : undefined))
      .catch(() => finish('failed'))
  }
  socket.onclose = () => {
    void queue.then(() => finish('failed'))
  }
}
