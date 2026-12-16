import { bytes, encode, sign, verify } from '../wallet/protocol.ts'
import type { Creation } from './creation.ts'
import { open, seal } from './hpke.ts'

/** Only these phases accept round messages during MPC. */
type Phase = 'Auxiliary' | 'Keygen' | 'Signing'
/** Rust serializes private routing metadata alongside the encrypted round. */
type Destination = 'Broadcast' | { Private: { recipient: number; encapsulated_key: number[] } }
/** Signed wire payloads for the MPC protocol. */
type Payload =
  | 'AuxiliaryComplete'
  | { Signed: { signature: number[] } }
  | { Stored: { public_key: number[] } }
  | { Round: { phase: Phase; destination: Destination; bytes: string } }

/** Authenticate and encrypt one session's traffic, with counters spanning both phases. */
export class SessionEnvelopes {
  /** Locally authorized signer order and session binding. */
  private readonly session: Creation
  /** Non-exportable Ed25519 and X25519 handles. */
  private readonly keys: { signing: CryptoKey; encryption: CryptoKey }
  /** Highest authenticated sequence per peer. Private traffic can leave gaps. */
  private readonly received: number[]
  /** Sequence zero is reserved. */
  private sent = 0
  /** Preserve delivery order across asynchronous cryptographic operations. */
  private incoming = Promise.resolve()
  /** Private encryption must not let subsequent broadcasts overtake it. */
  private outgoing = Promise.resolve()

  /** Start fresh counters for a new attempt. */
  constructor(session: Creation, keys: { signing: CryptoKey; encryption: CryptoKey }) {
    this.session = structuredClone(session)
    this.keys = keys
    this.received = session.members.map(() => 0)
  }

  /** Encrypt directed messages before signing. Broadcast must be explicit. */
  round(phase: Phase, destination: 'Broadcast' | number, plaintext: Uint8Array) {
    const data = plaintext.slice()
    return this.send(async () => {
      if (destination === 'Broadcast') return { Round: { phase, destination, bytes: base64(data) } }
      const peer = this.session.members[destination]
      if (!Number.isInteger(destination) || !peer || destination === this.session.index)
        throw new Error('Invalid private recipient.')
      const { encapsulated_key, ciphertext } = await seal(peer.encryption, data)
      return {
        Round: {
          phase,
          destination: { Private: { recipient: destination, encapsulated_key } },
          bytes: base64(ciphertext),
        },
      }
    })
  }

  /** Notify the coordinator that local auxiliary generation is complete. */
  auxiliaryComplete() {
    return this.send(() => 'AuxiliaryComplete')
  }

  /** Sign the compressed public key after the share has been saved. */
  stored(publicKey: Uint8Array) {
    const public_key = Array.from(publicKey)
    return this.send(() => ({ Stored: { public_key: compressedKey(public_key) } }))
  }

  /** Report the verified compact signature for peer agreement. */
  signed(signature: Uint8Array) {
    const compact = bytes(Array.from(signature), 64)
    return this.send(() => ({ Signed: { signature: compact } }))
  }

  /** Authenticate a relay before returning plaintext or a peer storage receipt. */
  receive(phase: Phase, envelope: unknown) {
    const message = structuredClone(envelope)
    const result = this.incoming.then(() => this.read(phase, message))
    this.incoming = result.then(
      () => {},
      () => {},
    )
    return result
  }

  /** Allocate sequence numbers in call order and enforce the coordinator frame limit. */
  private send(build: () => Payload | Promise<Payload>) {
    const result = this.outgoing.then(async () => {
      const { commitment: session_commitment, index: sender } = this.session
      const payload = await build()
      const sequence = this.sent + 1
      if (!Number.isSafeInteger(sequence)) throw new Error('Sequence overflow.')
      const signature = await sign(
        this.keys.signing,
        transcript(session_commitment, sender, sequence, payload),
      )
      const envelope = { session_commitment, sender, sequence, payload, signature }
      if (encode(envelope).length > 2097152) throw new Error('Envelope exceeds frame limit.')
      this.sent = sequence
      return envelope
    })
    this.outgoing = result.then(
      () => {},
      () => {},
    )
    return result
  }

  /** Verify the Rust transcript and reject replays even across phase changes. */
  private async read(phase: Phase, message: unknown) {
    const { members, index, commitment } = this.session
    const { session_commitment, sender, sequence, payload, signature } = message as Record<
      string,
      unknown
    >
    if (bytes(session_commitment).some((b, i) => b !== commitment[i]))
      throw new Error('Wrong session.')
    if (
      typeof sender !== 'number' ||
      !Number.isInteger(sender) ||
      !members[sender] ||
      sender === index
    )
      throw new Error('Invalid sender.')
    if (
      typeof sequence !== 'number' ||
      !Number.isSafeInteger(sequence) ||
      sequence <= this.received[sender]
    )
      throw new Error('Invalid or replayed sequence.')
    const body = decodePayload(payload, phase, index)
    await verify(members[sender], signature, transcript(commitment, sender, sequence, body))
    this.received[sender] = sequence
    if ('Signed' in body)
      return { kind: 'signed' as const, sender, signature: Uint8Array.from(body.Signed.signature) }
    if ('Stored' in body)
      return { kind: 'stored' as const, sender, publicKey: Uint8Array.from(body.Stored.public_key) }
    const { destination, bytes: encoded } = body.Round
    const wire = unbase64(encoded)
    const data =
      destination === 'Broadcast'
        ? wire
        : await open(
            members[index].encryption,
            this.keys.encryption,
            Uint8Array.from(destination.Private.encapsulated_key),
            wire,
          )
    return {
      kind: 'round' as const,
      sender,
      id: BigInt(sequence) * BigInt(members.length) + BigInt(sender),
      delivery: destination === 'Broadcast' ? ('broadcast' as const) : ('private' as const),
      bytes: data,
    }
  }
}

/** Rebuild Rust struct order independently of JSON property order. */
function decodePayload(value: unknown, phase: Phase, index: number): Exclude<Payload, string> {
  if (!value || typeof value !== 'object' || Object.keys(value).length !== 1)
    throw new Error('Invalid relay payload.')
  if ('Signed' in value && phase === 'Signing')
    return { Signed: { signature: bytes((value.Signed as Record<string, unknown>).signature, 64) } }
  if ('Stored' in value && phase === 'Keygen') {
    const stored = value.Stored as Record<string, unknown>
    return { Stored: { public_key: compressedKey(stored.public_key) } }
  }
  if (!('Round' in value)) throw new Error('Unexpected relay payload.')
  const round = value.Round as Record<string, unknown>
  if (round.phase !== phase || typeof round.bytes !== 'string' || round.bytes.length > 2097152)
    throw new Error('Invalid phase or round data.')
  const route = round.destination as { Private?: Record<string, unknown> } | 'Broadcast'
  let destination: Destination
  if (route === 'Broadcast') destination = route
  else {
    if (route?.Private?.recipient !== index) throw new Error('Wrong private recipient.')
    destination = {
      Private: { recipient: index, encapsulated_key: bytes(route.Private.encapsulated_key) },
    }
  }
  return { Round: { phase, destination, bytes: round.bytes } }
}

/** Require the compressed SEC1 wire format. */
function compressedKey(value: unknown) {
  const key = bytes(value, 33)
  if (key[0] !== 2 && key[0] !== 3) throw new Error('Invalid compressed key.')
  return key
}

/** Match protocol::Envelope's domain separator and tuple order. */
function transcript(commitment: number[], sender: number, sequence: number, payload: Payload) {
  return ['mpc-wallet/v1/envelope', commitment, sender, sequence, payload]
}

/** Encode standard padded base64 without spreading a whole frame on the stack. */
function base64(data: Uint8Array) {
  let binary = ''
  for (let i = 0; i < data.length; i += 8192)
    binary += String.fromCharCode(...data.subarray(i, i + 8192))
  return btoa(binary)
}

/** Reject alternate encodings that would change the signed transcript in Rust. */
function unbase64(value: string) {
  const binary = atob(value)
  if (btoa(binary) !== value) throw new Error('Non-canonical round bytes.')
  return Uint8Array.from(binary, (c) => c.charCodeAt(0))
}
