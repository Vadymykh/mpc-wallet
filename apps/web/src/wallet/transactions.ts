import { keccak_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import {
  bytes,
  commitmentOf,
  encode,
  manifestFor,
  verify,
  walletId,
  type Configuration,
  type Wallet,
} from './protocol.ts'
import { reviewTransfer, type signingRequest } from './eip1559.ts'
import type { Creation } from '../mpc/creation.ts'

/** Exact field order covered by the Rust approval transcript. */
export type Request = ReturnType<typeof signingRequest>
/** Canonical Rust SigningContext field order. */
type Context = {
  /** Attempt identifier. */
  nonce: number[]
  /** Key generation positions in session order. */
  wallet_indices: number[]
  /** Compressed SEC1 point. */
  public_key: number[]
  /** Precomputed digest. */
  digest: number[]
}
/** Authenticated quorum and attempt binding for a selected worker. */
export type SigningSession = Creation & { context: Context }

/** Authenticated approval history and current coordinator scheduling state. */
export type Transaction = {
  /** Request identifier within the wallet. */
  id: string
  /** Digest displayed as hexadecimal. */
  digest: string
  /** Immutable proposal including the original JSON string. */
  request: Request
  /** Normalized inputs only when independently matched to the digest. */
  review?: Record<string, string>
  /** Members whose approval signatures verified. */
  approvers: number[]
  /** Connected approvers reported by the coordinator. */
  ready: number[]
} & (
  | { status: 'Pending' }
  | { status: 'Signing'; context: Context }
  | { status: 'Signed'; signature: string }
)

/** Bind each approval to the entire wallet and immutable request. */
export function approvalTranscript(config: Configuration, request: Request) {
  return ['mpc-wallet/v1/approve-transaction', commitmentOf(manifestFor(config)), request]
}

/** Validate all approvals and signing inputs before presenting or acting on a snapshot. */
export async function readTransaction(
  wallet: Extract<Wallet, { status: 'Created' }>,
  event: unknown,
): Promise<Transaction> {
  const { request: raw, approvals, ready, status } = event as Record<string, unknown>
  const data = raw as Record<string, unknown>
  if (typeof data.json !== 'string' || new TextEncoder().encode(data.json).length > 65536)
    throw new Error('Invalid transaction description.')
  const description = JSON.parse(data.json)
  if (!description || typeof description !== 'object' || Array.isArray(description))
    throw new Error('Expected a transaction object.')
  const request = { id: bytes(data.id), digest: bytes(data.digest), json: data.json }
  const digest = walletId(request.digest)
  if (!Array.isArray(approvals) || !approvals.length || approvals.length > wallet.members.length)
    throw new Error('Invalid approval count.')
  const approvers = indices(
    approvals.map((a) => a.wallet_index),
    wallet.joined,
  )
  const transcript = approvalTranscript(wallet, request)
  await Promise.all(
    approvers.map((index, i) => verify(wallet.members[index], approvals[i].signature, transcript)),
  )
  const base = {
    id: walletId(request.id),
    digest,
    request,
    review: reviewTransfer(request.json, digest),
    approvers,
    ready: indices(ready, approvers),
  }
  if (status === 'Pending') return { ...base, status }
  if (
    !status ||
    typeof status !== 'object' ||
    Object.keys(status).length !== 1 ||
    approvers.length < wallet.threshold
  )
    throw new Error('Invalid signing status.')
  if ('Signing' in status) {
    const signing = status.Signing as Record<string, unknown>
    const context = {
      nonce: bytes(signing.nonce),
      wallet_indices: indices(signing.wallet_indices, approvers),
      public_key: bytes(signing.public_key, 33),
      digest: bytes(signing.digest),
    }
    if (
      context.wallet_indices.length !== wallet.threshold ||
      bytesToHex(Uint8Array.from(context.public_key)) !== wallet.publicKey ||
      walletId(context.digest) !== digest
    )
      throw new Error('Signing context mismatch.')
    return { ...base, status: 'Signing', context }
  }
  if ('Signed' in status) {
    const signature = Uint8Array.from(bytes(status.Signed, 65))
    const wasm = await import('../../wasm/signer_wasm.js')
    await wasm.default()
    if (
      !wasm.verify_signature(
        hexToBytes(wallet.publicKey),
        Uint8Array.from(request.digest),
        signature,
      )
    )
      throw new Error('Invalid threshold signature.')
    return { ...base, status: 'Signed', signature: bytesToHex(signature) }
  }
  throw new Error('Unknown transaction status.')
}

/** Map wallet positions to dense signer positions and commit to the exact attempt. */
export function signingSession(
  config: Configuration,
  context: Context,
  local: number,
): SigningSession {
  const manifest = manifestFor(config)
  const index = context.wallet_indices.indexOf(local)
  if (index < 0) throw new Error('Not selected for signing.')
  const commitment = keccak_256(
    encode(['mpc-wallet/v1/signing-session', commitmentOf(manifest), context]),
  )
  return {
    manifest,
    context,
    commitment: Array.from(commitment),
    index,
    members: context.wallet_indices.map((i) => config.members[i]),
  }
}

/** Preserve queue order and reject mutation of immutable inputs or final results. */
export function updateTransactions(current: Transaction[], next: Transaction) {
  const prior = current.find((tx) => tx.id === next.id)
  if (!prior) return [...current, next]
  if (
    prior.digest !== next.digest ||
    prior.request.json !== next.request.json ||
    prior.approvers.some((i) => !next.approvers.includes(i)) ||
    (prior.status === 'Signed' && (next.status !== 'Signed' || next.signature !== prior.signature))
  )
    throw new Error('Transaction request changed.')
  return current.map((tx) => (tx === prior ? next : tx))
}

/** Validate a distinct subset without sorting the session order. */
function indices(values: unknown, allowed: number[]): number[] {
  if (
    !Array.isArray(values) ||
    values.length > allowed.length ||
    new Set(values).size !== values.length ||
    !values.every((i) => allowed.includes(i))
  )
    throw new Error('Invalid transaction participants.')
  return values
}
