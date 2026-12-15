import { bytesToHex } from '@noble/hashes/utils.js'
import { keccak_256 } from '@noble/hashes/sha3.js'

/** Derive the Ethereum address from the validated uncompressed SEC1 point. */
export function ethereumAddress(point: Uint8Array) {
  if (point.length !== 65 || point[0] !== 4) throw new Error('Invalid wallet point.')
  return '0x' + bytesToHex(keccak_256(point.subarray(1)).subarray(12))
}

/** Require one matching signed storage receipt from every other signer, even early arrivals. */
export class Receipts {
  /** Authenticated participant indices excluding ourselves. */
  private readonly peers = new Set<number>()
  /** First public key observed locally or from a peer. */
  private key?: string
  /** Number of distinct peer receipts required. */
  private readonly required: number
  /** Include our own signer in the roster size. */
  constructor(count: number) {
    this.required = count - 1
  }
  /** Record the key only after authenticating the sender and its index. */
  accept(sender: number, publicKey: Uint8Array) {
    if (this.peers.has(sender)) throw new Error('Duplicate storage receipt.')
    this.check(bytesToHex(publicKey))
    this.peers.add(sender)
  }
  /** Compare the local result with early and subsequent receipts. */
  check(key: string) {
    if (this.key !== undefined && this.key !== key)
      throw new Error('Signers reported different wallet keys.')
    this.key = key
  }
  /** Verified peer receipts so far. */
  get count() {
    return this.peers.size
  }
  /** Whether every peer has acknowledged storage. */
  get complete() {
    return this.count === this.required
  }
}
