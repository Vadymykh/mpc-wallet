import { keccak_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import type { PublicKeys } from '../scripts/keys.ts'

/** Public identity accepted by the enrollment form. */
export type Keys = PublicKeys

/** Encode both enrollment keys without including an alias or private fields. */
export function enrollment(keys: Keys) {
  return 'mpc1:' + keys.signing + ':' + keys.encryption
}

/** Decode a public pair and reject reuse of either key. */
export function participant(value: string, members: Keys[]): Keys {
  const match = /^mpc1:([a-f0-9]{64}):([a-f0-9]{64})$/.exec(value.trim().toLowerCase())
  if (!match) throw new Error('Paste the full enrollment string starting with mpc1:.')
  const [, signing, encryption] = match
  if (members.some((m) => m.signing === signing || m.encryption === encryption))
    throw new Error('A participant already uses one of these keys.')
  if (members.length >= 16) throw new Error('A wallet supports up to 16 participants.')
  return { signing, encryption }
}

/** Public configuration pinned at review. */
export type Configuration = {
  /** Hexadecimal wallet ID. */
  id: string
  /** Public uniqueness input. */
  nonce: number[]
  /** Signers in canonical key order. */
  members: Keys[]
  /** Required number of signatures. */
  threshold: number
}

/** Coordinator membership snapshot. */
export type Wallet = Configuration & {
  /** Indices of registered participants. */
  joined: number[]
} & ({ status: 'Pending' | 'Creating' | 'Failed' } | { status: 'Created'; publicKey: string })

/** Encode the compact JSON used by the Rust protocol. */
export function encode(value: unknown) {
  return new TextEncoder().encode(JSON.stringify(value))
}

/** Require an exact byte array before converting untrusted JSON. */
export function bytes(value: unknown, length = 32) {
  if (
    !Array.isArray(value) ||
    value.length !== length ||
    !value.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
  )
    throw new Error('Invalid coordinator data.')
  return value as number[]
}

/** Decode the wire ID for wallet lookups. */
export function walletId(value: unknown) {
  return bytesToHex(Uint8Array.from(bytes(value)))
}

/** Convert public keys in Rust serialization order. */
function identity(keys: Keys) {
  return {
    signing: Array.from(hexToBytes(keys.signing)),
    encryption: Array.from(hexToBytes(keys.encryption)),
  }
}

/** Derive the same canonical ID as Manifest::derive. */
export function configure(
  roster: Keys[],
  threshold: number,
  nonce = Array.from(crypto.getRandomValues(new Uint8Array(32))),
): Configuration {
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > roster.length)
    throw new Error('Invalid threshold.')
  const members: Keys[] = []
  for (const keys of roster) members.push(participant(enrollment(keys), members))
  members.sort((a, b) => (a.signing < b.signing ? -1 : 1))
  const id = bytesToHex(
    keccak_256(encode(['mpc-wallet/v1/wallet', threshold, members.map(identity), bytes(nonce)])),
  )
  return { id, members, threshold, nonce }
}

/** Re-derive the wallet ID and verify signer order and local membership. */
export function readManifest(manifest: unknown, nonce: unknown, keys: Keys): Configuration {
  const { version, wallet_id, threshold, signers } = manifest as Record<string, unknown>
  if (
    version !== 1 ||
    !Array.isArray(signers) ||
    signers.length > 16 ||
    typeof threshold !== 'number'
  )
    throw new Error('Invalid manifest.')
  const roster = signers.map((s) => ({
    signing: bytesToHex(Uint8Array.from(bytes(s.signing))),
    encryption: bytesToHex(Uint8Array.from(bytes(s.encryption))),
  }))
  const config = configure(roster, threshold, bytes(nonce))
  if (
    config.id !== walletId(wallet_id) ||
    roster.some((m, i) => m.signing !== config.members[i].signing) ||
    !roster.some((m) => enrollment(m) === enrollment(keys))
  )
    throw new Error('Wallet configuration mismatch.')
  return config
}

/** Validate a coordinator snapshot before displaying wallet state. */
export function snapshot(data: unknown, keys: Keys): Wallet {
  const { nonce, manifest, joined, status } = data as Record<string, unknown>
  const config = readManifest(manifest, nonce, keys)
  if (
    !Array.isArray(joined) ||
    new Set(joined).size !== joined.length ||
    !joined.every((i) => Number.isInteger(i) && i >= 0 && i < config.members.length)
  )
    throw new Error('Invalid membership.')
  if (status && typeof status === 'object' && 'Created' in status) {
    const { public_key } = status.Created as Record<string, unknown>
    const publicKey = bytesToHex(Uint8Array.from(bytes(public_key, 33)))
    if (!/^0[23]/.test(publicKey)) throw new Error('Invalid wallet public key.')
    return { ...config, joined, status: 'Created', publicKey }
  }
  if (status !== 'Pending' && status !== 'Creating' && status !== 'Failed')
    throw new Error('Unknown wallet phase.')
  return { ...config, joined, status }
}

/** Produce an Ed25519 signature over a scoped protocol transcript. */
export async function sign(key: CryptoKey, transcript: unknown) {
  return Array.from(new Uint8Array(await crypto.subtle.sign('Ed25519', key, encode(transcript))))
}

/** Bind both enrollment keys to the connection challenge. */
export async function login(keys: Keys, key: CryptoKey, challenge: unknown) {
  const who = identity(keys)
  return {
    identity: who,
    signature: await sign(key, ['mpc-wallet/v1/login', who, bytes(challenge)]),
  }
}

/** Verify a peer signature over a locally reconstructed transcript. */
export async function verify(signer: Keys, signature: unknown, transcript: unknown) {
  const raw = Uint8Array.from(bytes(signature, 64))
  const key = await crypto.subtle.importKey('raw', hexToBytes(signer.signing), 'Ed25519', false, [
    'verify',
  ])
  if (!(await crypto.subtle.verify('Ed25519', key, raw, encode(transcript))))
    throw new Error('Invalid signer signature.')
}

/** Serialize exactly the fields committed by the Rust manifest. */
export function manifestFor({ members, id, threshold }: Configuration) {
  return {
    version: 1,
    wallet_id: Array.from(hexToBytes(id)),
    threshold,
    signers: members.map(identity),
  }
}

/** The creation session is bound to the complete canonical manifest. */
export function commitmentOf(manifest: ReturnType<typeof manifestFor>) {
  return Array.from(keccak_256(encode(manifest)))
}

/** Consent always binds the entire manifest and the join scope. */
export function joinTranscript(commitment: number[]) {
  return ['mpc-wallet/v1/join-wallet', commitment, null]
}

/** Sign consent to join the reviewed wallet and signal readiness on this connection. */
export async function joinCommand(config: Configuration, keys: Keys, key: CryptoKey) {
  const { members, nonce } = config
  const wallet_index = members.findIndex((m) => enrollment(m) === enrollment(keys))
  if (wallet_index < 0) throw new Error('Not a wallet participant.')
  const manifest = manifestFor(config)
  const signature = await sign(key, joinTranscript(commitmentOf(manifest)))
  return { JoinWallet: { nonce, manifest, consent: { wallet_index, signature } } }
}
