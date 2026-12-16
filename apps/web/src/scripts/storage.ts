import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js'
import { openDB, type DBSchema } from 'idb'
import { generateKeys, restoreKeys } from './keys.ts'
import { deriveKeys, open, openJson, seal, sealJson } from './encryption.ts'
import { manifestFor, readManifest, type Configuration } from '../wallet/protocol.ts'

/** Unlocked handles. No password or plaintext share is retained. */
export type Identity = Awaited<ReturnType<typeof restoreKeys>> & {
  /** Local identity name. */
  alias: string
  /** Identifies this particular installation even after restoring the same backup. */
  generation: string
  /** Password-derived, non-exportable encryption keys. */
  storage: Awaited<ReturnType<typeof deriveKeys>>
}

/** Public wallet information accessible without decrypting the share. */
export type WalletDetails = {
  /** Canonical wallet configuration including its derivation nonce. */
  config: Configuration
  /** Compressed secp256k1 public key, in hex. */
  publicKey: string
  /** Ethereum address with 0x prefix. */
  address: string
}

/** An encrypted share is usable only after every signer confirms the same key. */
export type SavedWallet = WalletDetails & { confirmed: boolean }

/** Identity credentials encrypted separately from wallet records. */
type Account = {
  /** Random PBKDF2 salt, in hex. */
  salt: string
  /** Unique local installation. */
  generation: string
  /** Sealed private JWKs. */
  credentials: Uint8Array<ArrayBuffer>
}

/** Each wallet component has a distinct authenticated key. */
type Kind = 'name' | 'attempt' | 'signing' | 'details' | 'share'
type Location = [alias: string, kind: Kind, id: string]
type RecordBytes = Uint8Array<ArrayBuffer>

/** A single transaction can cover an identity and every associated record. */
interface Vault extends DBSchema {
  identities: { key: string; value: Account }
  records: { key: Location; value: RecordBytes }
}

const backupScope = ['mpc-wallet/backup/v2']
let connection: ReturnType<typeof openDB<Vault>> | undefined

/** Open lazily so the same module works on the page and in workers. */
function database() {
  return (connection ??= openDB<Vault>('mpc-wallet', 1, {
    upgrade(db) {
      db.createObjectStore('identities')
      db.createObjectStore('records')
    },
  }))
}

/** List locked identities without reading private material. */
export async function listAliases() {
  return (await database()).getAllKeys('identities')
}

/** Generate and atomically insert one identity, refusing alias collisions. */
export async function createIdentity(alias: string, password: string) {
  validateLabel(alias)
  if (password.length < 12) throw new Error('Invalid credentials.')
  const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
  const storage = await deriveKeys(password, salt)
  const credentials = await sealJson(storage.credentials, ['identity', alias], await generateKeys())
  return install(alias, salt, credentials, storage, [])
}

/** Authenticate the stored key pair and rebuild non-exportable handles. */
export async function unlockIdentity(alias: string, password: string): Promise<Identity> {
  const account = await (await database()).get('identities', alias)
  if (!account) throw new Error('Missing identity.')
  const storage = await deriveKeys(password, account.salt)
  return unlock(alias, account, storage)
}

/** Delete the identity and all names, shares and attempts together. */
export async function deleteIdentity(identity: Identity) {
  const { tx, records } = await checked(identity, 'readwrite')
  await Promise.all([
    tx.objectStore('identities').delete(identity.alias),
    records.delete(range(identity.alias)),
    tx.done,
  ])
}

/** Save a local label independently of worker writes to the same wallet. */
export async function saveWalletName(identity: Identity, id: string, name: string) {
  validateLabel(name)
  const location = key(identity, 'name', id)
  const data = await sealJson(identity.storage.wallets, location, name)
  const { tx, records } = await checked(identity, 'readwrite')
  await Promise.all([records.put(data, location), tx.done])
}

/** Return only public labels and wallet metadata to the dashboard. */
export async function listWallets(identity: Identity) {
  const { records, tx } = await checked(identity, 'readonly')
  const [labels, details] = await Promise.all(
    ['name', 'details'].map(async (kind) => {
      const scope = range(identity.alias, kind)
      const [keys, values] = await Promise.all([records.getAllKeys(scope), records.getAll(scope)])
      return keys.map((location, i) => ({ location, data: values[i] }))
    }),
  )
  await tx.done
  const names: Record<string, string> = {}
  const wallets: SavedWallet[] = []
  for (const { location, data } of labels) {
    const name = await openJson(identity.storage.wallets, location, data)
    validateLabel(name)
    names[location[2]] = name
  }
  for (const { location, data } of details) {
    wallets.push(
      readDetails(identity, location[2], await openJson(identity.storage.wallets, location, data)),
    )
  }
  return { names, wallets }
}

/** Atomically claim an ID before MPC. Only the winning worker receives the token. */
export async function reserveCreation(identity: Identity, id: string) {
  const location = key(identity, 'attempt', id)
  const token = crypto.randomUUID()
  const data = await sealJson(identity.storage.wallets, location, token)
  const { tx, records } = await checked(identity, 'readwrite')
  await Promise.all([records.add(data, location), tx.done])
  return token
}

/** Burn the signing nonce before connecting, even if the worker later aborts. */
export async function reserveSigning(identity: Identity, id: string, nonce: string) {
  validateId(id)
  const location = key(identity, 'signing', nonce)
  const data = await sealJson(identity.storage.wallets, location, id)
  const { tx, records } = await checked(identity, 'readwrite')
  await Promise.all([records.add(data, location), tx.done])
}

/** Commit metadata and the opaque CGGMP24 share once, before sending Stored. */
export async function saveWallet(
  identity: Identity,
  token: string,
  wallet: WalletDetails,
  share: RecordBytes,
) {
  const id = wallet.config.id
  const attempt = key(identity, 'attempt', id)
  const details = key(identity, 'details', id)
  const secret = key(identity, 'share', id)
  const value = readDetails(identity, id, { ...wallet, confirmed: false })
  if (!(share instanceof Uint8Array) || !share.length) throw new Error('Empty share.')
  const reservation = await (await database()).get('records', attempt)
  const storage = identity.storage.wallets
  if (!reservation || (await openJson(storage, attempt, reservation)) !== token)
    throw new Error('Invalid creation reservation.')
  const [metadata, ciphertext] = await Promise.all([
    sealJson(storage, details, value),
    seal(storage, secret, share),
  ])
  const { tx, records } = await checked(identity, 'readwrite')
  await Promise.all([records.add(metadata, details), records.add(ciphertext, secret), tx.done])
}

/** Promote a committed share only after authenticated receipts and coordinator agreement. */
export async function confirmWallet(
  identity: Identity,
  id: string,
  publicKey: string,
): Promise<SavedWallet> {
  const location = key(identity, 'details', id)
  const data = await (await database()).get('records', location)
  if (!data) throw new Error('Missing stored wallet.')
  const wallet = readDetails(identity, id, await openJson(identity.storage.wallets, location, data))
  if (wallet.publicKey !== publicKey) throw new Error('Wallet public key mismatch.')
  const confirmed = { ...wallet, confirmed: true }
  const ciphertext = await sealJson(identity.storage.wallets, location, confirmed)
  const { tx, records } = await checked(identity, 'readwrite')
  await Promise.all([records.put(ciphertext, location), tx.done])
  return confirmed
}

/** Worker-only operation. The caller clears the returned bytes after use. */
export async function loadShare(identity: Identity, id: string) {
  const location = key(identity, 'share', id)
  const { tx, records } = await checked(identity, 'readonly')
  const details = key(identity, 'details', id)
  const [data, metadata] = await Promise.all([records.get(location), records.get(details)])
  await tx.done
  if (!data || !metadata) throw new Error('Missing wallet share.')
  const wallet = readDetails(
    identity,
    id,
    await openJson(identity.storage.wallets, details, metadata),
  )
  if (!wallet.confirmed) throw new Error('Wallet creation is unconfirmed.')
  return open(identity.storage.wallets, location, data)
}

/** Seal a consistent snapshot including pending and failed creation attempts. */
export async function exportIdentity(identity: Identity) {
  const { account, tx, records } = await checked(identity, 'readonly')
  const scope = range(identity.alias)
  const [keys, values] = await Promise.all([
    records.getAllKeys(scope),
    records.getAll(scope),
    tx.done,
  ])
  const archive = {
    alias: identity.alias,
    credentials: bytesToHex(account.credentials),
    records: keys.map(([, kind, id], i) => ({ kind, id, data: bytesToHex(values[i]) })),
  }
  const ciphertext = await sealJson(identity.storage.credentials, backupScope, archive)
  return new Blob([hexToBytes(account.salt), ciphertext], { type: 'application/octet-stream' })
}

/** Authenticate the entire archive before attempting a single atomic restore. */
export async function importIdentity(file: Blob, password: string) {
  const salt = bytesToHex(new Uint8Array(await file.slice(0, 16).arrayBuffer()))
  const storage = await deriveKeys(password, salt)
  const data = new Uint8Array(await file.slice(16).arrayBuffer())
  const archive = (await openJson(storage.credentials, backupScope, data)) as Record<
    string,
    unknown
  >
  validateLabel(archive.alias)
  if (typeof archive.credentials !== 'string' || !Array.isArray(archive.records))
    throw new Error('Invalid backup.')
  const entries = archive.records.map(({ kind, id, data }) => {
    if (
      !['name', 'attempt', 'signing', 'details', 'share'].includes(kind) ||
      typeof data !== 'string'
    )
      throw new Error('Invalid record.')
    validateId(id)
    return { kind, id, data: hexToBytes(data) }
  })
  return install(archive.alias, salt, hexToBytes(archive.credentials), storage, entries)
}

/** Validate each restored record and refuse partial or duplicate wallet data. */
async function install(
  alias: string,
  salt: string,
  credentials: RecordBytes,
  storage: Identity['storage'],
  entries: { kind: Kind; id: string; data: RecordBytes }[],
) {
  const account = { salt, credentials, generation: crypto.randomUUID() }
  const identity = await unlock(alias, account, storage)
  const included = new Set(entries.map(({ kind, id }) => kind + id))
  for (const { kind, id, data } of entries) {
    const location = key(identity, kind, id)
    if (kind === 'share') {
      if (!included.has('details' + id) || !included.has('attempt' + id))
        throw new Error('Incomplete wallet.')
      const share = await open(storage.wallets, location, data)
      share.fill(0)
      if (!share.length) throw new Error('Invalid share.')
    } else {
      const value = await openJson(storage.wallets, location, data)
      if (kind === 'details') {
        if (!included.has('share' + id)) throw new Error('Missing share.')
        readDetails(identity, id, value)
      } else if (kind === 'name') validateLabel(value)
      else if (typeof value !== 'string' || !value) throw new Error('Invalid reservation.')
    }
  }
  const db = await database()
  const tx = db.transaction(['identities', 'records'], 'readwrite', { durability: 'strict' })
  await Promise.all([
    tx.objectStore('identities').add(account, alias),
    ...entries.map(({ kind, id, data }) => tx.objectStore('records').add(data, [alias, kind, id])),
    tx.done,
  ])
  return identity
}

/** Restore only the key handles needed while unlocked. */
async function unlock(
  alias: string,
  account: Account,
  storage: Identity['storage'],
): Promise<Identity> {
  const jwks = await openJson(storage.credentials, ['identity', alias], account.credentials)
  return { alias, generation: account.generation, storage, ...(await restoreKeys(jwks)) }
}

/** Check freshness inside the transaction. Never await Web Crypto while it is live. */
async function checked<M extends 'readonly' | 'readwrite'>(identity: Identity, mode: M) {
  const db = await database()
  const tx = db.transaction(['identities', 'records'], mode, { durability: 'strict' })
  const account = await tx.objectStore('identities').get(identity.alias)
  if (account?.generation !== identity.generation) throw new Error('Identity changed.')
  return { account, tx, records: tx.objectStore('records') }
}

/** Compound key prefix for one identity or one kind of record. */
function range(alias: string, kind?: string) {
  const prefix = kind ? [alias, kind] : [alias]
  return IDBKeyRange.bound(prefix, [...prefix, []])
}

/** Bind every ciphertext to the identity, record type and wallet. */
function key(identity: Identity, kind: Kind, id: string): Location {
  validateId(id)
  return [identity.alias, kind, id]
}

/** Reject malformed wallet IDs before using them as keys. */
function validateId(id: unknown): asserts id is string {
  if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id)) throw new Error('Invalid wallet ID.')
}

/** Match both local naming fields. */
function validateLabel(label: unknown): asserts label is string {
  if (typeof label !== 'string' || !label.trim() || label.length > 48)
    throw new Error('Invalid name.')
}

/** Recheck signer membership and canonical wallet derivation when loading metadata. */
function readDetails(identity: Identity, id: string, value: unknown): SavedWallet {
  const { config, publicKey, address, confirmed } = value as SavedWallet
  const verified = readManifest(manifestFor(config), config.nonce, identity.publicKeys)
  if (
    typeof confirmed !== 'boolean' ||
    verified.id !== id ||
    typeof publicKey !== 'string' ||
    !/^0[23][0-9a-f]{64}$/.test(publicKey) ||
    typeof address !== 'string' ||
    !/^0x[0-9a-fA-F]{40}$/.test(address)
  )
    throw new Error('Invalid wallet details.')
  return { config: verified, publicKey, address, confirmed }
}
