import { hexToBytes } from '@noble/hashes/utils.js'

type Binary = Uint8Array<ArrayBuffer>
const encoder = new TextEncoder()

/** Derive independent non-exportable keys for credentials/backups and wallet records. */
export async function deriveKeys(password: string, salt: string) {
  if (!password || !/^[0-9a-f]{32}$/.test(salt)) throw new Error('Invalid credentials.')
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ])
  const bits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000, salt: hexToBytes(salt) },
      material,
      512,
    ),
  )
  try {
    const [credentials, wallets] = await Promise.all(
      [bits.subarray(0, 32), bits.subarray(32)].map((raw) =>
        crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']),
      ),
    )
    return { credentials, wallets }
  } finally {
    bits.fill(0)
  }
}

/** Prefix AES-GCM ciphertext with a fresh IV and authenticate its storage location. */
export async function seal(key: CryptoKey, location: string[], data: Binary) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(JSON.stringify(location)) },
    key,
    data,
  )
  const result = new Uint8Array(12 + cipher.byteLength)
  result.set(iv)
  result.set(new Uint8Array(cipher), 12)
  return result
}

/** Authenticate before releasing any plaintext. */
export async function open(key: CryptoKey, location: string[], record: Binary) {
  if (!(record instanceof Uint8Array) || record.length < 28) throw new Error('Invalid record.')
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: record.subarray(0, 12),
        additionalData: encoder.encode(JSON.stringify(location)),
      },
      key,
      record.subarray(12),
    ),
  )
}

/** Clear serialized plaintext after sealing JSON. */
export async function sealJson(key: CryptoKey, location: string[], value: unknown) {
  const data = encoder.encode(JSON.stringify(value))
  try {
    return await seal(key, location, data)
  } finally {
    data.fill(0)
  }
}

/** Keep serialized plaintext only for the duration of decoding. */
export async function openJson(key: CryptoKey, location: string[], record: Binary) {
  const data = await open(key, location, record)
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data)) as unknown
  } finally {
    data.fill(0)
  }
}
