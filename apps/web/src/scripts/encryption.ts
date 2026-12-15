const encoder = new TextEncoder()

/** Encode the v1 salt, nonce and authenticated ciphertext as base64. */
export async function encryptRecord(name: string, password: string, json: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const key = await deriveKey(password, salt)
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(name) },
    key,
    encoder.encode(json),
  )
  const record = new Uint8Array(28 + ciphertext.byteLength)
  record.set(salt)
  record.set(iv, 16)
  record.set(new Uint8Array(ciphertext), 28)
  return btoa(String.fromCharCode(...record))
}

/** Authenticate and decode a demo record, then clear the byte buffer. */
export async function decryptRecord(name: string, password: string, encoded: string) {
  const record = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0))
  if (record.length < 44) throw new Error('Missing or incomplete identity.')
  const key = await deriveKey(password, record.subarray(0, 16))
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: record.subarray(16, 28),
      additionalData: encoder.encode(name),
    },
    key,
    record.subarray(28),
  )
  try {
    return JSON.parse(new TextDecoder().decode(plaintext)) as unknown
  } finally {
    new Uint8Array(plaintext).fill(0)
  }
}

/** Derive a non-exportable encryption key for one record. */
async function deriveKey(password: string, salt: Uint8Array<ArrayBuffer>) {
  if (!password) throw new Error('A password is required.')
  const material = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, [
    'deriveKey',
  ])
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', iterations: 600_000, salt },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}
