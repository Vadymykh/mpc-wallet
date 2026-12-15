/** Hex-encoded public enrollment keys, or null for an old UUID demo. */
export type PublicKeys = { signing: string; encryption: string } | null

/** Export private JWKs only for inclusion in the encrypted identity record. */
export async function generateKeys() {
  const signing = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
  const encryption = await crypto.subtle.generateKey('X25519', true, ['deriveBits'])
  return {
    signing: await crypto.subtle.exportKey('jwk', signing.privateKey),
    encryption: await crypto.subtle.exportKey('jwk', encryption.privateKey),
  }
}

/** Restore non-exportable private keys and separate public data for the UI. */
export async function restoreKeys(keys: unknown) {
  if (!keys || typeof keys !== 'object' || !('signing' in keys) || !('encryption' in keys))
    throw new Error('Missing identity keys.')
  const { signing, encryption } = keys
  if (
    typeof signing === 'string' &&
    signing.startsWith('mock-') &&
    typeof encryption === 'string' &&
    encryption.startsWith('mock-')
  )
    return { publicKeys: null }

  const ed = await restoreKey(signing, 'Ed25519')
  const x = await restoreKey(encryption, 'X25519')
  return {
    publicKeys: { signing: ed.hex, encryption: x.hex },
    signing: ed.key,
    encryption: x.key,
  }
}

/** Import a private OKP key and format its raw 32-byte public component. */
async function restoreKey(value: unknown, curve: 'Ed25519' | 'X25519') {
  if (
    !value ||
    typeof value !== 'object' ||
    !('d' in value) ||
    typeof value.d !== 'string' ||
    !('x' in value) ||
    typeof value.x !== 'string' ||
    !/^[\w-]{43}$/.test(value.x)
  )
    throw new Error('Invalid key pair.')
  const usage = curve === 'Ed25519' ? 'sign' : 'deriveBits'
  const key = await crypto.subtle.importKey('jwk', value as JsonWebKey, curve, false, [usage])
  const raw = atob(value.x.replaceAll('-', '+').replaceAll('_', '/'))
  const hex = Array.from(raw, (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')
  return { key, hex }
}
