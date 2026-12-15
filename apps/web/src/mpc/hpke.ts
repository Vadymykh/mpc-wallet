import { CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core'
import { Chacha20Poly1305 } from '@hpke/chacha20poly1305'
import { hexToBytes } from '@noble/hashes/utils.js'

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Chacha20Poly1305(),
})
const info = new TextEncoder().encode('mpc-wallet/v1/private-round')

/** Use a fresh base-mode HPKE context and empty AAD for each peer message. */
export async function seal(recipient: string, plaintext: Uint8Array) {
  const recipientPublicKey = await suite.kem.deserializePublicKey(hexToBytes(recipient))
  const { enc, ct } = await suite.seal({ recipientPublicKey, info }, plaintext)
  return { encapsulated_key: Array.from(new Uint8Array(enc)), ciphertext: new Uint8Array(ct) }
}

/** Supply the enrolled public component so HPKE never needs to export the private key. */
export async function open(
  recipient: string,
  privateKey: CryptoKey,
  enc: Uint8Array,
  ciphertext: Uint8Array,
) {
  const publicKey = await suite.kem.deserializePublicKey(hexToBytes(recipient))
  return new Uint8Array(
    await suite.open({ recipientKey: { publicKey, privateKey }, enc, info }, ciphertext),
  )
}
