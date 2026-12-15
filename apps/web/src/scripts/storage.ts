import { generateKeys, restoreKeys } from './keys'
import { encryptRecord, decryptRecord } from './encryption'

/** Each demo alias has an independent encrypted localStorage entry. */
const prefix = 'mpc-wallet:demo:v1:'

/** Return public aliases without opening any encrypted records. */
export function listAliases() {
  try {
    return Object.keys(localStorage)
      .filter((key) => key.startsWith(prefix))
      .map((key) => key.slice(prefix.length))
      .sort()
  } catch {
    return null
  }
}

/** Store salt, nonce and authenticated ciphertext together under the alias. */
export async function createIdentity(alias: string, password: string) {
  const name = prefix + alias
  const identity = {
    description: alias,
    privateKeys: await generateKeys(),
    wallets: {},
  }
  const restored = await restoreKeys(identity.privateKeys)
  const record = await encryptRecord(name, password, JSON.stringify(identity))
  if (localStorage.getItem(name) !== null) throw new Error('Alias already exists.')
  localStorage.setItem(name, record)
  return restored
}

/** Authenticate the alias and password before restoring identity keys. */
export async function unlockIdentity(alias: string, password: string) {
  const name = prefix + alias
  const record = localStorage.getItem(name)
  if (!record) throw new Error('Missing identity.')
  const identity = await decryptRecord(name, password, record)
  if (!identity || typeof identity !== 'object' || !('privateKeys' in identity))
    throw new Error('Invalid identity.')
  return restoreKeys(identity.privateKeys)
}
