import { RLP } from '@ethereumjs/rlp'
import { keccak_256 } from '@noble/hashes/sha3.js'
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js'

/** Derive both the review description and the unsigned type-2 digest from one form snapshot. */
export function signingRequest(form: FormData) {
  return { id: Array.from(crypto.getRandomValues(new Uint8Array(32))), ...encodeTransfer(form) }
}

/** Display only normalized EIP-1559 fields whose recomputed digest matches the request. */
export function reviewTransfer(json: string, digest: string) {
  try {
    const data = JSON.parse(json)
    if (
      data.type !== 2 ||
      !Array.isArray(data.accessList) ||
      data.accessList.length !== 0 ||
      Object.keys(data).length !== 10
    )
      return
    const form = new FormData()
    for (const name of [
      'to',
      'chainId',
      'nonce',
      'maxPriorityFeePerGas',
      'maxFeePerGas',
      'gas',
      'value',
      'data',
    ]) {
      const value = data[name]
      if (typeof value !== 'string' && !Number.isSafeInteger(value)) return
      form.set(name, String(value))
    }
    const transfer = encodeTransfer(form)
    if (bytesToHex(Uint8Array.from(transfer.digest)) === digest)
      return Object.fromEntries(form) as Record<string, string>
  } catch {
    // Arbitrary digest requests remain visible but cannot be approved here.
  }
}

/** Encode the only transaction shape supported for browser approval. */
function encodeTransfer(form: FormData) {
  const chainId = integer(form, 'chainId', 64)
  const nonce = integer(form, 'nonce', 64)
  const priority = integer(form, 'maxPriorityFeePerGas', 128)
  const fee = integer(form, 'maxFeePerGas', 128)
  const gas = integer(form, 'gas', 64)
  const value = integer(form, 'value', 256)
  const to = form.get('to')
  const data = form.get('data')
  if (!chainId) throw new Error('Chain ID must be positive.')
  if (gas < 21000n) throw new Error('Gas limit must be at least 21000.')
  if (priority > fee) throw new Error('Priority fee cannot exceed the maximum fee.')
  if (typeof to !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(to))
    throw new Error('Enter a 20-byte recipient address.')
  if (typeof data !== 'string' || data.length > 65536 || !/^0x([0-9a-fA-F]{2})*$/.test(data))
    throw new Error('Enter hex data as complete bytes within the request size limit.')

  const json = JSON.stringify(
    {
      type: 2,
      chainId,
      nonce,
      gas,
      value: value.toString(),
      maxFeePerGas: fee,
      maxPriorityFeePerGas: priority,
      to,
      data,
      accessList: [],
    },
    (_, n) =>
      typeof n === 'bigint' ? (n <= Number.MAX_SAFE_INTEGER ? Number(n) : n.toString()) : n,
  )
  if (json.length > 65536) throw new Error('Transaction JSON exceeds 64 KiB.')
  const payload = RLP.encode([
    chainId,
    nonce,
    priority,
    fee,
    gas,
    hexToBytes(to.slice(2)),
    value,
    hexToBytes(data.slice(2)),
    [],
  ])
  const digest = keccak_256(concatBytes(Uint8Array.of(2), payload))
  return {
    digest: Array.from(digest),
    json,
  }
}

/** Enforce the unsigned widths of Alloy's transaction fields before encoding. */
function integer(form: FormData, name: string, bits: number) {
  const raw = form.get(name)
  if (typeof raw !== 'string' || raw.length > 78 || !/^[0-9]+$/.test(raw))
    throw new Error(`Enter a non-negative integer for ${name}.`)
  const value = BigInt(raw)
  if (value >= 1n << BigInt(bits)) throw new Error(`${name} exceeds ${bits} bits.`)
  return value
}
