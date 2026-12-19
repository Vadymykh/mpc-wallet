import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { assemble_primes, generate_prime, initSync } from '../wasm/signer_wasm.js'

test('WASM prime generation fails closed when Web Crypto cannot supply entropy', async (t) => {
  const module = await readFile(new URL('../wasm/signer_wasm_bg.wasm', import.meta.url))
  initSync({ module })
  const entropy = t.mock.method(crypto, 'getRandomValues', () => {
    throw new Error('Entropy unavailable')
  })
  assert.throws(() => generate_prime(), WebAssembly.RuntimeError)
  assert.ok(entropy.mock.callCount() > 0)
})

test('WASM refuses incomplete or repeated worker outputs', async () => {
  const module = await readFile(new URL('../wasm/signer_wasm_bg.wasm', import.meta.url))
  initSync({ module })
  assert.throws(() => assemble_primes([]), /Expected four primes/)
  const repeated = new Uint8Array(192).fill(255)
  assert.throws(() => assemble_primes(Array(4).fill(repeated)), /Invalid prime set/)
})
