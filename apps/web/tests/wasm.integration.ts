import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { generate_primes, initSync } from '../wasm/signer_wasm.js'

test('WASM prime generation fails closed when Web Crypto cannot supply entropy', async (t) => {
  const module = await readFile(new URL('../wasm/signer_wasm_bg.wasm', import.meta.url))
  initSync({ module })
  const entropy = t.mock.method(crypto, 'getRandomValues', () => {
    throw new Error('Entropy unavailable')
  })
  assert.throws(() => generate_primes(), WebAssembly.RuntimeError)
  assert.ok(entropy.mock.callCount() > 0)
})
