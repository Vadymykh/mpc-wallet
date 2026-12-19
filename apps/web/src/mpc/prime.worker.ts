import init, { generate_prime } from '../../wasm/signer_wasm.js'

/** Transfer one fresh prime directly to the creation worker, then exit. */
async function generate() {
  try {
    await init()
    const prime = generate_prime()
    self.postMessage(prime, { transfer: [prime.buffer] })
  } catch {
    self.postMessage(null)
  } finally {
    self.close()
  }
}

void generate()
