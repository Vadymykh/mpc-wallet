import { bytesToHex } from '@noble/hashes/utils.js'
import { generateKeys, restoreKeys } from '../src/identity/keys'
import { verifyCreation } from '../src/mpc/creation'
import { Engine } from '../src/mpc/engine'
import type { SessionEnvelopes } from '../src/mpc/envelope'
import { joinCommand, type Configuration, type Keys } from '../src/wallet/protocol'
import init, { generate_primes } from '../wasm/signer_wasm.js'

/** Commands passed to an isolated, disposable benchmark signer. */
export type Command =
  | { kind: 'primes' | 'enroll' | 'auxiliary' | 'keygen' }
  | { kind: 'join'; config: Configuration }
  | { kind: 'start'; event: unknown }
  | { kind: 'relay'; envelope: unknown }

/** Public measurements and authenticated envelopes are the only worker outputs. */
export type Report =
  | { kind: 'identity'; keys: Keys }
  | { kind: 'consent'; consent: unknown }
  | { kind: 'primes'; ms: number; memory: number }
  | { kind: 'send'; envelope: Awaited<ReturnType<SessionEnvelopes['round']>> }
  | { kind: 'auxiliary' }
  | { kind: 'complete'; publicKey: string; memory: number }
  | { kind: 'error'; message: string }

/** Send no diagnostic data derived from private inputs. */
function report(message: Report) {
  postMessage(message)
}

let identity: { publicKeys: Keys; signing: CryptoKey; encryption: CryptoKey }
let config: Configuration
let engine: Engine
let memory: WebAssembly.Memory

/** Exclude module loading, identity setup and network scheduling from prime time. */
async function primes() {
  memory = (await init()).memory
  const start = performance.now()
  const result = generate_primes()
  report({ kind: 'primes', ms: performance.now() - start, memory: memory.buffer.byteLength })
  return result
}

/** Drive the local machine until it blocks or completes a phase. */
async function advance() {
  const step = await engine.advance((envelope) => report({ kind: 'send', envelope }))
  if (step.kind === 'auxiliary') return report(step)
  if (step.kind === 'complete') {
    engine.machine.free()
    report({
      kind: 'complete',
      publicKey: bytesToHex(step.publicKey),
      memory: memory.buffer.byteLength,
    })
  }
}

/** Keep ephemeral private keys, the prime set and the share inside this worker. */
async function handle(command: Command) {
  switch (command.kind) {
    case 'primes':
      ;(await primes()).free()
      return
    case 'enroll': {
      const { publicKeys, signing, encryption } = await restoreKeys(await generateKeys())
      if (!publicKeys || !signing || !encryption) throw new Error('Identity creation failed')
      identity = { publicKeys, signing, encryption }
      return report({ kind: 'identity', keys: publicKeys })
    }
    case 'join': {
      config = command.config
      const { JoinWallet } = await joinCommand(config, identity.publicKeys, identity.signing)
      return report({ kind: 'consent', consent: JoinWallet.consent })
    }
    case 'start': {
      const session = await verifyCreation(config, identity.publicKeys, command.event)
      engine = new Engine(await primes(), session, identity)
      return
    }
    case 'auxiliary':
      return advance()
    case 'relay': {
      if (await engine.receive(command.envelope)) throw new Error('Unexpected receipt')
      return advance()
    }
    case 'keygen':
      engine.startKeygen()
      return advance()
  }
}

let queue = Promise.resolve()
self.onmessage = ({ data }: MessageEvent<Command>) => {
  queue = queue
    .then(() => handle(data))
    .catch((error: unknown) => {
      report({
        kind: 'error',
        message: error instanceof Error ? error.message : 'Protocol failure',
      })
      self.close()
    })
}
