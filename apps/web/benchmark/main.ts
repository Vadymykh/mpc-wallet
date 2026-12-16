import { configure, manifestFor, type Configuration, type Keys } from '../src/wallet/protocol'
import type { Command, Report } from './worker'

const log = document.querySelector('pre')!
const buttons = document.querySelectorAll('button')
const elapsed = document.querySelector('output')!
let workers: Worker[] = []
let started = 0
let clock = 0

/** Only publish timings and public protocol outcomes. */
function record(text: string) {
  const line = ((performance.now() - started) / 1000).toFixed(2) + ' s   ' + text
  log.textContent += line + '\n'
  console.log(line)
}

/** Drop every WASM instance, including on manual cancellation or failure. */
function finish(message: string) {
  for (const worker of workers) worker.terminate()
  workers = []
  clearInterval(clock)
  elapsed.textContent = ((performance.now() - started) / 1000).toFixed(1) + ' s'
  record(message)
  document.body.dataset.done = message
  for (const button of buttons) button.disabled = button.id === 'stop'
}

/** Simulate a relay for three independent workers, routing only signed envelopes. */
function run(full: boolean) {
  const identities = new Map<Worker, Keys>()
  const consents: unknown[] = []
  const results = new Map<Worker, string>()
  const times: number[] = []
  let ordered: Worker[] = []
  let config: Configuration
  const auxiliary = new Set<Worker>()
  let privateRounds = 0
  let broadcasts = 0
  let primeBarrier = 0
  let keygenStart = 0
  log.textContent = ''
  delete document.body.dataset.done
  for (const button of buttons) button.disabled = button.id !== 'stop'
  started = performance.now()
  clock = window.setInterval(() => {
    elapsed.textContent = ((performance.now() - started) / 1000).toFixed(1) + ' s'
  }, 100)
  record(full ? 'Starting 2-of-3 creation' : 'Starting three parallel prime sets')
  /** Deliver a barrier or setup command to all workers. */
  function all(command: Command) {
    for (const worker of workers) worker.postMessage(command)
  }
  /** Keep roster indices independent of worker launch order. */
  function receive(worker: Worker, message: Report) {
    switch (message.kind) {
      case 'identity':
        identities.set(worker, message.keys)
        if (identities.size === 3) {
          config = configure([...identities.values()], 2)
          ordered = config.members.map((m) =>
            workers.find((w) => identities.get(w)?.signing === m.signing)!,
          )
          all({ kind: 'join', config })
        }
        break
      case 'consent':
        consents.push(message.consent)
        if (consents.length === 3) all({ kind: 'start', event: [manifestFor(config), consents] })
        break
      case 'primes':
        times.push(message.ms)
        record(
          'Worker ' +
            (workers.indexOf(worker) + 1) +
            ' · primes ' +
            message.ms.toFixed(1) +
            ' ms · WASM ' +
            message.memory +
            ' bytes',
        )
        if (times.length === 3) {
          primeBarrier = performance.now()
          record('Median prime set ' + times.sort((a, b) => a - b)[1].toFixed(1) + ' ms')
          if (!full) finish('Prime benchmark complete')
          else {
            record('Starting auxiliary generation')
            all({ kind: 'auxiliary' })
          }
        }
        break
      case 'send': {
        const { envelope } = message
        if (typeof envelope.payload === 'string' || !('Round' in envelope.payload))
          throw new Error('Unexpected envelope')
        const destination = envelope.payload.Round.destination
        if (destination === 'Broadcast') broadcasts++
        else privateRounds++
        const recipients =
          destination === 'Broadcast'
            ? workers.filter((w) => w !== worker)
            : [ordered[destination.Private.recipient]]
        for (const peer of recipients)
          peer.postMessage({ kind: 'relay', envelope } satisfies Command)
        break
      }
      case 'auxiliary':
        auxiliary.add(worker)
        if (auxiliary.size === 3) {
          keygenStart = performance.now()
          record(
            'Auxiliary complete · ' +
              (keygenStart - primeBarrier).toFixed(1) +
              ' ms after last prime set',
          )
          all({ kind: 'keygen' })
        }
        break
      case 'complete':
        results.set(worker, message.publicKey)
        record('Validated share · WASM ' + message.memory + ' bytes')
        if (results.size === 3) {
          if (
            new Set(results.values()).size !== 1 ||
            !/^0[23][a-f0-9]{64}$/.test(message.publicKey) ||
            !privateRounds ||
            !broadcasts
          )
            throw new Error('Creation checks failed')
          record(
            'Keygen ' +
              (performance.now() - keygenStart).toFixed(1) +
              ' ms · ' +
              privateRounds +
              ' private · ' +
              broadcasts +
              ' broadcast',
          )
          record('Shared public key ' + message.publicKey)
          finish('Three validated shares · public keys agree')
        }
        break
      case 'error':
        finish('Failed · ' + message.message)
    }
  }
  try {
    for (let i = 0; i < 3; i++) {
      const worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' })
      workers.push(worker)
      worker.onerror = (e) => {
        if (workers.includes(worker)) finish('Worker failed · ' + e.message)
      }
      worker.onmessage = ({ data }: MessageEvent<Report>) => {
        if (!workers.includes(worker)) return
        try {
          receive(worker, data)
        } catch (e) {
          finish('Failed · ' + (e as Error).message)
        }
      }
    }
    all({ kind: full ? 'enroll' : 'primes' })
  } catch (e) {
    finish('Failed · ' + (e as Error).message)
  }
}

document.querySelector('#primes')!.addEventListener('click', () => run(false))
document.querySelector('#creation')!.addEventListener('click', () => run(true))
document.querySelector('#stop')!.addEventListener('click', () => finish('Cancelled'))
