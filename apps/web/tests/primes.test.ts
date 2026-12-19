import assert from 'node:assert/strict'
import test from 'node:test'
import { preparePrimes } from '../src/mpc/primes.ts'

/** Control completion order without waiting minutes for real safe primes. */
function simulateWorkers(t: test.TestContext) {
  const workers: Search[] = []
  class Search {
    terminated = false
    onmessage!: (event: { data: Uint8Array }) => void
    onerror!: () => void

    constructor() {
      workers.push(this)
    }

    terminate() {
      this.terminated = true
    }
  }
  const original = Object.getOwnPropertyDescriptor(globalThis, 'Worker')
  Object.defineProperty(globalThis, 'Worker', { configurable: true, value: Search })
  t.after(() => {
    if (original) Object.defineProperty(globalThis, 'Worker', original)
    else Reflect.deleteProperty(globalThis, 'Worker')
  })
  t.mock.getter(navigator, 'hardwareConcurrency', () => 2)
  return workers
}

test('two searches overlap and all four results are consumed once and cleared', async (t) => {
  const workers = simulateWorkers(t)
  const counts: number[] = []
  const result = preparePrimes(
    (values) => values.map((value) => value[0]),
    (count) => counts.push(count),
  )
  assert.equal(workers.length, 2)
  const primes = [1, 2, 3, 4].map((n) => Uint8Array.of(n))
  for (const index of [1, 2, 0, 3]) {
    workers[index].onmessage({ data: primes[index] })
    await Promise.resolve()
  }
  assert.deepEqual(await result, [2, 3, 1, 4])
  assert.deepEqual(counts, [1, 2, 3, 4])
  assert.ok(primes.every((prime) => prime[0] === 0))
  assert.ok(workers.every((worker) => worker.terminated))
})

test('a failed search stops its peers and clears partial results', async (t) => {
  const workers = simulateWorkers(t)
  const result = preparePrimes(() => assert.fail(), () => {})
  const prime = Uint8Array.of(42)
  workers[0].onmessage({ data: prime })
  await Promise.resolve()
  workers[1].onerror()
  await assert.rejects(result, /Safe prime generation failed/)
  assert.equal(prime[0], 0)
  assert.ok(workers.every((worker) => worker.terminated))
})
