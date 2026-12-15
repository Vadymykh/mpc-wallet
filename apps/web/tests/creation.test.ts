import 'fake-indexeddb/auto'
import assert from 'node:assert/strict'
import test from 'node:test'
import { hexToBytes } from '@noble/hashes/utils.js'
import { Attempt } from '../src/mpc/attempt.ts'
import { Receipts, ethereumAddress } from '../src/mpc/result.ts'
import { createIdentity, listWallets, reserveCreation, saveWallet } from '../src/scripts/storage.ts'
import { configure, manifestFor, snapshot } from '../src/wallet/protocol.ts'

/** Public secp256k1 generator test vector. */
const point = hexToBytes(
  '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
)
const publicKey = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const address = '0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'

test('derive the Ethereum address from the coordinates only', () => {
  assert.equal(ethereumAddress(point), address)
  assert.throws(() => ethereumAddress(hexToBytes(publicKey)))
})

test('early and late authenticated receipts must each match the local key', () => {
  const receipts = new Receipts(3)
  receipts.accept(1, hexToBytes(publicKey))
  assert.equal(receipts.complete, false)
  assert.throws(() => receipts.accept(1, hexToBytes(publicKey)))
  assert.throws(() => receipts.check('03' + publicKey.slice(2)))
  receipts.check(publicKey)
  assert.throws(() => receipts.accept(2, hexToBytes('03' + publicKey.slice(2))))
  receipts.accept(2, hexToBytes(publicKey))
  assert.equal(receipts.complete, true)
})

/** Replace only expensive worker computation to test UI lifecycle and real storage. */
class TestWorker {
  static last: TestWorker
  messages: unknown[] = []
  terminated = false
  constructor() {
    TestWorker.last = this
  }
  postMessage(data: unknown) {
    this.messages.push(data)
  }
  terminate() {
    this.terminated = true
  }
  emit(data: unknown) {
    return this.onmessage({ data })
  }
}
Object.defineProperty(globalThis, 'Worker', { value: TestWorker })

const a = await createIdentity('Alice', 'test password')
const b = await createIdentity('Bob', 'test password')

/** Start a new local attempt with an observable readiness command. */
function prepare() {
  const config = configure([a.publicKeys, b.publicKeys], 2)
  const manifest = manifestFor(config)
  const joins: string[] = []
  const client = {
    async join(wallet) {
      joins.push(wallet.id)
    },
  }
  const finished = Promise.withResolvers()
  const attempt = new Attempt(config, 'Test', client, a, 'ws://localhost', {
    progress: () => {},
    complete: finished.resolve,
    failed: finished.reject,
  })
  const created = snapshot(
    {
      manifest,
      nonce: config.nonce,
      joined: [0, 1],
      status: { Created: { public_key: Array.from(hexToBytes(publicKey)) } },
    },
    a.publicKeys,
  )
  return {
    attempt,
    config,
    manifest,
    joins,
    worker: TestWorker.last,
    created,
    finished: finished.promise,
  }
}

test('cancelling preparation cannot signal readiness, even after a late worker response', async () => {
  const { attempt, worker, joins } = prepare()
  assert.deepEqual(worker.messages, [{ kind: 'prepare' }])
  await worker.emit({ kind: 'primes', count: 3 })
  assert.deepEqual(joins, [])
  attempt.close()
  await worker.emit({ kind: 'ready' })
  assert.deepEqual(joins, [])
  assert.equal(worker.terminated, true)
})

for (const order of ['coordinator first', 'peers first', 'mismatch']) {
  test('release the address only after both confirmations · ' + order, async (t) => {
    const { attempt, config, worker, joins, manifest, created, finished } = prepare()
    t.after(() => attempt.close())
    await worker.emit({ kind: 'ready' })
    assert.deepEqual(joins, [config.id])
    attempt.start({ manifest })
    assert.equal(worker.messages[1].kind, 'start')
    const token = await reserveCreation(a, config.id)
    await saveWallet(a, token, { config, address, publicKey }, new Uint8Array([1]))
    const verify = () => worker.emit({ kind: 'verified', publicKey })
    if (order === 'coordinator first') attempt.update(created)
    else await verify()
    const stored = async () => (await listWallets(a)).wallets.find((w) => w.config.id === config.id)
    assert.equal((await stored()).confirmed, false)
    if (order === 'mismatch') {
      attempt.update({ ...created, publicKey: '03' + publicKey.slice(2) })
      await assert.rejects(finished, /different wallet keys/)
      assert.equal((await stored()).confirmed, false)
    } else {
      if (order === 'coordinator first') await verify()
      else attempt.update(created)
      assert.equal((await finished).address, address)
      assert.equal((await stored()).confirmed, true)
    }
    assert.ok(worker.terminated)
  })
}
