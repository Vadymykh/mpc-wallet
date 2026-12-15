import assert from 'node:assert/strict'
import test from 'node:test'
import { updateTransactions } from '../src/wallet/transactions.ts'
import { enrollment, participant } from '../src/wallet/protocol.ts'
const samples = Array.from({ length: 16 }, (_, i) => ({
  signing: (16 + i).toString(16).repeat(32),
  encryption: (48 + i).toString(16).repeat(32),
}))

test('a participant can share both public keys in one string', () => {
  const value = enrollment(samples[0])
  assert.deepEqual(participant(' ' + value + ' ', []), samples[0])
  assert.throws(() => participant(value.slice(1), []), /full enrollment/)
})

test('reusing either public key or adding a seventeenth participant fails', () => {
  for (const key of ['signing', 'encryption'] as const) {
    const duplicate = { ...samples[0], [key]: samples[1][key] }
    assert.throws(() => participant(enrollment(duplicate), [samples[1]]), /already uses/)
  }
  const extra = { signing: 'aa'.repeat(32), encryption: 'bb'.repeat(32) }
  assert.throws(() => participant(enrollment(extra), samples.slice(0, 16)), /16 participants/)
})

test('a preview must match the derived wallet ID and canonical signer order', async () => {
  const { configure, snapshot, joinCommand } = await import('../src/wallet/protocol.ts')
  const { generateKeys, restoreKeys } = await import('../src/scripts/keys.ts')
  const { publicKeys, signing } = await restoreKeys(await generateKeys())
  assert.ok(publicKeys && signing)
  const config = configure([samples[0], publicKeys], 2)
  const {
    JoinWallet: { manifest, nonce },
  } = await joinCommand(config, publicKeys, signing)
  const preview = { manifest, nonce, status: 'Pending', joined: [] }
  assert.equal(snapshot(preview, publicKeys).id, config.id)
  assert.throws(() => snapshot({ ...preview, nonce: nonce.map((n) => n ^ 1) }, publicKeys))
  assert.throws(() => snapshot(preview, samples[1]))
  manifest.signers.reverse()
  assert.throws(() => snapshot(preview, publicKeys))
})

test('replayed requests retain queue order as live signing updates arrive', () => {
  const digest = Array(32).fill(2)
  const request = { id: Array(32).fill(1), digest, json: '{"value":9007199254740993}' }
  const event = { request, approvals: [{ wallet_index: 0 }], status: 'Pending' }
  const first = updateTransactions([], 3, event)
  const queue = updateTransactions(first, 3, { ...event, request: { ...request, id: digest } })
  const signing = updateTransactions(queue, 3, { ...event, status: { Signing: { digest } } })
  assert.deepEqual(
    signing.map((tx) => tx.status),
    ['Signing', 'Pending'],
  )
  const signed = updateTransactions(signing, 3, { ...event, status: { Signed: Array(65).fill(0) } })
  assert.equal(signed[0].status, 'Signed')
  assert.equal(signed[0].json, request.json)
  assert.throws(() =>
    updateTransactions(first, 3, { ...event, request: { ...request, json: '{}' } }),
  )
  assert.throws(() =>
    updateTransactions(first, 3, { ...event, approvals: [...event.approvals, ...event.approvals] }),
  )
})
