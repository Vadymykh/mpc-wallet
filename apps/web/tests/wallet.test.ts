import assert from 'node:assert/strict'
import test from 'node:test'
import {
  approvalTranscript,
  readTransaction,
  updateTransactions,
} from '../src/transactions/protocol.ts'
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
  const { generateKeys, restoreKeys } = await import('../src/identity/keys.ts')
  const { publicKeys, signing } = await restoreKeys(await generateKeys())
  assert.ok(publicKeys && signing)
  const config = configure([samples[0], publicKeys], 2)
  const {
    JoinWallet: { manifest },
  } = await joinCommand(config, publicKeys, signing)
  const preview = { manifest, status: 'Pending', joined: [] }
  assert.equal(snapshot(preview, publicKeys).id, config.id)
  const tampered = { ...manifest, nonce: manifest.nonce.map((n) => n ^ 1) }
  assert.throws(() => snapshot({ ...preview, manifest: tampered }, publicKeys))
  await assert.rejects(joinCommand({ ...config, nonce: tampered.nonce }, publicKeys, signing))
  assert.throws(() => snapshot(preview, samples[1]))
  manifest.signers.reverse()
  assert.throws(() => snapshot(preview, publicKeys))
})

test('replayed requests retain queue order and immutable inputs', () => {
  const request = {
    id: Array(32).fill(1),
    digest: Array(32).fill(2),
    json: '{"value":9007199254740993}',
  }
  const tx = {
    request,
    id: '01'.repeat(32),
    digest: '02'.repeat(32),
    ready: [0],
    approvers: [0],
    status: 'Pending' as const,
  }
  const queue = updateTransactions([tx], { ...tx, id: '03'.repeat(32) })
  const signed = updateTransactions(queue, { ...tx, status: 'Signed', signature: 'ab'.repeat(65) })
  assert.deepEqual(
    signed.map((t) => t.status),
    ['Signed', 'Pending'],
  )
  assert.equal(signed[0].request.json, request.json)
  assert.throws(() => updateTransactions(queue, { ...tx, request: { ...request, json: '{}' } }))
  assert.throws(() => updateTransactions(signed, tx))
})

test('only distinct authenticated approvers can form a signing quorum', async () => {
  const { configure, sign } = await import('../src/wallet/protocol.ts')
  const { generateKeys, restoreKeys } = await import('../src/identity/keys.ts')
  const peers = await Promise.all([0, 1, 2].map(async () => restoreKeys(await generateKeys())))
  const config = configure(
    peers.map((p) => p.publicKeys),
    2,
  )
  const wallet = {
    ...config,
    status: 'Created' as const,
    publicKey: '02'.repeat(33),
    joined: [0, 1, 2],
  }
  const request = { id: Array(32).fill(1), digest: Array(32).fill(2), json: '{}' }
  const approvals = await Promise.all(
    [2, 0].map(async (wallet_index) => ({
      wallet_index,
      signature: await sign(
        peers.find((p) => p.publicKeys.signing === config.members[wallet_index].signing)!.signing,
        approvalTranscript(config, request),
      ),
    })),
  )
  const context = {
    nonce: Array(32).fill(3),
    wallet_indices: [2, 0],
    public_key: Array(33).fill(2),
    digest: request.digest,
  }
  const event = { request, approvals, ready: [0, 2], status: { Signing: context } }
  const tx = await readTransaction(wallet, event)
  assert.equal(tx.status, 'Signing')
  assert.equal(tx.review, undefined)
  await assert.rejects(
    readTransaction(wallet, { ...event, request: { ...request, json: '{"value":"1"}' } }),
  )
  await assert.rejects(
    readTransaction(wallet, { ...event, approvals: [approvals[0], approvals[0]] }),
  )
  await assert.rejects(readTransaction(wallet, { ...event, ready: [1] }))
  for (const change of [
    { wallet_indices: [0, 0] },
    { wallet_indices: [1, 0] },
    { wallet_indices: [0] },
    { digest: request.id },
    { public_key: Array(33).fill(3) },
  ]) {
    await assert.rejects(
      readTransaction(wallet, { ...event, status: { Signing: { ...context, ...change } } }),
    )
  }
})
