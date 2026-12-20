import assert from 'node:assert/strict'
import test from 'node:test'
import { signingRequest, reviewTransfer } from '../src/transactions/eip1559.ts'
import { transfer } from './transactionFixture.ts'

test('the default transfer and long calldata match Alloy TxEip1559 signature hashes', () => {
  const form = transfer()
  const request = signingRequest(form)
  assert.equal(
    Buffer.from(request.digest).toString('hex'),
    '9a0ffccba4fa845d874f5f62a66c8bb02b67e6b64e55ca416a9f44bdbd5609c0',
  )
  assert.notDeepEqual(request.id, signingRequest(form).id)
  form.set('data', '0x' + 'ab'.repeat(60))
  form.set('value', String((1n << 256n) - 1n))
  const large = signingRequest(form)
  assert.equal(JSON.parse(large.json).value, form.get('value'))
  assert.equal(
    Buffer.from(large.digest).toString('hex'),
    '535116f972d0cbcd0d053f852139712542474ab38569b46c538c01263b5903cf',
  )
})

test('invalid and oversized transfers cannot be approved', () => {
  for (const [name, value] of Object.entries({
    to: '0x12',
    data: '0x1',
    chainId: '0',
    gas: '2100',
    nonce: '1e4',
    value: String(1n << 256n),
    maxFeePerGas: '1',
    maxPriorityFeePerGas: '-1',
  })) {
    const form = transfer()
    form.set(name, value)
    assert.throws(() => signingRequest(form), Error, name)
  }
  const form = transfer()
  form.set('data', '0x' + '00'.repeat(32760))
  assert.throws(() => signingRequest(form), /64 KiB/)
})

test('transaction review requires an exact digest and supported call shape', () => {
  const { json, digest } = signingRequest(transfer())
  const hash = Buffer.from(digest).toString('hex')
  assert.equal(reviewTransfer(json, hash)?.value, '1')
  for (const change of [
    { value: '2' },
    { to: '0x' + '22'.repeat(20) },
    { type: 1 },
    { data: '0x01' },
    { chainId: 1 },
    { accessList: [{}] },
    { extra: true },
  ]) {
    assert.equal(
      reviewTransfer(JSON.stringify({ ...JSON.parse(json), ...change }), hash),
      undefined,
    )
  }
})
