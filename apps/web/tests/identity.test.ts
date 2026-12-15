import assert from 'node:assert/strict'
import test from 'node:test'
import 'fake-indexeddb/auto'
import { createIdentity, unlockIdentity } from '../src/scripts/storage.ts'

test('encrypted identity signs and agrees on a secret after reopening', async () => {
  await createIdentity('Alice', 'test password')
  await assert.rejects(unlockIdentity('Alice', 'wrong'))
  const alice = await unlockIdentity('Alice', 'test password')
  assert.equal(alice.storage.wallets.extractable, false)
  assert.equal(alice.storage.credentials.extractable, false)
  assert.equal(alice.signing.extractable, false)
  assert.equal(alice.encryption.extractable, false)

  const api = crypto.subtle
  const signing = await api.importKey(
    'raw',
    Buffer.from(alice.publicKeys.signing, 'hex'),
    'Ed25519',
    false,
    ['verify'],
  )
  const message = new TextEncoder().encode('test enrollment')
  const signature = await api.sign('Ed25519', alice.signing, message)
  assert.ok(await api.verify('Ed25519', signing, signature, message))

  const encryption = await api.importKey(
    'raw',
    Buffer.from(alice.publicKeys.encryption, 'hex'),
    'X25519',
    false,
    [],
  )
  const bob = await api.generateKey('X25519', false, ['deriveBits'])
  assert.deepEqual(
    await api.deriveBits({ name: 'X25519', public: bob.publicKey }, alice.encryption, 256),
    await api.deriveBits({ name: 'X25519', public: encryption }, bob.privateKey, 256),
  )
})
