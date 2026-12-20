import assert from 'node:assert/strict'
import test from 'node:test'
import { createPrivateKey } from 'node:crypto'
import { restoreKeys } from '../src/identity/keys.ts'
import { configure, joinCommand, sign } from '../src/wallet/protocol.ts'
import { approvalTranscript, signingSession } from '../src/transactions/protocol.ts'
import { authenticateCreation, verifyCreation } from '../src/mpc/creation.ts'
import { SessionEnvelopes } from '../src/mpc/envelope.ts'
import { open, seal } from '../src/mpc/hpke.ts'
import fixture from './rust-creation.json' with { type: 'json' }

/** Fixed public test seeds shared with the Rust vectors. */
function jwk(curve: string, seed: number) {
  const key = Buffer.concat([
    Buffer.from('302e020100300506032b65' + curve + '04220420', 'hex'),
    Buffer.alloc(32, seed),
  ])
  return createPrivateKey({ key, format: 'der', type: 'pkcs8' }).export({ format: 'jwk' })
}

/** Exercise the same non-exportable key imports as an unlocked browser. */
async function identity(seed: number) {
  const { signing, encryption, publicKeys } = await restoreKeys({
    signing: jwk('70', seed),
    encryption: jwk('6e', 10 + seed),
  })
  assert.ok(signing && encryption && publicKeys)
  assert.equal(encryption.extractable, false)
  return { signing, encryption, publicKeys }
}
const alice = await identity(1)
const bob = await identity(2)
const config = configure([alice.publicKeys, bob.publicKeys], 2, fixture.authentication.manifest.nonce)
const event = [fixture.authentication.manifest, fixture.consents]
const sender = await verifyCreation(config, alice.publicKeys, event)
const receiver = await verifyCreation(config, bob.publicKeys, event)
const data = new TextEncoder().encode('{"round":1}')

test('Rust consents authorize exactly one entry per signer regardless of order', async () => {
  const [a, b] = fixture.consents
  const manifest = fixture.authentication.manifest
  const session = await verifyCreation(config, alice.publicKeys, [manifest, [b, a]])
  const command = await joinCommand(config, alice.publicKeys, alice.signing)
  assert.deepEqual(session.commitment, manifest.wallet_id)
  assert.deepEqual(command.JoinWallet.consent, a)
  assert.deepEqual(
    await authenticateCreation(session, alice.signing, fixture.challenge),
    fixture.authentication,
  )
  await assert.rejects(authenticateCreation(session, alice.signing, [1]))
  for (const consents of [
    [a],
    [a, a],
    [a, b, b],
    [a, { ...b, wallet_index: 3 }],
    [a, { ...b, signature: a.signature }],
  ]) {
    await assert.rejects(verifyCreation(config, alice.publicKeys, [manifest, consents]))
  }
  await assert.rejects(verifyCreation({ ...config, threshold: 3 }, alice.publicKeys, event))
  await assert.rejects(verifyCreation(config, (await identity(3)).publicKeys, event))
})

test('approval signatures and signing sessions match Rust wallet ID transcripts', async () => {
  const request = { id: Array(32).fill(1), digest: Array(32).fill(2), json: '{}' }
  const signature = await sign(alice.signing, approvalTranscript(config, request))
  const context = {
    nonce: Array(32).fill(3),
    wallet_indices: [1, 0],
    public_key: Array(33).fill(2),
    digest: request.digest,
  }
  const session = signingSession(config, context, sender.index)
  // Generated with Rust Consent::new and SigningContext::commitment for the fixture wallet.
  assert.equal(
    Buffer.from(signature).toString('hex'),
    'd524c74a074a24abd8096a1a35faef8540bfaaa687eb2397bbac9b89a6dcaf91' +
      '12924e994b3686366e5c072892774921d67ede5b95d725750fe2cff3aa1c3a00',
  )
  assert.equal(
    Buffer.from(session.commitment).toString('hex'),
    '689eab0a0fb45e4177bc5c61e50b110a861a97d4fa9a35da1016d5a817a1c5a6',
  )
})

test('TypeScript matches Rust envelope signatures, decrypts Rust HPKE and spans phases', async () => {
  const writer = new SessionEnvelopes(sender, alice)
  const reader = new SessionEnvelopes(receiver, bob)
  assert.deepEqual(await writer.round('Auxiliary', 'Broadcast', data), fixture.broadcast)
  const broadcast = await reader.receive('Auxiliary', fixture.broadcast)
  assert.equal(broadcast.delivery, 'broadcast')
  assert.deepEqual(broadcast.bytes, data)
  const privateRound = await reader.receive('Auxiliary', fixture.private)
  assert.equal(privateRound.delivery, 'private')
  assert.deepEqual(privateRound.bytes, data)
  assert.equal(privateRound.id, 4n + BigInt(sender.index))
  await writer.round('Auxiliary', receiver.index, data)
  assert.deepEqual(await writer.auxiliaryComplete(), fixture.complete)
  assert.deepEqual(await writer.stored(new Uint8Array(33).fill(2)), fixture.stored)
  const stored = await reader.receive('Keygen', fixture.stored)
  assert.deepEqual(stored.publicKey, new Uint8Array(33).fill(2))
  await assert.rejects(reader.receive('Auxiliary', fixture.private), /replayed/)
})

test('reject wrong sessions, senders, phases, recipients and forged sequences before delivery', async () => {
  const reader = new SessionEnvelopes(receiver, bob)
  for (const change of [
    { session_commitment: Array(32).fill(0) },
    { sender: receiver.index },
    { sender: 99 },
    { sequence: 0 },
    { sequence: Number.MAX_SAFE_INTEGER + 1 },
    { sequence: 200 },
    { signature: Array(64).fill(0) },
    { payload: 'AuxiliaryComplete' },
    {
      payload: {
        Round: {
          phase: 'Auxiliary',
          destination: { Private: { recipient: sender.index } },
          bytes: '',
        },
      },
    },
  ])
    await assert.rejects(reader.receive('Auxiliary', { ...fixture.broadcast, ...change }))
  await assert.rejects(reader.receive('Keygen', fixture.broadcast))
  await assert.rejects(reader.receive('Auxiliary', fixture.stored))
  assert.equal((await reader.receive('Auxiliary', fixture.broadcast)).kind, 'round')
})

test('concurrent sends and receives preserve order and reject concurrent replay', async () => {
  const writer = new SessionEnvelopes(sender, alice)
  const reader = new SessionEnvelopes(receiver, bob)
  await assert.rejects(writer.round('Auxiliary', sender.index, data))
  const large = crypto.getRandomValues(new Uint8Array(65536))
  const [first, second] = await Promise.all([
    writer.round('Keygen', receiver.index, large),
    writer.round('Keygen', 'Broadcast', data),
  ])
  assert.deepEqual([first.sequence, second.sequence], [1, 2])
  assert.notEqual(first.payload.Round.bytes, Buffer.from(large).toString('base64'))
  const [a, b] = await Promise.all([
    reader.receive('Keygen', first),
    reader.receive('Keygen', second),
    assert.rejects(reader.receive('Keygen', second), /replayed/),
  ])
  assert.deepEqual(a.bytes, large)
  assert.deepEqual(b.bytes, data)
})

test('fresh HPKE encapsulations reject tampering and the wrong private key', async () => {
  const recipient = bob.publicKeys.encryption
  const first = await seal(recipient, data)
  const second = await seal(recipient, data)
  assert.notDeepEqual(first.encapsulated_key, second.encapsulated_key)
  const enc = Uint8Array.from(first.encapsulated_key)
  await assert.rejects(open(recipient, alice.encryption, enc, first.ciphertext))
  first.ciphertext[0] ^= 1
  await assert.rejects(open(recipient, bob.encryption, enc, first.ciphertext))
})

test('a correctly signed but corrupted private ciphertext cannot reach the engine', async () => {
  const envelope = structuredClone(fixture.private)
  const round = envelope.payload.Round
  const ciphertext = Buffer.from(round.bytes, 'base64')
  ciphertext[0] ^= 1
  // Reconstruct Rust field order independently of the fixture JSON object order.
  const { recipient, encapsulated_key } = round.destination.Private
  envelope.payload = {
    Round: {
      phase: round.phase,
      destination: { Private: { recipient, encapsulated_key } },
      bytes: ciphertext.toString('base64'),
    },
  }
  envelope.signature = await sign(alice.signing, [
    'mpc-wallet/v1/envelope',
    sender.commitment,
    sender.index,
    2,
    envelope.payload,
  ])
  const reader = new SessionEnvelopes(receiver, bob)
  await assert.rejects(reader.receive('Auxiliary', envelope), (e) => e.name === 'OpenError')
})

test('unsafe routing and invalid base64 never become plaintext messages', async () => {
  const writer = new SessionEnvelopes(sender, alice)
  await assert.rejects(writer.round('Auxiliary', 99, data))
  await assert.rejects(writer.stored(new Uint8Array(33)))
  await assert.rejects(
    writer.round('Auxiliary', 'Broadcast', new Uint8Array(1600000)),
    /frame limit/,
  )
  const reader = new SessionEnvelopes(receiver, bob)
  const entry = structuredClone(fixture.broadcast)
  entry.payload = { Round: { phase: 'Auxiliary', destination: 'Broadcast', bytes: 'YQ' } }
  entry.signature = await sign(alice.signing, [
    'mpc-wallet/v1/envelope',
    sender.commitment,
    sender.index,
    1,
    entry.payload,
  ])
  await assert.rejects(reader.receive('Auxiliary', entry), /Non-canonical/)
})
