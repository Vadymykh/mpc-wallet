import { transfer } from './transactionFixture.ts'
import type { SigningSession, Transaction } from '../src/transactions/protocol.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import { spawn } from 'node:child_process'
import { createInterface } from 'node:readline'
import { once } from 'node:events'
import { Coordinator } from '../src/wallet/coordinator.ts'
import { authenticateCreation, type Creation } from '../src/mpc/creation.ts'
import { SessionEnvelopes } from '../src/mpc/envelope.ts'
import { encode, configure, type Wallet } from '../src/wallet/protocol.ts'
import { generateKeys, restoreKeys } from '../src/identity/keys.ts'

test(
  'browser members review a transfer and rejoin after disconnect to form a signing quorum',
  { timeout: 15000 },
  async (t) => {
    const server = spawn('../../target/debug/coordinator', ['127.0.0.1:0'], {
      env: {
        ...process.env,
        COORDINATOR_DATABASE_URL: 'postgres://postgres:test@127.0.0.1:55432/postgres',
        RUST_LOG: 'info',
      },
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    t.after(() => server.kill())
    const output = createInterface({ input: server.stdout })
    let url: string | undefined
    for await (const line of output) {
      const address = line.match(/Coordinator listening on (127\.0\.0\.1:\d+)/)
      if (address) {
        url = 'ws://' + address[1] + '/v1/wallets/ws'
        break
      }
    }
    assert.ok(url, 'Coordinator exited before listening')
    const walletUrl = url
    /** Connect a new or returning browser identity and collect live membership updates. */
    async function connect(identity?: Awaited<ReturnType<typeof restoreKeys>>) {
      const { publicKeys, signing, encryption } =
        identity ?? (await restoreKeys(await generateKeys()))
      assert.ok(publicKeys && signing && encryption)
      const updates: Wallet[] = []
      const ready = Promise.withResolvers<void>()
      const creation = Promise.withResolvers<Creation>()
      const created = Promise.withResolvers<void>()
      const offline = Promise.withResolvers<Transaction>()
      const selected = Promise.withResolvers<SigningSession>()
      const received = Promise.withResolvers<{ id: string; items: Transaction[] }>()
      const client = new Coordinator(
        walletUrl,
        publicKeys,
        signing,
        (w) => {
          updates.push(w)
          if (w.status === 'Created') created.resolve()
        },
        ready.resolve,
        ready.reject,
        creation.resolve,
        (id, items) => {
          received.resolve({ id, items })
          if (items[0]?.ready.length === 0) offline.resolve(items[0])
        },
        selected.resolve,
      )
      t.after(() => client.close())
      await ready.promise
      return {
        offline: offline.promise,
        selected: selected.promise,
        created: created.promise,
        received: received.promise,
        client,
        publicKeys,
        updates,
        signing,
        encryption,
        creation: creation.promise,
      }
    }
    const alice = await connect()
    const bob = await connect()
    const outsider = await connect()
    const config = configure([alice.publicKeys, bob.publicKeys], 2)
    const first = await alice.client.join(config)
    assert.equal(first.joined.length, 1)
    await assert.rejects(outsider.client.inspect(first.id), /unknown wallet/)
    assert.deepEqual(await bob.client.inspect(first.id), first)
    assert.equal(bob.updates.length, 0)
    const joined = await bob.client.join(first)
    assert.equal(joined.joined.length, 2)
    assert.equal(joined.status, 'Pending')
    const creating = { ...joined, status: 'Creating' }
    assert.deepEqual(await alice.client.inspect(first.id), creating)
    assert.deepEqual(alice.updates.at(-1), creating)

    /** Exercise real session authentication and routing without running CGGMP24. */
    async function attach(signer: typeof alice) {
      const session = await signer.creation
      const socket = new WebSocket(walletUrl + '/mpc')
      socket.binaryType = 'arraybuffer'
      t.after(() => socket.close())
      async function next() {
        const [frame] = await once(socket, 'message')
        return JSON.parse(new TextDecoder().decode(frame.data))
      }
      const { Challenge } = await next()
      const start = next()
      socket.send(encode(await authenticateCreation(session, signer.signing, Challenge)))
      assert.deepEqual(await start, { Start: 'Auxiliary' })
      return { socket, next, index: session.index, relay: new SessionEnvelopes(session, signer) }
    }
    const [a, b] = await Promise.all([attach(alice), attach(bob)])
    const plaintext = encode({ round: 1 })
    const incoming = b.next()
    a.socket.send(encode(await a.relay.round('Auxiliary', b.index, plaintext)))
    const message = await b.relay.receive('Auxiliary', (await incoming).Relay)
    assert.equal(message.kind, 'round')
    assert.deepEqual(message.bytes, plaintext)
    const starts = Promise.all([a.next(), b.next()])
    for (const peer of [a, b]) peer.socket.send(encode(await peer.relay.auxiliaryComplete()))
    assert.deepEqual(await starts, [{ Start: 'Keygen' }, { Start: 'Keygen' }])
    const broadcast = a.next()
    b.socket.send(encode(await b.relay.round('Keygen', 'Broadcast', plaintext)))
    const round = await a.relay.receive('Keygen', (await broadcast).Relay)
    assert.equal(round.kind, 'round')
    assert.deepEqual(round.bytes, plaintext)

    // Simulate matching storage receipts with a public SEC1 test point.
    const publicKey = Uint8Array.from(
      Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex'),
    )
    for (const peer of [a, b]) peer.socket.send(encode(await peer.relay.stored(publicKey)))
    await Promise.all([alice.created, bob.created])
    await alice.client.submit(config, transfer())
    const { id, items } = await bob.received
    assert.equal(id, config.id)
    assert.deepEqual(await alice.received, { id, items })
    assert.equal(items.length, 1)
    assert.equal(items[0].approvers.length, 1)
    assert.equal(items[0].status, 'Pending')
    assert.equal(
      items[0].digest,
      '9a0ffccba4fa845d874f5f62a66c8bb02b67e6b64e55ca416a9f44bdbd5609c0',
    )
    assert.equal(items[0].ready.length, 1)
    assert.equal(items[0].review?.value, '1')
    alice.client.close()
    const disconnected = await bob.offline
    assert.deepEqual(disconnected.approvers, items[0].approvers)
    await bob.client.approve(config, disconnected)
    const returning = await connect(alice)
    const [pending] = (await returning.received).items
    assert.equal(pending.status, 'Pending')
    assert.equal(pending.approvers.length, 2)
    assert.equal(pending.ready.length, 1)
    await returning.client.approve(config, pending)
    const [firstSigner, secondSigner] = await Promise.all([returning.selected, bob.selected])
    assert.deepEqual(firstSigner.commitment, secondSigner.commitment)
    assert.equal(firstSigner.index, 0)
    assert.equal(secondSigner.index, 1)
    assert.deepEqual(firstSigner.members, [alice.publicKeys, bob.publicKeys])
    assert.deepEqual(firstSigner.context.digest, items[0].request.digest)
  },
)
