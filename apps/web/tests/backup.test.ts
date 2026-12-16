import 'fake-indexeddb/auto'
import assert from 'node:assert/strict'
import test from 'node:test'
import { openDB } from 'idb'
import { configure } from '../src/wallet/protocol.ts'
import {
  createIdentity,
  deleteIdentity,
  exportIdentity,
  importIdentity,
  listAliases,
  unlockIdentity,
  listWallets,
  saveWalletName,
  reserveCreation,
  reserveSigning,
  saveWallet,
  confirmWallet,
  loadShare,
} from '../src/scripts/storage.ts'

const password = 'test password'

test('a single encrypted backup restores labels, a large binary share and failed attempts', async () => {
  const alice = await createIdentity('Alice', password)
  const bob = await createIdentity('Bob', password)
  const config = configure([alice.publicKeys, bob.publicKeys], 2)
  const { id } = config
  const wallet = { config, publicKey: '02' + '12'.repeat(32), address: '0x' + '34'.repeat(20) }
  const failed = 'ab'.repeat(32)
  const share = new Uint8Array(256 * 1024).fill(0xda)
  await saveWalletName(alice, id, 'Private Treasury')
  await saveWalletName(bob, id, 'Other label')
  await reserveCreation(alice, failed)
  const token = await reserveCreation(alice, id)
  await assert.rejects(saveWallet(alice, 'wrong', wallet, share))
  await saveWallet(alice, token, wallet, share)
  await assert.rejects(saveWallet(alice, token, wallet, new Uint8Array([1])))
  assert.equal((await listWallets(alice)).wallets[0].confirmed, false)
  await assert.rejects(loadShare(alice, id), /unconfirmed/)
  await assert.rejects(confirmWallet(alice, id, '03' + '34'.repeat(32)))
  await confirmWallet(alice, id, wallet.publicKey)
  await assert.rejects(loadShare(bob, id))
  const nonce = 'cd'.repeat(32)
  await reserveSigning(alice, id, nonce)
  await assert.rejects(reserveSigning(alice, id, nonce))
  const file = await exportIdentity(alice)
  const data = Buffer.from(await file.arrayBuffer())
  for (const secret of ['Alice', id, token, 'Private Treasury', share.subarray(0, 100)])
    assert.equal(data.includes(secret), false)
  const db = await openDB('mpc-wallet')
  const raw = await db.get('records', ['Alice', 'share', id])
  assert.ok(raw instanceof Uint8Array)
  assert.equal(Buffer.from(raw).includes(share.subarray(0, 100)), false)
  await deleteIdentity(alice)
  assert.deepEqual(await listAliases(), ['Bob'])
  assert.equal(await db.count('records'), 1)
  const restored = await importIdentity(file, password)
  assert.deepEqual(restored.publicKeys, alice.publicKeys)
  assert.deepEqual(await listWallets(restored), {
    names: { [id]: 'Private Treasury' },
    wallets: [{ ...wallet, confirmed: true }],
  })
  assert.deepEqual(await loadShare(await unlockIdentity('Alice', password), id), share)
  assert.deepEqual(await listWallets(bob), { names: { [id]: 'Other label' }, wallets: [] })
  await assert.rejects(reserveCreation(restored, id))
  await assert.rejects(reserveCreation(restored, failed))
  await assert.rejects(reserveSigning(restored, id, nonce))
  await assert.rejects(deleteIdentity(alice))
  await assert.rejects(saveWalletName(alice, id, 'Stale tab'))
  await deleteIdentity(restored)
  await deleteIdentity(bob)
  db.close()
})

test('wrong passwords, truncated files and modified ciphertext leave the vault untouched', async () => {
  const alice = await createIdentity('Alice', password)
  const file = await exportIdentity(alice)
  await deleteIdentity(alice)
  await assert.rejects(importIdentity(file, 'wrong'))
  await assert.rejects(importIdentity(file.slice(0, -1), password))
  const data = new Uint8Array(await file.arrayBuffer())
  data[data.length - 1] ^= 1
  await assert.rejects(importIdentity(new Blob([data]), password))
  await assert.rejects(importIdentity(new Blob(['{}']), password))
  assert.deepEqual(await listAliases(), [])
})

test('a stale tab and a backup cannot overwrite a replacement identity or insert its old records', async () => {
  const old = await createIdentity('Carol', password)
  await saveWalletName(old, 'aa'.repeat(32), 'Old label')
  const backup = await exportIdentity(old)
  await deleteIdentity(old)
  const current = await createIdentity('Carol', 'new test password')
  await assert.rejects(importIdentity(backup, password), { name: 'ConstraintError' })
  await assert.rejects(deleteIdentity(old))
  await assert.rejects(exportIdentity(old))
  assert.deepEqual(await listWallets(current), { names: {}, wallets: [] })
  assert.deepEqual(
    (await unlockIdentity('Carol', 'new test password')).publicKeys,
    current.publicKeys,
  )
  await deleteIdentity(current)
})

test('two tabs racing to reserve the same wallet have exactly one winner', async () => {
  const first = await createIdentity('Dave', password)
  const second = await unlockIdentity('Dave', password)
  const id = 'dd'.repeat(32)
  const results = await Promise.allSettled([
    reserveCreation(first, id),
    reserveCreation(second, id),
  ])
  assert.deepEqual(results.map((r) => r.status).sort(), ['fulfilled', 'rejected'])
  await assert.rejects(reserveCreation(first, id), { name: 'ConstraintError' })
  await deleteIdentity(first)
})

test('moving encrypted data to another wallet or alias fails authentication', async () => {
  const a = await createIdentity('Eve', password)
  const b = await createIdentity('Frank', password)
  const id = '01'.repeat(32)
  await saveWalletName(a, id, 'Sensitive name')
  const db = await openDB('mpc-wallet')
  const ciphertext = await db.get('records', ['Eve', 'name', id])
  await db.put('records', ciphertext, ['Frank', 'name', id])
  await db.put('records', ciphertext, ['Eve', 'name', '02'.repeat(32)])
  await assert.rejects(listWallets(a))
  await assert.rejects(listWallets(b))
  await deleteIdentity(a)
  await deleteIdentity(b)
  db.close()
})
