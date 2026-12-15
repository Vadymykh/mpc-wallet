import {
  bytes,
  commitmentOf,
  enrollment,
  joinTranscript,
  manifestFor,
  sign,
  readManifest,
  verify,
  type Configuration,
  type Keys,
} from '../wallet/protocol.ts'

/** Validate the coordinator's Create event against this connection's reviewed wallet. */
export async function verifyCreation(reviewed: Configuration, keys: Keys, event: unknown) {
  if (!Array.isArray(event) || event.length !== 2) throw new Error('Invalid creation event.')
  const [wire, consents] = event
  const config = readManifest(wire, reviewed.nonce, keys)
  const manifest = manifestFor(reviewed)
  if (JSON.stringify(manifestFor(config)) !== JSON.stringify(manifest))
    throw new Error('Unapproved creation manifest.')
  const { members } = config
  if (!Array.isArray(consents) || consents.length !== members.length)
    throw new Error('Missing or extra consent.')
  const commitment = commitmentOf(manifest)
  const transcript = joinTranscript(commitment)
  const seen = new Set<number>()
  for (const consent of consents) {
    const index = consent?.wallet_index
    if (!Number.isInteger(index) || !members[index] || seen.has(index))
      throw new Error('Unknown or duplicate signer.')
    seen.add(index)
    await verify(members[index], consent.signature, transcript)
  }
  return {
    manifest,
    commitment,
    members,
    index: members.findIndex((m) => enrollment(m) === enrollment(keys)),
  }
}

/** Creation inputs after all signers have authorized the same manifest. */
export type Creation = Awaited<ReturnType<typeof verifyCreation>>

/** Prove possession of the enrolled signing key on the separate MPC connection. */
export async function authenticateCreation(session: Creation, key: CryptoKey, challenge: unknown) {
  const { manifest, commitment, index } = session
  const signature = await sign(key, [
    'mpc-wallet/v1/session-authentication',
    commitment,
    index,
    bytes(challenge),
  ])
  return { manifest, purpose: 'Creation', session_index: index, signature }
}
