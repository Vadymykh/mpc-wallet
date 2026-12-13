# Rust signer client

The native Rust client runs CGGMP24 auxiliary generation and distributed key generation locally. Wallet creation requires every signer in the manifest. Signing requires exactly the configured threshold of participants.

## Local storage

- `identity.enc` stores the signer's private identity material.
  - The `Ed25519` seed derives the key used to sign session joins and relay envelopes.
  - The `X25519` private key decrypts `HPKE` messages addressed to the signer.
- `<wallet-id>.share.enc` stores the signer's key share and auxiliary material, along with the manifest and signer index.
- `<wallet-id>.attempt` reserves the wallet ID locally to prevent reuse.

The client encrypts identity and share files with `XChaCha20-Poly1305` using keys derived from the local passphrase with `Argon2`. It signs protocol message envelopes and uses `HPKE` to encrypt point-to-point round messages for their recipients.

## Interactive sessions

See the [CLI walkthrough](../README.md) for enrollment, joining and signing. The client responds to a random connection challenge using Ed25519. It synchronizes only explicitly joined wallets and keeps readiness local to that connection.

Joining signs the reviewed manifest commitment. Approving signs the same commitment plus the request ID, digest and exact JSON string. Before starting an MPC attempt the client verifies the selected participants’ signed approvals against the locally authorized inputs. The encrypted share provides the signing public key and original manifest.

Each signing attempt reserves a fresh nonce in a local `<wallet-id>.<nonce>.sign` file. Keep these files to prevent reuse. The result contains 32-byte r, 32-byte low-s and one recovery parity byte.
