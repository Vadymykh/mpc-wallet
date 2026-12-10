# Rust signer client

The native Rust client runs CGGMP24 auxiliary generation and distributed key generation locally. Wallet creation requires every signer in the manifest. The threshold defines how many shares will be required for signing. Transaction signing is planned.

## Local storage

- `identity.enc` stores the signer's private identity material.
  - The `Ed25519` seed derives the key used to sign session joins and relay envelopes.
  - The `X25519` private key decrypts `HPKE` messages addressed to the signer.
- `<wallet-id>.share.enc` stores the signer's key share and auxiliary material, along with the manifest and signer index.
- `<wallet-id>.attempt` reserves the wallet ID locally to prevent reuse.

The client encrypts identity and share files with `XChaCha20-Poly1305` using keys derived from the local passphrase with `Argon2`. It signs protocol message envelopes and uses `HPKE` to encrypt point-to-point round messages for their recipients.

## Commands

- `init` creates a local signer identity and prints its public keys as JSON.
- `manifest` creates a wallet manifest with a fresh wallet ID, a signing threshold, and an ordered roster of signer public identities.
- `create` joins wallet creation through the coordinator, saves the local share, and prints the Ethereum address and compressed secp256k1 public key once all signers confirm storage.
