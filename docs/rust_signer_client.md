# Rust signer client

The native Rust client runs CGGMP24 auxiliary generation and distributed key generation locally. Wallet creation requires every signer in the manifest. Signing requires exactly the configured threshold of participants.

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

## Signing a precomputed digest

Generate one fresh nonce with `openssl rand -hex 32` and share it with the selected participants. Each participant runs the following command with their own local directory and the same manifest, ordered indices, nonce and digest.

```sh
cargo run -p signer-cli -- sign --directory local/alice --manifest wallet.json \
  --participants 2,0 --nonce "$NONCE" --digest "$HEX_DIGEST"
```

Indices start at zero in manifest order. The example selects Carol and Alice for a 2-of-3 wallet. Set `HEX_DIGEST` to the 32-byte signing digest in hex. For EVM transactions, independently compute and verify the digest with Alloy’s `tx.signature_hash()` before unlocking the signer. The client signs it directly. The client prints a 65-byte hex signature containing 32-byte r, 32-byte low-s and one parity byte (0 or 1).

Each signer reserves the nonce in a local `<wallet-id>.<nonce>.sign` file before connecting. Keep these files and generate a fresh nonce for every retry.
