# Rust signer client (demo)

Signers run CGGMP24 locally. All members create the wallet. Exactly the configured threshold sign each transaction. Private shares and auxiliary material stay on each client.

## Identity and signatures

- Ed25519 signs connection challenges, wallet joins, transaction approvals and MPC messages.
- HPKE uses the recipient’s X25519 public key to encrypt confidential peer messages.
- Before signing, each client verifies the selected signers’ approvals against the locally authorized wallet ID, request ID, digest and exact JSON.

## Local storage

- `identity.enc` holds private Ed25519 and X25519 keys.
    - The `Ed25519` seed derives the key used to sign session joins and relay envelopes.
    - The `X25519` private key decrypts `HPKE` messages addressed to the signer.
- `<wallet-id>.share.enc` holds the key share, auxiliary material, manifest and signer index.
- Keep `<wallet-id>.attempt` and `<wallet-id>.<nonce>.sign` to prevent wallet ID and signing nonce reuse.

Argon2 derives encryption keys from the local passphrase. XChaCha20-Poly1305 protects both `.enc` files.

## Failures and retries

- After a disconnect or coordinator restart, reconnect and repeat `join` or `approve` for pending work. Membership and approvals persist, but readiness expires.
- After failed creation, use a fresh wallet nonce. After a crash, check for an existing signature before retrying.

## Running locally

Start the [coordinator](rust_coordinator.md#running-locally). Create three identities with local passphrases and export only their public keys.

```sh
for name in alice bob carol; do
  cargo run --release -p signer-cli -- init --directory "local/$name" > "$name.json"
done
```

Verify both public keys with each owner over a trusted channel. Run each command in a separate terminal.

```sh
cargo run --release -p signer-cli -- connect --directory local/alice
cargo run --release -p signer-cli -- connect --directory local/bob
cargo run --release -p signer-cli -- connect --directory local/carol
```

### Create a 2-of-3 wallet

Alice runs `create 2 random alice.json bob.json carol.json` and shares the printed wallet ID with Bob and Carol over a trusted channel.

Bob and Carol each run `inspect WALLET_ID`, verify all keys and the threshold, then run `join WALLET_ID`. Confirm all three clients show the same address.

### Sign a transaction

**Verify the 32-byte digest independently before preparing or approving.** The CLI does not check that it matches the JSON. The coordinator sees both. Keep secrets out of the JSON object (64 KiB maximum).

1. Alice runs `prepare WALLET_ID DIGEST_HEX transaction.json` to submit and approve.
2. Bob reviews the request and runs `approve WALLET_ID REQUEST_ID`. Carol can be offline.

The coordinator returns a 65-byte signature without broadcasting the transaction.
