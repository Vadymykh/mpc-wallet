# Rust coordinator

The Axum coordinator relays wallet creation messages. Signers run CGGMP24 locally and keep their private keys and shares on their own devices.

## Wallet creation

1. **Agree on a manifest.** The signers agree on a wallet ID, signing threshold, and ordered roster. Every roster member joins creation, including all three signers for a 2-of-3 wallet.
2. **Connect and authenticate.** Each signer connects to the coordinator WebSocket endpoint `/v1/wallets/ws`. The coordinator sends a fresh `Challenge`. The signer responds with a `Join` containing the manifest, roster index, and an Ed25519 signature binding both to the challenge. The coordinator verifies the signature and requires the same manifest from every signer.
3. **Run CGGMP24.** Once everyone joins, the coordinator starts `auxiliary` generation. When all signers report completion, it starts `key` generation. In both phases it checks signatures and sequence numbers, then forwards broadcasts and routes HPKE-encrypted private messages to their intended recipients.
4. **Confirm storage.** Each signer saves its encrypted share locally and sends a signed `Stored` receipt with the wallet public key. The coordinator marks the wallet ready when every signer reports the same valid key.

The coordinator keeps session state and public wallet metadata in memory. A disconnect or timeout aborts an unfinished session. A retry uses a fresh wallet ID.
