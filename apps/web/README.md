# MPC Wallet web demo

Use Rust, Node.js 24 and npm. From the repository root, run

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd apps/web
npm ci
npm run wasm
npm run dev
```

Install the Rust target and CLI once. Rerun `npm run wasm` after changing the Rust engine. Skip `npm ci` when dependencies are already installed and unchanged. Open the localhost URL printed by Vite. Run `npm run build` to type-check and build.

## Identity backups

Unlock an identity and select **Export backup**. Keep the encrypted `.mpc` file and your password safe and separate. The file contains the identity, wallet names, saved wallet details, encrypted shares and creation and signing reservations. Export a new backup after adding a wallet. A backup can only restore records present when it was exported.

Select **Import identity** on the lock screen and supply the file and original password. Import verifies the entire backup before writing it in one transaction. Existing aliases cannot be overwritten. Old JSON backups and identities from the previous browser storage format are unsupported.

**Delete** permanently removes this identity and all its local records after confirmation. Verify your latest backup in another browser profile first.

## Encryption and storage

- IndexedDB stores identity credentials separately from wallet records. Aliases, wallet IDs and record types are visible locally. Names, metadata, attempt tokens and share bytes are encrypted. The app never stores passwords.
- Each password and random 16-byte salt feed PBKDF2-SHA-256 with 600,000 iterations. Two 256-bit keys protect identity credentials and backups, and wallet data, respectively. Each AES-GCM write uses a fresh 12-byte IV and authenticates its purpose and record location.
- Reserve a creation ID before starting MPC. A failed attempt remains reserved. The worker must commit both the validated wallet details and serialized share before sending a storage receipt. Share bytes are opaque to TypeScript.
- Scripts running on the same origin can access unlocked data. Clearing site data deletes local records. Forgotten passwords cannot be recovered.

## Wallet creation

Set `COORDINATOR_DATABASE_URL` to a dedicated development PostgreSQL database. Run the coordinator with `cargo run -p coordinator` from the repository root. During development, Vite proxies both wallet and MPC WebSockets to the coordinator on its own host at `127.0.0.1:8080`. Production builds default to `ws://127.0.0.1:8080/v1/wallets/ws` on the browser host. Set `VITE_COORDINATOR_URL` before starting Vite to override it.

Copy each participant's enrollment string from their dashboard. Create a wallet, paste the other participants' strings, select the threshold and verify the keys before confirming. Share the resulting wallet ID with those participants. Each can use **Join wallet** to review and join.

Each browser generates four fresh safe primes in parallel using up to four local workers before sending `JoinWallet`. This can take several minutes. You can cancel preparation. Once joined, stay connected and unlocked until everyone finishes. If disconnected while waiting, review and rejoin to generate fresh primes.

After everyone joins, the coordinator starts the five-minute MPC session. TypeScript authenticates messages and encrypts private rounds with HPKE. WASM runs CGGMP24. Each participant commits an encrypted share in IndexedDB before signing a storage receipt. The address appears only after all receipts and the coordinator agree on the key. Export a fresh backup for each signer after success.

Restarting the coordinator clears in-memory membership. Local wallets persist. If an active session fails or confirmation is interrupted, leave the unconfirmed wallet unused and create a new wallet with a fresh ID.

## Transaction approval and signing

Run the matching coordinator build and regenerate the WASM bindings with `npm run wasm`. In a confirmed wallet, open **Transactions** and **Create transaction**. Review the chain ID, nonce, recipient, value, fees and calldata before selecting **Submit and approve**. The coordinator receives the request JSON, digest and signed approval. It can read these fields.

Other participants can expand the pending request in **History**. The browser verifies each approval and recomputes the digest from the displayed EIP-1559 call with an empty access list. Unsupported or mismatched requests cannot be approved. Verify contract calldata independently before selecting **Approve and sign**.

Keep the approving tabs open and unlocked. Approval counts persist across reconnects, while readiness expires on disconnect or a failed signing attempt. Select **Rejoin signing** to authorize another attempt. Once the threshold is ready and the wallet is idle, the selected browsers run CGGMP24 in workers. Each worker reserves the attempt nonce in IndexedDB before connecting. A backup only includes reservations made before export.

**Signed** means the browser verified the compact signature and recovery parity against the digest and wallet key. The app does not broadcast transactions.

## Protocol tests

To test against an isolated coordinator, run `docker compose -f compose.test.yaml up -d --wait` and `cargo build -p coordinator` from the repository root. Run `node --test tests/coordinator.integration.ts` from `apps/web`. The test overrides the database URL with the disposable PostgreSQL service on port 55432. Stop it from the repository root with `docker compose -f compose.test.yaml down`.

Run `npm test` for Web Crypto and HPKE tests, including consent verification, session authentication, signed rounds, replay rejection and storage receipts. The integration command above also authenticates two MPC connections, relays an encrypted test message, crosses the auxiliary barrier and relays a broadcast. It checks approval, disconnect, replay and quorum selection. It uses synthetic round bytes and does not create a key share.

`tests/rust-creation.json` contains public test vectors generated with the workspace Rust `protocol` crate and Rust `hpke` 0.11. The two deterministic test identities use Ed25519 seeds filled with bytes 1 and 2 and X25519 secrets filled with bytes 11 and 12, respectively. The private round uses fresh HPKE randomness. Only use these identities in tests.

### Browser WASM feasibility

The [standalone benchmark](benchmark/README.md) measures fresh prime generation and runs a disposable 2-of-3 CGGMP24 creation in three browser workers. It builds separately from the wallet UI.
