# MPC wallet web (demo)

Manage identities, create threshold wallets and sign EVM transactions in the browser. The demo does not check balances, estimate gas, fetch transaction nonces or broadcast transactions.

## Local storage

- IndexedDB stores encrypted identity credentials, wallet details, shares and attempt reservations. Aliases, wallet IDs and record types remain visible.
- PBKDF2-SHA-256 derives AES-GCM keys from your password. The app neither saves nor recovers passwords.
- Scripts on the same origin can access unlocked data.

## Backup and recovery

- Unlock an identity and select **Export backup** after adding each wallet. Keep the encrypted `.mpc` file and password separate.
- On the lock screen, select **Import identity** and enter the original password. Only records present at export are restored. Existing aliases cannot be overwritten.
- **Delete** removes the identity and its local records. Clearing site data removes all identities. Verify backups in another browser profile first.

## Running locally

Start the [coordinator](rust_coordinator.md#running-locally). With Rust, Node.js 24 and npm installed, run from the repository root.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
cd apps/web
npm ci
npm run wasm
npm run dev
```

Open the localhost URL printed by Vite. Rerun `npm run wasm` after Rust engine changes.

## Tests

In `apps/web`, run `npm test` for protocol and storage tests or `npm run build` to type-check and build.

Run the coordinator integration test from the repository root. It uses disposable PostgreSQL on port 55432 and synthetic MPC messages.

```sh
docker compose -f compose.test.yaml up -d --wait
cargo build -p coordinator
(cd apps/web && node --test tests/coordinator.integration.ts)
docker compose -f compose.test.yaml down
```

The [browser benchmark](../apps/web/benchmark/README.md) measures prime generation and 2-of-3 wallet creation.
