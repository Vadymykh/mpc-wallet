# Rust coordinator

The coordinator schedules wallet creation and transaction signing and relays MPC messages. Signers run CGGMP24 locally. Secret shares and private auxiliary material stay on clients. The coordinator cannot sign transactions alone or decrypt confidential peer messages.

## Identity and signatures

Signers use Ed25519 to sign a fresh challenge on each WebSocket connection.

- `/v1/wallets/ws` allows one live connection per identity. Signers also sign wallet joins and transaction approvals.
- `/v1/wallets/ws/mpc` binds authentication and signed messages to one attempt. Signers encrypt confidential messages end to end with HPKE using the recipient’s X25519 public key.

## State

- **PostgreSQL** stores
  - wallet manifests
  - ordered joins
  - creation outcomes
  - transaction requests
  - ordered transaction approvals
  - final transaction signatures.
- **Memory** holds
  - connections
  - event queues
  - readiness
  - active MPC sessions.

Each wallet runs one MPC attempt at a time. Different wallets can run concurrently.

Creation requires all members to be ready and confirm share storage for the same public key. Signing uses the first eligible request and exactly the threshold number of ready approvers in approval order.

## Failures and retries

- Disconnects clear readiness. An MPC disconnect aborts the unfinished attempt.
- Failed creation requires a new wallet nonce. Startup marks interrupted creations as failed.
- Approvals survive signing failures and restarts. Reconnect after a restart and repeat approvals to restore readiness.
- After a crash, check client records for an existing signature before retrying.

## Running locally

```sh
cp -i .env.example .env
docker compose up -d --wait
cargo run --release -p coordinator
```

Run one coordinator per dedicated PostgreSQL database (`COORDINATOR_DATABASE_URL`). Startup runs migrations. Outside loopback, use WSS and proxy both paths together.
