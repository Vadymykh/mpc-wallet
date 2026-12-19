# MPC wallet

A Rust proof of concept for EVM-compatible wallets using CGGMP24 threshold signing.

# Features

- **M-of-N signing** — Choose how many signers are needed, such as 2 of 3.
- **Local key shares** — Each signer stores an encrypted share. The full private key is never assembled.
- **Private communication** — Signers authenticate MPC messages and encrypt confidential messages end to end.
- **CLI and web app** — Create wallets, review requests and sign transactions from either client.

# Services
- [Coordinator](./docs/rust_coordinator.md)
- [Rust CLI](./docs/rust_signer_client.md)
- [Web app (React)](./docs/web_app.md)

# Example flows

## Create a 2-of-3 wallet

All three signers must participate in wallet creation, even though only two are needed to sign. Bob and Carol each perform the steps shown in their shared column independently.

```mermaid
sequenceDiagram
    participant A as Alice
    participant C as Coordinator
    participant P as Bob and Carol
    A->>C: Create and join a 2-of-3 wallet
    A-->>P: Share wallet ID out of band
    P->>C: Inspect wallet by ID
    C-->>P: Participant keys, threshold and nonce
    P->>P: Verify keys and threshold
    P->>C: Join wallet
    Note over A,P: All three signers are ready
    Note over A,P: Clients generate auxiliary material, then run distributed key generation
    loop CGGMP24 rounds in each phase
        A->>C: Round messages
        P->>C: Round messages
        C-->>A: Relay messages for Alice
        C-->>P: Relay messages for each recipient
    end
    A->>A: Encrypt and save local share
    P->>P: Each encrypts and saves their own share
    A->>C: Confirm wallet public key
    P->>C: Each confirms wallet public key
    Note over A,P: All three confirmations agree
    C-->>A: Wallet ready
    C-->>P: Wallet ready
    Note over A,P: Compare the address on all three clients
```

## Sign a transaction

Alice and Bob can sign while Carol is offline. Each signer independently verifies the digest before approving it.

```mermaid
sequenceDiagram
    participant A as Alice
    participant C as Coordinator
    participant B as Bob
    A->>A: Verify the 32-byte digest
    A->>C: Prepare request with digest, JSON and first approval
    C-->>B: Request ID, digest and unverified JSON
    B->>B: Review transaction and verify digest
    B->>C: Approve request by ID
    Note over A,B: Two approvers are ready
    C-->>A: Start signing with Bob
    C-->>B: Start signing with Alice
    loop CGGMP24 signing rounds using local shares
        A->>C: Round messages
        C-->>B: Relay to Bob
        B->>C: Round messages
        C-->>A: Relay to Alice
    end
    A->>C: Confirm signature
    B->>C: Confirm signature
    C-->>A: Verified 65-byte signature
    C-->>B: Verified 65-byte signature
    Note over A,B: The coordinator does not broadcast the transaction
```

## Web app

![Web application screenshot](/docs/web_app_1.png)

## Run coordinator database and end-to-end tests

The default test suite runs without PostgreSQL. Enable `database-tests` to
run the coordinator database tests and Rust E2E tests. SQLx creates a separate
database for each test. Each E2E coordinator applies its embedded migrations
and runs startup recovery on the test pool before serving WebSocket clients.
Use the disposable service below and keep production credentials separate.

```sh
docker compose -f compose.test.yaml up -d --wait
DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres \
  cargo test --locked -p coordinator -p e2e --features database-tests
docker compose -f compose.test.yaml down
```

Stopping the service discards all test data.
