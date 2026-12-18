# MPC wallet

The Rust POC creates secp256k1 threshold wallets. Each signer runs CGGMP24 locally and saves an encrypted key share. The coordinator relays authenticated round messages and stores public wallet metadata and signing history in PostgreSQL. Private round messages use recipient-only HPKE encryption.

## Create a 2-of-3 wallet locally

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

Provision a dedicated PostgreSQL database for the coordinator. Set
`COORDINATOR_DATABASE_URL` to its connection URL in the server environment.
Use separate databases for development and production. The binary never
falls back to the SQLx test variable `DATABASE_URL`.

Run one coordinator per database. Startup applies migrations and marks
interrupted wallet creations as failed before binding the listener. Membership,
approvals and completed results survive restarts. Participants must renew
readiness by joining or approving again before pending work can start.

For local development, run these commands from the repository root. Copy
the example only on first setup.

```sh
cp -i .env.example .env
docker compose up -d --wait
cargo run --release -p coordinator
```

The coordinator loads `.env` from the working directory or its ancestors.
Existing environment variables take precedence.

PostgreSQL listens on `127.0.0.1:15432` and the coordinator on
`127.0.0.1:8080`. Stop the coordinator with Ctrl+C, then run
`docker compose down`. The named volume retains development data.

Create three separate signer identities. Each command prompts for a local passphrase. The redirected JSON contains only public keys.

```sh
cargo run --release -p signer-cli -- init --directory local/alice > alice.json
cargo run --release -p signer-cli -- init --directory local/bob > bob.json
cargo run --release -p signer-cli -- init --directory local/carol > carol.json
```

Verify both public keys in each file with its owner through a trusted channel. Start one interactive session per signer in separate terminals.

```sh
cargo run --release -p signer-cli -- connect --directory local/alice
cargo run --release -p signer-cli -- connect --directory local/bob
cargo run --release -p signer-cli -- connect --directory local/carol
```

Alice initializes and joins the wallet with this command inside her signer.

```text
create 2 random alice.json bob.json carol.json
```

Share the printed wallet ID with Bob and Carol outside the protocol. Each runs `inspect WALLET_ID`, verifies both keys for every participant and the threshold, then runs `join WALLET_ID`. There are no invitations. Creation starts when all three clients are ready. Wait for the same address on every client.

The public 32-byte nonce distinguishes wallets with the same participants and threshold. Repeating `create` with the same nonce in hex joins the same wallet regardless of file order. Use a fresh nonce for another wallet or after failed key generation. Keep the encrypted local files and attempt markers private.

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

In a joined session, prepare and approve a request in one operation.

```text
prepare WALLET_ID DIGEST_HEX transaction.json
```

Use a 32-byte precomputed digest and a JSON object of at most 64 KiB. **The CLI does not check that the JSON encodes the digest.** Verify the exact signing digest independently before preparing or approving. The coordinator can read both the JSON and the digest. Never include secrets.

Other joined signers see the request ID, digest and unverified JSON. A second signer runs the following command after review.

```text
approve WALLET_ID REQUEST_ID
```

Two ready approvers sign interactively. The third signer can be offline. Multiple requests can wait, with one active signing attempt per wallet. The coordinator returns the 65-byte signature without broadcasting a transaction. Rejection and cancellation are deferred.

Reconnect to synchronize joined wallets and requests. Reissue `join` for pending creation or `approve` for a pending signature to indicate readiness again. Keep the coordinator running throughout the POC. Restarting loses all wallet and transaction state, including authorization to sign with existing shares.

## Connect across hosts

Pass a bind address to the coordinator to listen on another interface, for example
`cargo run --release -p coordinator -- 0.0.0.0:8080`. Pass
`--coordinator ws://HOST:8080/v1/wallets/ws` to each signer’s `connect` command. Route both `/v1/wallets/ws` and `/v1/wallets/ws/mpc` to the coordinator.
For `wss://`, terminate TLS at a WebSocket-capable reverse proxy or load balancer
that forwards to the coordinator. Use a certificate for the endpoint hostname
issued by a CA in the signer's system trust store.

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
