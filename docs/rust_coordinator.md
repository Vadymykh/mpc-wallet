# Rust coordinator

The Axum server stores public workflow state in PostgreSQL. Signers run CGGMP24 locally. Use WSS outside loopback and route both WebSocket paths through the same proxy.

## Startup

Set `COORDINATOR_DATABASE_URL` to a dedicated PostgreSQL database and run
one active coordinator per database. Startup connects, runs migrations and
marks interrupted creations as failed before binding the socket. Any error
stops startup.

## Live state

One short-lived registry lock protects the connection, wallet and session
maps. The coordinator releases it before waiting for a wallet, querying
PostgreSQL or performing socket I/O. Each wallet serializes its own commands
and completion writes. MPC sockets look up their session once and relay
messages independently.

A wallet runtime holds readiness and the active attempt. The scheduler
loads requests with live participants from PostgreSQL in queue order.
Disconnect clears readiness before reading the affected requests for
notifications. If that read fails, other clients may see outdated readiness
until their next update or reconnect. Idle wallets leave the registry.

## Shutdown

Ctrl+C or Unix SIGTERM stops the listener and cancels active connections.
The coordinator aborts unfinished MPC attempts, processes any results already
confirmed, waits for WebSocket handlers and attempt monitors, then closes
the PostgreSQL pool. PostgreSQL retains wallet manifests, ordered joins, creation
outcomes, transaction requests, approvals and final signatures. Connections,
readiness and MPC sessions expire. Pending work requires fresh joins or
approvals. Repeating a command preserves the original consent and order.

A crash after participants confirm an MPC result but before the coordinator
commits it can leave a failed creation or a pending signing request. Check
client records for an existing signature before approving a retry.

Each wallet connection has a bounded queue of 64 events. A full queue
disconnects that signer so it can reconnect for a fresh snapshot. Other
connections continue without waiting for the slow socket.

## Authenticated wallet connection

At `/v1/wallets/ws` a fresh challenge authenticates the Ed25519 and X25519 public identity. Each identity has one live wallet connection. A snapshot of joined wallets and transactions ends with `Synced`. Later events carry the same state. Disconnecting clears readiness and preserves membership and approvals across restarts.

During login the coordinator reserves the signing key and locks the signer’s
joined wallets in wallet ID order. It reads one snapshot and registers the
live event sender before releasing those locks. Updates then queue while the
client receives the snapshot. Unrelated wallets remain available.

A wallet ID commits to the sorted public identities, threshold and a public 32-byte nonce. Only roster members can inspect a wallet. Inspection does not subscribe them. The signed `JoinWallet` command registers the wallet if needed, subscribes the member and authorizes creation. Both `JoinWallet` and `WalletUpdated` carry the wallet configuration in the `manifest` field. Only joined members receive wallet updates.

## MPC connection

For each scheduled attempt, signers open a separate connection at `/v1/wallets/ws/mpc` and authenticate against the session commitment. The coordinator relays signed envelopes between participants. A disconnect aborts an unfinished attempt.

## Scheduling

Every participant must join and be ready before creation. All signers must confirm local share storage with the same public key before the wallet becomes usable. Failed creation requires a new wallet nonce.

For a created wallet the first signed approval prepares an immutable request. Later approvals must match its ID, JSON and digest. The server counts each signer once. It selects the first eligible request and exactly the threshold number of ready approvers in approval order. Other requests wait. Each attempt gets a fresh nonce. Failure preserves approvals and clears readiness for that request.
