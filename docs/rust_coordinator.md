# Rust coordinator

The Axum server keeps public workflow state in memory. Signers run CGGMP24 locally. Use WSS outside loopback and route both WebSocket paths through the same proxy.

## Authenticated control connection

At `/v1/wallets/ws` a fresh challenge authenticates the Ed25519 and X25519 public identity. Each identity has one live control connection. A snapshot of joined wallets and transactions ends with `Synced`. Later events carry the same state. Disconnecting clears readiness and preserves membership and approvals until server shutdown.

A wallet ID commits to the sorted public identities, threshold and a public 32-byte nonce. Only roster members can inspect a wallet. Inspection does not subscribe them. The signed join initializes or finds the group, subscribes the member and authorizes creation. Only joined members receive events.

## Scheduling

Every participant must join and be ready before creation. All signers must confirm local share storage with the same public key before the wallet becomes usable. Failed creation requires a new wallet nonce.

For a created wallet the first signed approval prepares an immutable request. Later approvals must match its ID, JSON and digest. The server counts each signer once. It selects the first eligible request and exactly the threshold number of ready approvers in approval order. Other requests wait. Each attempt gets a fresh nonce. Failure preserves approvals and clears readiness for that request.

## MPC relay

At `/v1/wallets/ws/relay` signers authenticate again against the scheduled attempt commitment. Unscheduled sessions are rejected. The relay checks signatures, sequence numbers and phase transitions. It forwards broadcasts and routes HPKE ciphertext to its recipient. Creation runs auxiliary generation then key generation. Signing uses the confirmed wallet public key. The coordinator verifies matching results from all selected signers and publishes the signature with recovery parity.

The coordinator cannot resume previously created wallets after a restart. Durable recovery is deferred to the persistence phase.
