//! Authenticate signers and relay messages for one MPC attempt.
use super::{bounded, receive, request_proof, send, serve};
use crate::registry::Registry;
use anyhow::Result;
use axum::{
    extract::{State, WebSocketUpgrade, ws::WebSocket},
    response::Response,
};
use protocol::{Envelope, MPC_TIMEOUT, SessionAuthentication};

/// Open an MPC connection for one scheduled attempt.
pub(crate) async fn upgrade(State(registry): State<Registry>, ws: WebSocketUpgrade) -> Response {
    bounded(ws).on_upgrade(move |socket| serve(socket, registry, run))
}

/// Authenticates a signer, registers it with its session, and pumps messages until the connection ends.
async fn run(socket: &mut WebSocket, registry: &Registry) -> Result<()> {
    let (challenge, authentication) = request_proof::<SessionAuthentication>(socket).await?;
    let commitment = authentication.verify(challenge)?;
    let session_index = authentication.session_index;
    let session = registry.session(&commitment).await?;
    let mut outbound_messages = session.join(session_index).await?;

    // Socket writes happen outside the session lock so a slow client cannot hold it.
    let result = tokio::time::timeout(MPC_TIMEOUT, async {
        loop {
            tokio::select! {
                message = outbound_messages.recv() => {
                    let Some(message) = message else { return Ok(()) };
                    send(socket, &message).await?;
                }
                message = receive::<Envelope>(socket) => {
                    let message = message?;
                    session.relay(session_index, message).await?;
                }
            }
        }
    })
    .await;

    // Losing a signer aborts an unfinished attempt. Completed sessions ignore aborts.
    session.abort().await;
    result?
}
