//! Authenticate signers and relay messages for one MPC attempt.
use super::{bounded, receive, request_proof, send, serve};
use crate::registry::Registry;
use anyhow::{Result, anyhow};
use axum::{
    extract::{State, WebSocketUpgrade, ws::WebSocket},
    response::Response,
};
use protocol::{Envelope, MPC_TIMEOUT, SessionAuthentication};
use std::sync::Arc;

/// Open an MPC connection for one scheduled attempt.
pub(crate) async fn upgrade(
    State(registry): State<Arc<Registry>>,
    ws: WebSocketUpgrade,
) -> Response {
    let task = registry.tasks.token();
    bounded(ws).on_upgrade(move |socket| serve(socket, registry, task, run))
}

/// Authenticates a signer, registers it with its session, and pumps messages until the connection ends.
async fn run(socket: &mut WebSocket, registry: &Arc<Registry>) -> Result<()> {
    let (challenge, authentication) =
        request_proof::<SessionAuthentication>(socket, &registry.shutdown).await?;
    let commitment = authentication.verify(challenge)?;
    let session_index = authentication.session_index;
    let session = registry.session_by_commitment(&commitment)?;
    let mut outbound_messages = session.join(session_index).await?;

    // Socket writes happen outside the session lock so a slow client cannot hold it.
    let exchange = async {
        loop {
            tokio::select! {
                message = outbound_messages.recv() => {
                    let Some(message) = message else { return Ok(()) };
                    send(socket, &message).await?;
                }
                message = receive::<Envelope>(socket) => {
                    session.relay(session_index, message?).await?;
                }
            }
        }
    };
    let result = tokio::select! {
        biased;
        _ = session.cancellation.cancelled() => Err(anyhow!("wallet session aborted")),
        _ = tokio::time::sleep(MPC_TIMEOUT) => Err(anyhow!("wallet session timed out")),
        result = exchange => result,
    };

    // Losing a signer aborts an unfinished attempt. Completed sessions ignore aborts.
    session.abort().await;
    result
}
