//! Shared WebSocket limits, challenge exchange, and binary message handling.
pub(super) mod mpc;
pub(super) mod wallet;

use crate::registry::Registry;
use anyhow::{Result, bail};
use axum::extract::{
    WebSocketUpgrade,
    ws::{Message, WebSocket},
};
use protocol::{MAX_FRAME, ServerMessage};
use rand::{RngCore, rngs::OsRng};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::{sync::CancellationToken, task::task_tracker::TaskTrackerToken};

/// Limit both individual frames and reassembled messages.
fn bounded(ws: WebSocketUpgrade) -> WebSocketUpgrade {
    ws.max_message_size(MAX_FRAME).max_frame_size(MAX_FRAME)
}

/// Give the client a bounded opportunity to receive a terminal error.
async fn serve(
    mut socket: WebSocket,
    registry: Arc<Registry>,
    _task: TaskTrackerToken,
    handler: impl AsyncFnOnce(&mut WebSocket, &Arc<Registry>) -> Result<()>,
) {
    let result = handler(&mut socket, &registry).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        if let Err(error) = result
            && !registry.shutdown.is_cancelled()
        {
            let _ = send(&mut socket, &ServerMessage::Error(error.to_string())).await;
        }
        let _ = socket.send(Message::Close(None)).await;
    })
    .await;
}

/// Require a fresh challenge response within the connection deadline.
async fn request_proof<T: serde::de::DeserializeOwned>(
    socket: &mut WebSocket,
    shutdown: &CancellationToken,
) -> Result<([u8; 32], T)> {
    let mut challenge = [0; 32];
    OsRng.try_fill_bytes(&mut challenge)?;
    let response = tokio::select! {
        _ = shutdown.cancelled() => bail!("coordinator shutting down"),
        _ = tokio::time::sleep(Duration::from_secs(10)) => bail!("authentication timed out"),
        result = async {
            send(socket, &ServerMessage::Challenge(challenge)).await?;
            receive(socket).await
        } => result?,
    };
    Ok((challenge, response))
}

/// Serialize a coordinator message into a binary WebSocket frame.
async fn send(socket: &mut WebSocket, message: &impl serde::Serialize) -> Result<()> {
    socket
        .send(Message::Binary(serde_json::to_vec(message)?.into()))
        .await?;
    Ok(())
}

/// Read the next binary protocol message, skipping ping and pong frames.
async fn receive<T: serde::de::DeserializeOwned>(socket: &mut WebSocket) -> Result<T> {
    while let Some(message) = socket.recv().await {
        match message? {
            Message::Binary(bytes) => return Ok(serde_json::from_slice(&bytes)?),
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => break,
            Message::Text(_) => bail!("expected a binary protocol frame"),
        }
    }
    bail!("signer disconnected")
}
