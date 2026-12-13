//! In-memory coordinator for wallet creation and signing.

mod session;
mod workflow;

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    response::Response,
    routing::get,
};
use protocol::{CREATION_TIMEOUT, Envelope, Join, MAX_FRAME, ServerMessage};
use rand::{RngCore, rngs::OsRng};
use session::Sessions;
use std::time::Duration;

/// Build the WebSocket router with an empty session registry.
pub fn app() -> Router {
    Router::new()
        .route("/v1/wallets/ws", get(workflow::upgrade))
        .route("/v1/wallets/ws/relay", get(upgrade))
        .with_state(Sessions::default())
}

/// Apply protocol frame limits and upgrade the request to a WebSocket.
async fn upgrade(State(sessions): State<Sessions>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| connect(socket, sessions))
}

/// Run a signer connection and report any failure before disconnecting.
async fn connect(mut socket: WebSocket, sessions: Sessions) {
    if let Err(error) = connection(&mut socket, &sessions).await {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            send(&mut socket, ServerMessage::Error(error.to_string())),
        )
        .await;
    }
}

/// Authenticates a signer, registers it with its session, and pumps messages until the connection ends.
async fn connection(socket: &mut WebSocket, sessions: &Sessions) -> Result<()> {
    // Binding the join to this socket’s nonce prevents reuse of a captured join.
    let mut challenge = [0; 32];
    OsRng.try_fill_bytes(&mut challenge)?;
    let join = tokio::time::timeout(Duration::from_secs(10), async {
        send(socket, ServerMessage::Challenge(challenge)).await?;
        receive::<Join>(socket).await
    })
    .await??;
    let signer = join.signer;
    let (session_id, mut rx) = session::register(sessions, join, challenge).await?;

    // Socket writes happen outside the session lock so a slow client cannot hold it.
    let result = tokio::time::timeout(CREATION_TIMEOUT, async {
        loop {
            tokio::select! {
                message = rx.recv() => {
                    let Some(message) = message else { return Ok(()) };
                    send(socket, message).await?;
                }
                message = receive::<Envelope>(socket) => {
                    let message = message?;
                    let mut sessions = sessions.lock().await;
                    let session = sessions.sessions.get_mut(&session_id).context("missing session")?;
                    session.relay(signer, message)?;
                }
            }
        }
    })
    .await;

    // Losing a signer aborts an unfinished attempt. Ready sessions retain their metadata.
    if let Some(session) = sessions.lock().await.sessions.get_mut(&session_id) {
        session.abort();
    }
    result?
}

/// Serialize a coordinator message into a binary WebSocket frame.
async fn send(socket: &mut WebSocket, message: ServerMessage) -> Result<()> {
    socket
        .send(Message::Binary(serde_json::to_vec(&message)?.into()))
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
