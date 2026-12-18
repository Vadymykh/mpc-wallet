//! Authenticate wallet clients and exchange commands and events.
use super::{bounded, receive, request_proof, send, serve};
use crate::registry::Registry;
use anyhow::Result;
use axum::{
    extract::{State, WebSocketUpgrade, ws::WebSocket},
    response::Response,
};
use protocol::{
    Identity,
    workflow::{Command, Event, Login},
};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Keep a wallet connection open across creation and signing attempts.
pub(crate) async fn upgrade(
    State(registry): State<Arc<Registry>>,
    ws: WebSocketUpgrade,
) -> Response {
    let task = registry.tasks.token();
    bounded(ws).on_upgrade(move |socket| serve(socket, registry, task, run))
}

/// Authenticate and subscribe before sending the wallet snapshot.
async fn run(socket: &mut WebSocket, registry: &Arc<Registry>) -> Result<()> {
    let (challenge, login) = request_proof::<Login>(socket, &registry.shutdown).await?;
    login.verify(challenge)?;
    let identity = login.identity;
    let cancellation = registry.shutdown.child_token();
    let (snapshot, events) = registry
        .register_signer(&identity, cancellation.clone())
        .await?;
    let result = exchange_events(socket, registry, &identity, snapshot, events, cancellation).await;
    registry.disconnect_signer(&identity).await;
    result
}

/// Finish the snapshot before delivering live updates. Never hold the lock during socket I/O.
async fn exchange_events(
    socket: &mut WebSocket,
    registry: &Arc<Registry>,
    identity: &Identity,
    snapshot: Vec<Event>,
    mut events: mpsc::Receiver<Event>,
    cancellation: CancellationToken,
) -> Result<()> {
    for event in snapshot.into_iter().chain([Event::Synced]) {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Ok(()),
            result = send(socket, &event) => result?,
        }
    }
    loop {
        let event = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Ok(()),
            event = events.recv() => {
                let Some(event) = event else { return Ok(()) };
                event
            }
            command = receive::<Command>(socket) => {
                match registry.handle_wallet_command(identity, command?).await {
                    Ok(()) => continue,
                    Err(error) => Event::Error(error.to_string()),
                }
            }
        };
        tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            result = send(socket, &event) => result?,
        }
    }
}
