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
use tokio::sync::broadcast;

/// Keep a wallet connection open across creation and signing attempts.
pub(crate) async fn upgrade(State(registry): State<Registry>, ws: WebSocketUpgrade) -> Response {
    bounded(ws).on_upgrade(move |socket| serve(socket, registry, run))
}

/// Authenticate and subscribe before sending the wallet snapshot.
async fn run(socket: &mut WebSocket, registry: &Registry) -> Result<()> {
    let (challenge, login) = request_proof::<Login>(socket).await?;
    login.verify(challenge)?;
    let identity = login.identity;
    let (sender, events) = broadcast::channel(64);
    let snapshot = registry.subscribe(&identity, sender).await?;
    let result = exchange_events(socket, registry, &identity, snapshot, events).await;
    registry.disconnect(&identity).await;
    result
}

/// Finish the snapshot before delivering live updates. Never hold the lock during socket I/O.
async fn exchange_events(
    socket: &mut WebSocket,
    registry: &Registry,
    identity: &Identity,
    snapshot: Vec<Event>,
    mut events: broadcast::Receiver<Event>,
) -> Result<()> {
    for event in snapshot {
        send(socket, &event).await?;
    }
    send(socket, &Event::Synced).await?;
    loop {
        tokio::select! {
            event = events.recv() => send(socket, &event?).await?,
            command = receive::<Command>(socket) => {
                let command = command?;
                let result = registry.apply_command(identity, command).await;
                if let Err(error) = result {
                    send(socket, &Event::Error(error.to_string())).await?;
                }
            }
        }
    }
}
