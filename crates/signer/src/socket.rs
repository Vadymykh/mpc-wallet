//! Size-limited binary WebSockets shared by wallet and MPC connections.
use anyhow::{Result, bail, ensure};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use protocol::{MAX_FRAME, ServerMessage};
use serde::{Serialize, de::DeserializeOwned};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

/// WebSocket connection to the coordinator over plain TCP or TLS.
pub(crate) type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Open a connection and answer its fresh challenge before exchanging messages.
pub(super) async fn connect<T: Serialize>(
    url: &str,
    answer_challenge: impl FnOnce([u8; 32]) -> Result<T>,
) -> Result<(SplitSink<Socket, Message>, SplitStream<Socket>)> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let (socket, _) = connect_async_with_config(url, Some(config), false).await?;
    let (mut writer, mut reader) = socket.split();
    let ServerMessage::Challenge(challenge) = server_message(&mut reader).await? else {
        bail!("expected coordinator challenge");
    };
    write(&mut writer, &answer_challenge(challenge)?).await?;
    Ok((writer, reader))
}

/// Serializes a protocol message as JSON and sends it in a size-checked binary frame.
pub(crate) async fn write(
    socket: &mut SplitSink<Socket, Message>,
    message: &impl Serialize,
) -> Result<()> {
    let bytes = serde_json::to_vec(message)?;
    ensure!(bytes.len() <= MAX_FRAME, "outgoing frame too large");
    socket.send(Message::Binary(bytes.into())).await?;
    Ok(())
}

/// MPC connection errors terminate the attempt, while wallet errors remain ordinary events.
pub(super) async fn server_message(socket: &mut SplitStream<Socket>) -> Result<ServerMessage> {
    match read(socket).await? {
        ServerMessage::Error(message) => bail!("coordinator: {message}"),
        message => Ok(message),
    }
}

/// Skip ping and pong frames. A close frame ends the connection.
pub(super) async fn read<T: DeserializeOwned>(socket: &mut SplitStream<Socket>) -> Result<T> {
    while let Some(message) = socket.next().await {
        match message? {
            Message::Binary(bytes) => return Ok(serde_json::from_slice(&bytes)?),
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => break,
            _ => bail!("expected a binary protocol frame"),
        }
    }
    bail!("coordinator disconnected")
}
