//! Spec:
//! - `listen --port P --gate-ipv4 A --auth KEY` binds `0.0.0.0:P` for the control connection
//!   and accepts one authenticated reverse tunnel at a time.
//! - After the main session is authenticated, the client requests one `gate_port`; the server binds
//!   `A:gate_port` and forwards every incoming TCP connection as an independent encrypted stream
//!   multiplexed over the control session.
//! - Each forwarded stream derives fresh AES-GCM material from a fresh server ephemeral key plus
//!   the client's static public key. Stream data is never sent in plaintext over the control
//!   channel.
//! - This module owns the server half of the protocol and refers to [`crate::crypto`] and
//!   [`crate::protocol`] for encoding and key derivation.

use crate::{
    cli::ListenConfig,
    crypto::{
        self, EncryptedPayload, Encryptor, Role, SessionCrypters, derive_main_session_keys,
        derive_server_secret, derive_stream_session_keys, load_authorized_key,
        new_server_ephemeral, random_bytes, ready_proof,
    },
    framing::{self, TransportFrame},
    protocol::{self, ControlFrame},
};
use anyhow::{Context, Result, anyhow, bail};
use log::{debug, error, info, warn};
use p256::PublicKey;
use std::{collections::HashMap, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, mpsc, oneshot},
    time::timeout,
};

type ActiveStreams = Arc<Mutex<HashMap<u64, mpsc::Sender<InboundStreamMessage>>>>;
type PendingStreams = Arc<Mutex<HashMap<u64, PendingStream>>>;

#[derive(Debug)]
enum InboundStreamMessage {
    Data(EncryptedPayload),
    Close,
}

struct PendingStream {
    ready_tx: oneshot::Sender<Result<SessionCrypters, String>>,
    crypters: SessionCrypters,
}

pub async fn run(config: ListenConfig) -> Result<()> {
    let authorized_key = load_authorized_key(&config.auth)?;
    validate_gate_bind_ipv4(config.gate_ipv4).await?;
    let listener = TcpListener::bind(("0.0.0.0", config.port))
        .await
        .with_context(|| format!("failed to bind control listener on {}", config.port))?;
    info!(
        "listening for control connections on 0.0.0.0:{}",
        config.port
    );

    loop {
        let (stream, remote_addr) = listener.accept().await?;
        debug!("accepted control connection from {remote_addr}");
        if let Err(error) = handle_control_session(stream, authorized_key, config.gate_ipv4).await {
            error!("control session ended with error: {error:#}");
        } else {
            info!("control session ended");
        }
    }
}

async fn validate_gate_bind_ipv4(gate_ipv4: Ipv4Addr) -> Result<()> {
    let probe = TcpListener::bind((gate_ipv4, 0)).await.with_context(|| {
        format!(
            "gate IPv4 address {gate_ipv4} is not available for binding on this machine; \
                 choose one of this host's IPv4 addresses, 127.0.0.1, or 0.0.0.0"
        )
    })?;
    drop(probe);
    Ok(())
}

async fn handle_control_session(
    stream: TcpStream,
    authorized_key: PublicKey,
    gate_ipv4: Ipv4Addr,
) -> Result<()> {
    let (stream, session_id, main_send, mut main_recv, gate_listener) =
        perform_handshake(stream, authorized_key, gate_ipv4).await?;
    let (read_half, write_half) = stream.into_split();
    let (outbound_tx, outbound_rx) = mpsc::channel(256);
    let pending_streams = Arc::new(Mutex::new(HashMap::new()));
    let active_streams = Arc::new(Mutex::new(HashMap::new()));

    let writer_handle = tokio::spawn(control_writer(write_half, outbound_rx, main_send));
    let gate_handle = tokio::spawn(gate_accept_loop(
        gate_listener,
        authorized_key,
        session_id,
        outbound_tx.clone(),
        pending_streams.clone(),
        active_streams.clone(),
    ));

    let reader_result = control_reader(
        read_half,
        &mut main_recv,
        pending_streams.clone(),
        active_streams.clone(),
    )
    .await;

    drop(outbound_tx);
    gate_handle.abort();
    writer_handle.abort();
    drain_pending_streams(&pending_streams).await;
    active_streams.lock().await.clear();

    log_background_task_result("gate accept loop", gate_handle).await;
    log_background_task_result("control writer", writer_handle).await;
    reader_result
}

async fn perform_handshake(
    mut stream: TcpStream,
    authorized_key: PublicKey,
    gate_ipv4: Ipv4Addr,
) -> Result<(
    TcpStream,
    [u8; 16],
    Encryptor,
    crypto::Decryptor,
    TcpListener,
)> {
    debug!("starting server handshake");
    let client_hello = match framing::read_frame(&mut stream).await? {
        Some(TransportFrame::ClientHello(frame)) => frame,
        Some(_) => bail!("expected ClientHello"),
        None => bail!("control connection closed before handshake"),
    };
    if client_hello.version != protocol::VERSION {
        bail!(
            "unsupported client protocol version {}",
            client_hello.version
        );
    }

    let session_id = random_bytes::<16>();
    let server_nonce = random_bytes::<16>();
    let ephemeral = new_server_ephemeral();
    let server_ephemeral_public = ephemeral.public_bytes;
    let shared_secret = derive_server_secret(ephemeral, &authorized_key);

    let server_hello = protocol::ServerHello {
        version: protocol::VERSION,
        session_id,
        server_nonce,
        server_ephemeral_public,
    };
    framing::write_frame(
        &mut stream,
        &TransportFrame::ServerHello(server_hello.clone()),
    )
    .await?;

    let session_keys = derive_main_session_keys(
        &shared_secret,
        &client_hello.client_nonce,
        &server_hello.server_nonce,
        &server_hello.session_id,
        &server_hello.server_ephemeral_public,
    )?;
    let mut main_crypters = session_keys.for_role(Role::Server);

    let encrypted_request = match framing::read_frame(&mut stream).await? {
        Some(TransportFrame::MainEncrypted(frame)) => frame,
        Some(_) => bail!("expected encrypted tunnel request"),
        None => bail!("control connection closed before tunnel request"),
    };
    let plaintext = main_crypters
        .recv
        .decrypt(&encrypted_request, b"jsh-main")?;
    let control = protocol::decode_control_frame(&plaintext)?;
    let gate_port = match control {
        ControlFrame::TunnelRequest { gate_port } => gate_port,
        other => bail!("expected TunnelRequest, got {other:?}"),
    };

    let gate_listener = match TcpListener::bind((gate_ipv4, gate_port)).await {
        Ok(listener) => listener,
        Err(error) => {
            let reject = ControlFrame::TunnelReject {
                reason: format!("failed to bind {gate_ipv4}:{gate_port}: {error}"),
            };
            send_encrypted_control(&mut stream, &mut main_crypters.send, &reject).await?;
            bail!("failed to bind gate listener: {error}");
        }
    };

    let ready = ControlFrame::TunnelReady { gate_port };
    send_encrypted_control(&mut stream, &mut main_crypters.send, &ready).await?;
    info!("control session authenticated; gate listener bound to {gate_ipv4}:{gate_port}");

    Ok((
        stream,
        session_id,
        main_crypters.send,
        main_crypters.recv,
        gate_listener,
    ))
}

async fn send_encrypted_control<W: AsyncWrite + Unpin>(
    writer: &mut W,
    encryptor: &mut Encryptor,
    frame: &ControlFrame,
) -> Result<()> {
    let plaintext = protocol::encode_control_frame(frame);
    let encrypted = encryptor.encrypt(&plaintext, b"jsh-main")?;
    framing::write_frame(writer, &TransportFrame::MainEncrypted(encrypted)).await
}

async fn control_writer(
    mut write_half: tokio::net::tcp::OwnedWriteHalf,
    mut outbound_rx: mpsc::Receiver<ControlFrame>,
    mut encryptor: Encryptor,
) -> Result<()> {
    while let Some(frame) = outbound_rx.recv().await {
        send_encrypted_control(&mut write_half, &mut encryptor, &frame).await?;
    }
    write_half.shutdown().await?;
    Ok(())
}

async fn control_reader(
    mut read_half: tokio::net::tcp::OwnedReadHalf,
    main_recv: &mut crypto::Decryptor,
    pending_streams: PendingStreams,
    active_streams: ActiveStreams,
) -> Result<()> {
    while let Some(frame) = framing::read_frame(&mut read_half).await? {
        let encrypted = match frame {
            TransportFrame::MainEncrypted(frame) => frame,
            other => bail!("unexpected transport frame after handshake: {other:?}"),
        };
        let plaintext = main_recv.decrypt(&encrypted, b"jsh-main")?;
        let control = protocol::decode_control_frame(&plaintext)?;
        handle_incoming_control(control, &pending_streams, &active_streams).await?;
    }
    Ok(())
}

async fn handle_incoming_control(
    control: ControlFrame,
    pending_streams: &PendingStreams,
    active_streams: &ActiveStreams,
) -> Result<()> {
    match control {
        ControlFrame::StreamReady { stream_id, proof } => {
            let pending = pending_streams.lock().await.remove(&stream_id);
            if let Some(mut pending) = pending {
                let aad = protocol::stream_ready_aad(stream_id);
                let result = match pending.crypters.recv.decrypt(&proof, &aad) {
                    Ok(plaintext) if plaintext == ready_proof() => Ok(pending.crypters),
                    Ok(_) => Err("received invalid stream ready proof".to_string()),
                    Err(error) => Err(error.to_string()),
                };
                let _ = pending.ready_tx.send(result);
            }
            Ok(())
        }
        ControlFrame::StreamReject { stream_id, reason } => {
            if let Some(pending) = pending_streams.lock().await.remove(&stream_id) {
                let _ = pending.ready_tx.send(Err(reason));
            }
            Ok(())
        }
        ControlFrame::StreamData { stream_id, payload } => {
            if let Some(tx) = active_streams.lock().await.get(&stream_id).cloned() {
                let _ = tx.send(InboundStreamMessage::Data(payload)).await;
            }
            Ok(())
        }
        ControlFrame::StreamClosed { stream_id } => {
            if let Some(tx) = active_streams.lock().await.get(&stream_id).cloned() {
                let _ = tx.send(InboundStreamMessage::Close).await;
            }
            Ok(())
        }
        other => bail!("unexpected control frame for server: {other:?}"),
    }
}

async fn gate_accept_loop(
    gate_listener: TcpListener,
    authorized_key: PublicKey,
    session_id: [u8; 16],
    outbound_tx: mpsc::Sender<ControlFrame>,
    pending_streams: PendingStreams,
    active_streams: ActiveStreams,
) -> Result<()> {
    let mut next_stream_id = 1u64;

    loop {
        let (stream, remote_addr) = gate_listener.accept().await?;
        let stream_id = next_stream_id;
        next_stream_id = next_stream_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("stream id exhausted"))?;
        debug!("accepted gate connection {stream_id} from {remote_addr}");

        tokio::spawn(handle_gate_connection(
            stream,
            stream_id,
            authorized_key,
            session_id,
            outbound_tx.clone(),
            pending_streams.clone(),
            active_streams.clone(),
        ));
    }
}

async fn handle_gate_connection(
    stream: TcpStream,
    stream_id: u64,
    authorized_key: PublicKey,
    session_id: [u8; 16],
    outbound_tx: mpsc::Sender<ControlFrame>,
    pending_streams: PendingStreams,
    active_streams: ActiveStreams,
) -> Result<()> {
    if outbound_tx.is_closed() {
        debug!("stream {stream_id} handshake stopped: control writer already closed");
        bail!("control writer closed before opening stream");
    }

    debug!("starting gate stream handshake for stream {stream_id}");
    let server_nonce = random_bytes::<16>();
    let ephemeral = new_server_ephemeral();
    let server_ephemeral_public = ephemeral.public_bytes;
    let shared_secret = derive_server_secret(ephemeral, &authorized_key);
    let session_keys = derive_stream_session_keys(
        &shared_secret,
        &session_id,
        stream_id,
        &server_nonce,
        &server_ephemeral_public,
    )?;
    let crypters = session_keys.for_role(Role::Server);

    let (ready_tx, ready_rx) = oneshot::channel();
    pending_streams
        .lock()
        .await
        .insert(stream_id, PendingStream { ready_tx, crypters });

    let open = ControlFrame::OpenStream {
        stream_id,
        server_nonce,
        server_ephemeral_public,
    };
    if outbound_tx.send(open).await.is_err() {
        pending_streams.lock().await.remove(&stream_id);
        debug!("stream {stream_id} handshake stopped: control writer closed while opening stream");
        bail!("control writer closed while opening stream");
    }

    let crypters = match timeout(Duration::from_secs(10), ready_rx).await {
        Ok(Ok(Ok(crypters))) => crypters,
        Ok(Ok(Err(reason))) => {
            warn!("stream {stream_id} handshake failed: client rejected stream: {reason}");
            bail!("client rejected stream {stream_id}: {reason}");
        }
        Ok(Err(_)) => {
            warn!("stream {stream_id} handshake failed: handshake channel closed");
            bail!("stream {stream_id} handshake channel closed");
        }
        Err(_) => {
            pending_streams.lock().await.remove(&stream_id);
            warn!("stream {stream_id} handshake failed: timed out waiting for ready");
            bail!("timed out waiting for stream {stream_id} ready");
        }
    };
    debug!("stream {stream_id} handshake completed");

    let (inbound_tx, inbound_rx) = mpsc::channel(64);
    active_streams.lock().await.insert(stream_id, inbound_tx);
    let result =
        bridge_gate_stream(stream, stream_id, crypters, outbound_tx.clone(), inbound_rx).await;
    active_streams.lock().await.remove(&stream_id);
    let _ = outbound_tx
        .send(ControlFrame::StreamClosed { stream_id })
        .await;
    result
}

async fn bridge_gate_stream(
    stream: TcpStream,
    stream_id: u64,
    crypters: SessionCrypters,
    outbound_tx: mpsc::Sender<ControlFrame>,
    mut inbound_rx: mpsc::Receiver<InboundStreamMessage>,
) -> Result<()> {
    debug!("stream {stream_id} forwarding started");
    let (mut tcp_read, mut tcp_write) = stream.into_split();
    let mut send = crypters.send;
    let mut recv = crypters.recv;
    let outbound_for_reader = outbound_tx.clone();
    let data_aad = protocol::stream_data_aad(stream_id);

    let mut read_task = tokio::spawn(async move {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            let read = tcp_read.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            let payload = send.encrypt(&buffer[..read], &data_aad)?;
            outbound_for_reader
                .send(ControlFrame::StreamData { stream_id, payload })
                .await
                .map_err(|_| anyhow!("control writer closed"))?;
        }
        let _ = outbound_for_reader
            .send(ControlFrame::StreamClosed { stream_id })
            .await;
        Ok::<(), anyhow::Error>(())
    });

    let mut write_task = tokio::spawn(async move {
        while let Some(message) = inbound_rx.recv().await {
            match message {
                InboundStreamMessage::Data(payload) => {
                    let plaintext = recv.decrypt(&payload, &data_aad)?;
                    tcp_write.write_all(&plaintext).await?;
                }
                InboundStreamMessage::Close => break,
            }
        }
        tcp_write.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    });

    let result = tokio::select! {
        res = &mut read_task => join_task("server stream reader", res),
        res = &mut write_task => join_task("server stream writer", res),
    };

    read_task.abort();
    write_task.abort();
    if let Err(error) = &result {
        if should_warn_stream_error(error) {
            warn!("stream {stream_id} ended with error: {error:#}");
        } else {
            debug!("stream {stream_id} ended after session shutdown: {error:#}");
        }
    } else {
        debug!("stream {stream_id} forwarding ended");
    }
    result
}

fn join_task(
    label: &str,
    result: Result<Result<(), anyhow::Error>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(inner) => inner.with_context(|| format!("{label} failed")),
        Err(error) if error.is_cancelled() => Ok(()),
        Err(error) => Err(error).with_context(|| format!("{label} panicked")),
    }
}

async fn log_background_task_result(label: &str, handle: tokio::task::JoinHandle<Result<()>>) {
    match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => warn!("{label} ended with error: {error:#}"),
        Err(error) if error.is_cancelled() => {}
        Err(error) => error!("{label} panicked: {error}"),
    }
}

fn should_warn_stream_error(error: &anyhow::Error) -> bool {
    !error
        .chain()
        .map(ToString::to_string)
        .any(|message| matches!(message.as_str(), "control writer closed"))
}

async fn drain_pending_streams(pending_streams: &PendingStreams) {
    let mut guard = pending_streams.lock().await;
    let pending = std::mem::take(&mut *guard);
    drop(guard);

    for (_, pending) in pending {
        let _ = pending
            .ready_tx
            .send(Err("control session closed".to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::JoinHandle;

    #[tokio::test]
    async fn task_join_helper_accepts_cancelled_task() -> Result<()> {
        let task: JoinHandle<Result<()>> = tokio::spawn(async { Ok(()) });
        task.abort();
        let result = task.await;
        assert!(join_task("cancelled", result).is_ok());
        Ok(())
    }
}
