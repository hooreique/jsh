//! Spec:
//! - `reverse-tunnel` connects to one remote `listen` server, authenticates with one P-256 private
//!   key, requests one server-side `gate_port`, and forwards that gate to one local
//!   `127.0.0.1:local_port` TCP service.
//! - The main control session derives AES-GCM keys from the client's static private key and the
//!   server's fresh ephemeral public key.
//! - Every `OpenStream` message from the server first tries to connect the target local TCP
//!   service, then derives a fresh per-stream ECDH-derived AES-GCM session, and finally proves
//!   possession of the stream key with an encrypted `StreamReady`.
//! - Multiple concurrent `OpenStream` requests are supported; each runs in its own task and shares
//!   a single encrypted control writer.
//! - The wire format and crypto helpers are specified in [`crate::protocol`] and
//!   [`crate::crypto`].

use crate::{
    cli::ReverseTunnelConfig,
    crypto::{
        self, EncryptedPayload, Encryptor, Role, SessionCrypters, decode_public_key,
        derive_client_secret, derive_main_session_keys, derive_stream_session_keys,
        load_private_key, random_bytes, ready_proof,
    },
    framing::{self, TransportFrame},
    protocol::{self, ControlFrame},
};
use anyhow::{Context, Result, anyhow, bail};
use log::{debug, info, warn};
use p256::SecretKey;
use std::{collections::HashMap, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::{Mutex, mpsc},
};

type ActiveStreams = Arc<Mutex<HashMap<u64, mpsc::Sender<InboundStreamMessage>>>>;

#[derive(Debug)]
enum InboundStreamMessage {
    Data(EncryptedPayload),
    Close,
}

pub async fn run(config: ReverseTunnelConfig) -> Result<()> {
    let remote_host = config.remote_host();
    let client_key = load_private_key(&config.id)?;
    info!(
        "connecting control session to {}:{}",
        remote_host, config.host_port
    );
    let control_stream = match &remote_host {
        crate::cli::RemoteHost::Fqdn(host) => TcpStream::connect((host.as_str(), config.host_port))
            .await
            .with_context(|| format!("failed to connect to {host}:{}", config.host_port))?,
        crate::cli::RemoteHost::Ipv4(ipv4) => {
            TcpStream::connect((*ipv4, config.host_port))
                .await
                .with_context(|| format!("failed to connect to {ipv4}:{}", config.host_port))?
        }
    };

    let (stream, session_id, main_send, mut main_recv) =
        perform_handshake(control_stream, &client_key, config.gate_port).await?;
    info!(
        "reverse tunnel ready via {}:{}; server gate port {} forwards to 127.0.0.1:{}",
        remote_host, config.host_port, config.gate_port, config.local_port
    );
    let (read_half, write_half) = stream.into_split();
    let (outbound_tx, outbound_rx) = mpsc::channel(256);
    let active_streams = Arc::new(Mutex::new(HashMap::new()));

    let writer_handle = tokio::spawn(control_writer(write_half, outbound_rx, main_send));
    let reader_result = control_reader(
        read_half,
        &mut main_recv,
        session_id,
        client_key,
        config.local_port,
        outbound_tx.clone(),
        active_streams.clone(),
    )
    .await;

    drop(outbound_tx);
    writer_handle.abort();
    active_streams.lock().await.clear();
    log_background_task_result("control writer", writer_handle).await;
    if reader_result.is_ok() {
        info!("control session closed");
    }
    reader_result
}

async fn perform_handshake(
    mut stream: TcpStream,
    client_key: &SecretKey,
    gate_port: u16,
) -> Result<(TcpStream, [u8; 16], Encryptor, crypto::Decryptor)> {
    debug!("starting client handshake for gate port {gate_port}");
    let client_nonce = random_bytes::<16>();
    let client_hello = protocol::ClientHello {
        version: protocol::VERSION,
        client_nonce,
    };
    framing::write_frame(&mut stream, &TransportFrame::ClientHello(client_hello)).await?;

    let server_hello = match framing::read_frame(&mut stream).await? {
        Some(TransportFrame::ServerHello(frame)) => frame,
        Some(_) => bail!("expected ServerHello"),
        None => bail!("control connection closed before server hello"),
    };
    if server_hello.version != protocol::VERSION {
        bail!(
            "unsupported server protocol version {}",
            server_hello.version
        );
    }

    let server_ephemeral_public = decode_public_key(&server_hello.server_ephemeral_public)?;
    let shared_secret = derive_client_secret(client_key, &server_ephemeral_public);
    let session_keys = derive_main_session_keys(
        &shared_secret,
        &client_nonce,
        &server_hello.server_nonce,
        &server_hello.session_id,
        &server_hello.server_ephemeral_public,
    )?;
    let mut main_crypters = session_keys.for_role(Role::Client);

    let request = ControlFrame::TunnelRequest { gate_port };
    send_encrypted_control(&mut stream, &mut main_crypters.send, &request).await?;

    let encrypted_response = match framing::read_frame(&mut stream).await? {
        Some(TransportFrame::MainEncrypted(frame)) => frame,
        Some(_) => bail!("expected encrypted tunnel response"),
        None => bail!("control connection closed before tunnel response"),
    };
    let plaintext = main_crypters
        .recv
        .decrypt(&encrypted_response, b"jsh-main")?;
    match protocol::decode_control_frame(&plaintext)? {
        ControlFrame::TunnelReady {
            gate_port: ready_port,
        } if ready_port == gate_port => {}
        ControlFrame::TunnelReady {
            gate_port: ready_port,
        } => {
            bail!("server opened unexpected gate port {ready_port}")
        }
        ControlFrame::TunnelReject { reason } => bail!("server rejected tunnel: {reason}"),
        other => bail!("expected TunnelReady, got {other:?}"),
    }

    debug!("client handshake completed for gate port {gate_port}");
    Ok((
        stream,
        server_hello.session_id,
        main_crypters.send,
        main_crypters.recv,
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
    session_id: [u8; 16],
    client_key: SecretKey,
    local_port: u16,
    outbound_tx: mpsc::Sender<ControlFrame>,
    active_streams: ActiveStreams,
) -> Result<()> {
    while let Some(frame) = framing::read_frame(&mut read_half).await? {
        let encrypted = match frame {
            TransportFrame::MainEncrypted(frame) => frame,
            other => bail!("unexpected transport frame after handshake: {other:?}"),
        };
        let plaintext = main_recv.decrypt(&encrypted, b"jsh-main")?;
        let control = protocol::decode_control_frame(&plaintext)?;
        handle_incoming_control(
            control,
            session_id,
            &client_key,
            local_port,
            &outbound_tx,
            &active_streams,
        )
        .await?;
    }
    Ok(())
}

async fn handle_incoming_control(
    control: ControlFrame,
    session_id: [u8; 16],
    client_key: &SecretKey,
    local_port: u16,
    outbound_tx: &mpsc::Sender<ControlFrame>,
    active_streams: &ActiveStreams,
) -> Result<()> {
    match control {
        ControlFrame::OpenStream {
            stream_id,
            server_nonce,
            server_ephemeral_public,
        } => {
            debug!("opening local stream {stream_id} on 127.0.0.1:{local_port}");
            let local_stream = match TcpStream::connect(("127.0.0.1", local_port)).await {
                Ok(stream) => stream,
                Err(error) => {
                    warn!(
                        "stream {stream_id} rejected: failed to connect to local port {local_port}: {error}"
                    );
                    outbound_tx
                        .send(ControlFrame::StreamReject {
                            stream_id,
                            reason: format!("failed to connect to 127.0.0.1:{local_port}: {error}"),
                        })
                        .await
                        .map_err(|_| anyhow!("control writer closed"))?;
                    return Ok(());
                }
            };
            let server_public = decode_public_key(&server_ephemeral_public)?;
            let shared_secret = derive_client_secret(client_key, &server_public);
            let session_keys = derive_stream_session_keys(
                &shared_secret,
                &session_id,
                stream_id,
                &server_nonce,
                &server_ephemeral_public,
            )?;

            let mut crypters = session_keys.for_role(Role::Client);
            let proof = crypters
                .send
                .encrypt(ready_proof(), &protocol::stream_ready_aad(stream_id))?;
            let (inbound_tx, inbound_rx) = mpsc::channel(64);
            active_streams.lock().await.insert(stream_id, inbound_tx);
            outbound_tx
                .send(ControlFrame::StreamReady { stream_id, proof })
                .await
                .map_err(|_| anyhow!("control writer closed"))?;

            tokio::spawn(run_local_stream(
                local_stream,
                stream_id,
                crypters,
                outbound_tx.clone(),
                inbound_rx,
                active_streams.clone(),
            ));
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
        other => bail!("unexpected control frame for client: {other:?}"),
    }
}

async fn run_local_stream(
    stream: TcpStream,
    stream_id: u64,
    crypters: SessionCrypters,
    outbound_tx: mpsc::Sender<ControlFrame>,
    inbound_rx: mpsc::Receiver<InboundStreamMessage>,
    active_streams: ActiveStreams,
) -> Result<()> {
    debug!("stream {stream_id} forwarding started");
    let result =
        bridge_local_stream(stream, stream_id, crypters, outbound_tx.clone(), inbound_rx).await;
    active_streams.lock().await.remove(&stream_id);
    let _ = outbound_tx
        .send(ControlFrame::StreamClosed { stream_id })
        .await;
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

async fn bridge_local_stream(
    stream: TcpStream,
    stream_id: u64,
    crypters: SessionCrypters,
    outbound_tx: mpsc::Sender<ControlFrame>,
    mut inbound_rx: mpsc::Receiver<InboundStreamMessage>,
) -> Result<()> {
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
        res = &mut read_task => join_task("client stream reader", res),
        res = &mut write_task => join_task("client stream writer", res),
    };

    read_task.abort();
    write_task.abort();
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
        Err(error) => warn!("{label} panicked: {error}"),
    }
}

fn should_warn_stream_error(error: &anyhow::Error) -> bool {
    !error
        .chain()
        .map(ToString::to_string)
        .any(|message| matches!(message.as_str(), "control writer closed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cli::ListenConfig, server};
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use tempfile::TempDir;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::{Duration, sleep, timeout},
    };

    #[tokio::test]
    async fn reverse_tunnel_echoes_multiple_connections() -> Result<()> {
        let fixture = TestFixture::new()?;
        let control_port = fixture.pick_port().await?;
        let gate_port = fixture.pick_port().await?;
        let local_port = fixture.pick_port().await?;

        let echo_task = tokio::spawn(start_echo_server(local_port));
        let server_task = tokio::spawn(server::run(ListenConfig {
            port: control_port,
            gate_ipv4: std::net::Ipv4Addr::LOCALHOST,
            auth: fixture.public_key_path.clone(),
        }));

        sleep(Duration::from_millis(150)).await;

        let client_task = tokio::spawn(run(ReverseTunnelConfig {
            host_fqdn: None,
            host_ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
            host_port: control_port,
            id: fixture.private_key_path.clone(),
            gate_port,
            local_port,
        }));

        wait_for_gate(gate_port).await?;

        let first = tokio::spawn(round_trip(gate_port, b"alpha"));
        let second = tokio::spawn(round_trip(gate_port, b"bravo"));
        assert_eq!(first.await??, b"echo:alpha");
        assert_eq!(second.await??, b"echo:bravo");

        client_task.abort();
        server_task.abort();
        echo_task.abort();
        Ok(())
    }

    async fn start_echo_server(port: u16) -> Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        loop {
            let (mut stream, _) = listener.accept().await?;
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 1024];
                let read = stream.read(&mut buffer).await?;
                if read > 0 {
                    let mut response = b"echo:".to_vec();
                    response.extend_from_slice(&buffer[..read]);
                    stream.write_all(&response).await?;
                }
                stream.shutdown().await?;
                Ok::<(), anyhow::Error>(())
            });
        }
    }

    async fn round_trip(port: u16, input: &[u8]) -> Result<Vec<u8>> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
        stream.write_all(input).await?;
        let mut output = vec![0u8; 128];
        let read = stream.read(&mut output).await?;
        output.truncate(read);
        Ok(output)
    }

    async fn wait_for_gate(port: u16) -> Result<()> {
        timeout(Duration::from_secs(5), async {
            loop {
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    return Ok::<(), anyhow::Error>(());
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("timed out waiting for gate listener")?
    }

    struct TestFixture {
        _temp_dir: TempDir,
        private_key_path: std::path::PathBuf,
        public_key_path: std::path::PathBuf,
    }

    impl TestFixture {
        fn new() -> Result<Self> {
            let temp_dir = TempDir::new()?;
            let private_key_path = temp_dir.path().join("private-key.pem");
            let public_key_path = temp_dir.path().join("authorized-key.pem");
            let secret = SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
            let public = secret.public_key();
            std::fs::write(&private_key_path, &secret.to_pkcs8_pem(LineEnding::LF)?)?;
            std::fs::write(&public_key_path, public.to_public_key_pem(LineEnding::LF)?)?;
            Ok(Self {
                _temp_dir: temp_dir,
                private_key_path,
                public_key_path,
            })
        }

        async fn pick_port(&self) -> Result<u16> {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
            let port = listener.local_addr()?.port();
            drop(listener);
            Ok(port)
        }
    }
}
