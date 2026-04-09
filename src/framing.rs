//! Spec:
//! - The transport between the `listen` server and the `reverse-tunnel` client is a single TCP
//!   connection carrying length-prefixed frames.
//! - Each frame is encoded as `u32 length || u8 kind || payload[length - 1]`, where `length`
//!   counts the kind byte and payload bytes.
//! - Handshake frames stay unencrypted until the main session keys are derived. Afterwards every
//!   transport frame is `MainEncrypted`, whose payload is defined in [`crate::crypto`] and whose
//!   plaintext is a [`crate::protocol::ControlFrame`].

use crate::{
    crypto::{EncryptedPayload, NONCE_LEN},
    protocol,
};
use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportFrame {
    ClientHello(protocol::ClientHello),
    ServerHello(protocol::ServerHello),
    MainEncrypted(EncryptedPayload),
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &TransportFrame,
) -> Result<()> {
    match frame {
        TransportFrame::ClientHello(frame) => {
            let payload = protocol::encode_client_hello(frame);
            writer
                .write_u32((1 + protocol::CLIENT_HELLO_LEN) as u32)
                .await?;
            writer.write_u8(1).await?;
            writer.write_all(&payload).await?;
        }
        TransportFrame::ServerHello(frame) => {
            let payload = protocol::encode_server_hello(frame);
            writer
                .write_u32((1 + protocol::SERVER_HELLO_LEN) as u32)
                .await?;
            writer.write_u8(2).await?;
            writer.write_all(&payload).await?;
        }
        TransportFrame::MainEncrypted(frame) => {
            let payload_len = NONCE_LEN
                .checked_add(4)
                .and_then(|len| len.checked_add(frame.ciphertext.len()))
                .context("frame length overflow")?;
            let frame_len = 1usize
                .checked_add(payload_len)
                .context("frame length overflow")?;
            let frame_len = u32::try_from(frame_len).context("frame too large")?;
            let ciphertext_len =
                u32::try_from(frame.ciphertext.len()).context("encrypted payload too large")?;

            writer.write_u32(frame_len).await?;
            writer.write_u8(3).await?;
            writer.write_all(&frame.nonce).await?;
            writer.write_u32(ciphertext_len).await?;
            writer.write_all(&frame.ciphertext).await?;
        }
    }

    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<TransportFrame>> {
    let frame_len = match reader.read_u32().await {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    };

    if frame_len == 0 {
        bail!("received zero-length frame");
    }

    let kind = reader.read_u8().await?;
    let payload_len = usize::try_from(frame_len - 1).context("invalid payload length")?;
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;

    let frame = match kind {
        1 => TransportFrame::ClientHello(protocol::decode_client_hello(&payload)?),
        2 => TransportFrame::ServerHello(protocol::decode_server_hello(&payload)?),
        3 => TransportFrame::MainEncrypted(protocol::decode_encrypted_payload(&payload)?),
        _ => bail!("received unknown transport frame kind {kind}"),
    };

    Ok(Some(frame))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ClientHello, ServerHello};

    #[tokio::test]
    async fn round_trips_transport_frames() -> Result<()> {
        let client = TransportFrame::ClientHello(ClientHello {
            version: protocol::VERSION,
            client_nonce: [1u8; 16],
        });
        let server = TransportFrame::ServerHello(ServerHello {
            version: protocol::VERSION,
            session_id: [2u8; 16],
            server_nonce: [3u8; 16],
            server_ephemeral_public: [4u8; 65],
        });
        let encrypted = TransportFrame::MainEncrypted(EncryptedPayload {
            nonce: [5u8; 12],
            ciphertext: vec![6, 7, 8],
        });

        let (mut writer, mut reader) = tokio::io::duplex(4096);
        write_frame(&mut writer, &client).await?;
        write_frame(&mut writer, &server).await?;
        write_frame(&mut writer, &encrypted).await?;
        drop(writer);

        assert_eq!(read_frame(&mut reader).await?, Some(client));
        assert_eq!(read_frame(&mut reader).await?, Some(server));
        assert_eq!(read_frame(&mut reader).await?, Some(encrypted));
        assert_eq!(read_frame(&mut reader).await?, None);
        Ok(())
    }
}
