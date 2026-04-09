//! Spec:
//! - `jsh` protocol version is fixed at `1`.
//! - The handshake starts with unencrypted `ClientHello` and `ServerHello` transport frames.
//! - Once both peers derive the main session key, all following transport frames are
//!   `MainEncrypted`, and their plaintext is a `ControlFrame`.
//! - One reverse tunnel binds exactly one gate port on the server, and one control connection can
//!   carry many concurrent forwarded TCP streams identified by `stream_id`.
//! - Each stream starts with `OpenStream` and must be acknowledged with either `StreamReady` or
//!   `StreamReject`. Stream payloads then use `StreamData` and end with `StreamClosed`.
//! - Crypto material for `StreamReady` and `StreamData` is defined in [`crate::crypto`].

use crate::crypto::{EncryptedPayload, NONCE_LEN};
use anyhow::{Context, Result, bail};

pub const VERSION: u16 = 1;
pub const CLIENT_HELLO_LEN: usize = 2 + 16;
pub const SERVER_HELLO_LEN: usize = 2 + 16 + 16 + 65;
const STREAM_READY_KIND: u8 = 1;
const STREAM_DATA_KIND: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub version: u16,
    pub client_nonce: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    pub version: u16,
    pub session_id: [u8; 16],
    pub server_nonce: [u8; 16],
    pub server_ephemeral_public: [u8; 65],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlFrame {
    TunnelRequest {
        gate_port: u16,
    },
    TunnelReady {
        gate_port: u16,
    },
    TunnelReject {
        reason: String,
    },
    OpenStream {
        stream_id: u64,
        server_nonce: [u8; 16],
        server_ephemeral_public: [u8; 65],
    },
    StreamReady {
        stream_id: u64,
        proof: EncryptedPayload,
    },
    StreamReject {
        stream_id: u64,
        reason: String,
    },
    StreamData {
        stream_id: u64,
        payload: EncryptedPayload,
    },
    StreamClosed {
        stream_id: u64,
    },
}

pub fn encode_client_hello(frame: &ClientHello) -> [u8; CLIENT_HELLO_LEN] {
    let mut out = [0u8; CLIENT_HELLO_LEN];
    out[..2].copy_from_slice(&frame.version.to_be_bytes());
    out[2..].copy_from_slice(&frame.client_nonce);
    out
}

pub fn decode_client_hello(bytes: &[u8]) -> Result<ClientHello> {
    let mut cursor = Cursor::new(bytes);
    let version = cursor.read_u16()?;
    let client_nonce = cursor.read_fixed::<16>()?;
    cursor.finish()?;
    Ok(ClientHello {
        version,
        client_nonce,
    })
}

pub fn encode_server_hello(frame: &ServerHello) -> [u8; SERVER_HELLO_LEN] {
    let mut out = [0u8; SERVER_HELLO_LEN];
    out[..2].copy_from_slice(&frame.version.to_be_bytes());
    out[2..18].copy_from_slice(&frame.session_id);
    out[18..34].copy_from_slice(&frame.server_nonce);
    out[34..].copy_from_slice(&frame.server_ephemeral_public);
    out
}

pub fn decode_server_hello(bytes: &[u8]) -> Result<ServerHello> {
    let mut cursor = Cursor::new(bytes);
    let version = cursor.read_u16()?;
    let session_id = cursor.read_fixed::<16>()?;
    let server_nonce = cursor.read_fixed::<16>()?;
    let server_ephemeral_public = cursor.read_fixed::<65>()?;
    cursor.finish()?;
    Ok(ServerHello {
        version,
        session_id,
        server_nonce,
        server_ephemeral_public,
    })
}

pub fn encode_encrypted_payload(payload: &EncryptedPayload) -> Vec<u8> {
    let mut out = Vec::with_capacity(NONCE_LEN + 4 + payload.ciphertext.len());
    out.extend_from_slice(&payload.nonce);
    let len = u32::try_from(payload.ciphertext.len()).expect("ciphertext fits in u32");
    push_u32(&mut out, len);
    out.extend_from_slice(&payload.ciphertext);
    out
}

pub fn decode_encrypted_payload(bytes: &[u8]) -> Result<EncryptedPayload> {
    let mut cursor = Cursor::new(bytes);
    let nonce = cursor.read_fixed::<NONCE_LEN>()?;
    let ciphertext = cursor.read_vec_u32()?;
    cursor.finish()?;
    Ok(EncryptedPayload { nonce, ciphertext })
}

pub fn encode_control_frame(frame: &ControlFrame) -> Vec<u8> {
    let mut out = Vec::new();
    match frame {
        ControlFrame::TunnelRequest { gate_port } => {
            out.push(1);
            push_u16(&mut out, *gate_port);
        }
        ControlFrame::TunnelReady { gate_port } => {
            out.push(2);
            push_u16(&mut out, *gate_port);
        }
        ControlFrame::TunnelReject { reason } => {
            out.push(3);
            push_string(&mut out, reason);
        }
        ControlFrame::OpenStream {
            stream_id,
            server_nonce,
            server_ephemeral_public,
        } => {
            out.push(4);
            push_u64(&mut out, *stream_id);
            out.extend_from_slice(server_nonce);
            out.extend_from_slice(server_ephemeral_public);
        }
        ControlFrame::StreamReady { stream_id, proof } => {
            out.push(5);
            push_u64(&mut out, *stream_id);
            out.extend_from_slice(&encode_encrypted_payload(proof));
        }
        ControlFrame::StreamReject { stream_id, reason } => {
            out.push(6);
            push_u64(&mut out, *stream_id);
            push_string(&mut out, reason);
        }
        ControlFrame::StreamData { stream_id, payload } => {
            out.push(7);
            push_u64(&mut out, *stream_id);
            out.extend_from_slice(&encode_encrypted_payload(payload));
        }
        ControlFrame::StreamClosed { stream_id } => {
            out.push(8);
            push_u64(&mut out, *stream_id);
        }
    }
    out
}

pub fn decode_control_frame(bytes: &[u8]) -> Result<ControlFrame> {
    let mut cursor = Cursor::new(bytes);
    let kind = cursor.read_u8()?;
    let frame = match kind {
        1 => ControlFrame::TunnelRequest {
            gate_port: cursor.read_u16()?,
        },
        2 => ControlFrame::TunnelReady {
            gate_port: cursor.read_u16()?,
        },
        3 => ControlFrame::TunnelReject {
            reason: cursor.read_string()?,
        },
        4 => ControlFrame::OpenStream {
            stream_id: cursor.read_u64()?,
            server_nonce: cursor.read_fixed::<16>()?,
            server_ephemeral_public: cursor.read_fixed::<65>()?,
        },
        5 => {
            let stream_id = cursor.read_u64()?;
            let proof = decode_encrypted_payload(cursor.remaining())?;
            cursor.advance_to_end();
            ControlFrame::StreamReady { stream_id, proof }
        }
        6 => ControlFrame::StreamReject {
            stream_id: cursor.read_u64()?,
            reason: cursor.read_string()?,
        },
        7 => {
            let stream_id = cursor.read_u64()?;
            let payload = decode_encrypted_payload(cursor.remaining())?;
            cursor.advance_to_end();
            ControlFrame::StreamData { stream_id, payload }
        }
        8 => ControlFrame::StreamClosed {
            stream_id: cursor.read_u64()?,
        },
        _ => bail!("received unknown control frame kind {kind}"),
    };
    cursor.finish()?;
    Ok(frame)
}

pub fn stream_ready_aad(stream_id: u64) -> [u8; 9] {
    stream_aad(STREAM_READY_KIND, stream_id)
}

pub fn stream_data_aad(stream_id: u64) -> [u8; 9] {
    stream_aad(STREAM_DATA_KIND, stream_id)
}

#[derive(Debug)]
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        let byte = *self
            .bytes
            .get(self.offset)
            .context("unexpected end of frame")?;
        self.offset += 1;
        Ok(byte)
    }

    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.read_fixed::<2>()?))
    }

    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.read_fixed::<8>()?))
    }

    fn read_vec_u32(&mut self) -> Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        self.read_exact(len).map(|bytes| bytes.to_vec())
    }

    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    fn read_string(&mut self) -> Result<String> {
        let len = self.read_u16()? as usize;
        let bytes = self.read_exact(len)?;
        String::from_utf8(bytes.to_vec()).context("invalid utf-8 string")
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = self.read_exact(N)?;
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid fixed-size frame field"))
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .context("frame length overflow")?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .context("unexpected end of frame")?;
        self.offset = end;
        Ok(bytes)
    }

    fn remaining(&self) -> &'a [u8] {
        &self.bytes[self.offset..]
    }

    fn advance_to_end(&mut self) {
        self.offset = self.bytes.len();
    }

    fn finish(self) -> Result<()> {
        if self.offset != self.bytes.len() {
            bail!("received frame with trailing bytes");
        }
        Ok(())
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_string(out: &mut Vec<u8>, value: &str) {
    let len = u16::try_from(value.len()).expect("control strings stay short");
    push_u16(out, len);
    out.extend_from_slice(value.as_bytes());
}

fn stream_aad(kind: u8, stream_id: u64) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[0] = kind;
    aad[1..].copy_from_slice(&stream_id.to_be_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_frames_round_trip() -> Result<()> {
        let frames = vec![
            ControlFrame::TunnelRequest { gate_port: 18080 },
            ControlFrame::TunnelReady { gate_port: 18080 },
            ControlFrame::TunnelReject {
                reason: "busy".to_string(),
            },
            ControlFrame::OpenStream {
                stream_id: 7,
                server_nonce: [1u8; 16],
                server_ephemeral_public: [2u8; 65],
            },
            ControlFrame::StreamReady {
                stream_id: 8,
                proof: EncryptedPayload {
                    nonce: [3u8; 12],
                    ciphertext: vec![4, 5, 6],
                },
            },
            ControlFrame::StreamReject {
                stream_id: 9,
                reason: "no local listener".to_string(),
            },
            ControlFrame::StreamData {
                stream_id: 10,
                payload: EncryptedPayload {
                    nonce: [7u8; 12],
                    ciphertext: vec![8, 9],
                },
            },
            ControlFrame::StreamClosed { stream_id: 11 },
        ];

        for frame in frames {
            let encoded = encode_control_frame(&frame);
            let decoded = decode_control_frame(&encoded)?;
            assert_eq!(decoded, frame);
        }
        Ok(())
    }

    #[test]
    fn hello_frames_round_trip() -> Result<()> {
        let client = ClientHello {
            version: VERSION,
            client_nonce: [1u8; 16],
        };
        assert_eq!(decode_client_hello(&encode_client_hello(&client))?, client);

        let server = ServerHello {
            version: VERSION,
            session_id: [2u8; 16],
            server_nonce: [3u8; 16],
            server_ephemeral_public: [4u8; 65],
        };
        assert_eq!(decode_server_hello(&encode_server_hello(&server))?, server);
        Ok(())
    }
}
