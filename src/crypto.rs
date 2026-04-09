//! Spec:
//! - `jsh` supports exactly the PEM key format described in the user request:
//!   `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`.
//! - The client private key is loaded from PKCS#8 PEM, and the server authorized key is loaded
//!   from SubjectPublicKeyInfo PEM. No other algorithm is accepted.
//! - The main control session is established with `ECDH(server_ephemeral, client_static_public)`,
//!   which the client reproduces with `ECDH(client_static_private, server_ephemeral_public)`.
//! - Each forwarded TCP stream repeats that pattern with a fresh server ephemeral key, producing a
//!   stream-local AES-256-GCM key and direction-specific nonce prefixes.
//! - Nonces are 96-bit values encoded as `prefix[4] || counter_be[8]`. Prefixes are derived from
//!   HKDF output, and counters are monotonically increasing per direction.
//! - Framing details live in [`crate::protocol`] and [`crate::framing`].

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Context, Result, anyhow, bail};
use hkdf::Hkdf;
use p256::{
    PublicKey, SecretKey,
    ecdh::{EphemeralSecret, diffie_hellman},
    elliptic_curve::{
        rand_core::{OsRng, RngCore},
        sec1::ToEncodedPoint,
    },
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use sha2::Sha256;
use std::{fs, path::Path};

const AES_KEY_LEN: usize = 32;
const NONCE_PREFIX_LEN: usize = 4;
pub const NONCE_LEN: usize = 12;
const READY_PROOF: &[u8] = b"stream-ready";
const HKDF_SALT: &[u8] = b"jsh-v1";
const MAIN_CONTEXT_LABEL: &[u8] = b"jsh-main-v1";
const STREAM_CONTEXT_LABEL: &[u8] = b"jsh-stream-v1";
const MAIN_CONTEXT_LEN: usize = MAIN_CONTEXT_LABEL.len() + 16 + 16 + 16 + 65;
const STREAM_CONTEXT_LEN: usize = STREAM_CONTEXT_LABEL.len() + 16 + 8 + 16 + 65;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedPayload {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

#[derive(Debug)]
pub struct HandshakeSecret(pub(crate) Vec<u8>);

#[derive(Debug, Clone)]
pub struct SessionKeys {
    key: [u8; AES_KEY_LEN],
    client_to_server_prefix: [u8; NONCE_PREFIX_LEN],
    server_to_client_prefix: [u8; NONCE_PREFIX_LEN],
}

pub struct SessionCrypters {
    pub send: Encryptor,
    pub recv: Decryptor,
}

pub struct Encryptor {
    cipher: Aes256Gcm,
    prefix: [u8; NONCE_PREFIX_LEN],
    next_counter: u64,
}

pub struct Decryptor {
    cipher: Aes256Gcm,
    prefix: [u8; NONCE_PREFIX_LEN],
    last_counter: Option<u64>,
}

pub struct ServerEphemeral {
    secret: EphemeralSecret,
    pub public_bytes: [u8; 65],
}

pub fn load_private_key(path: &Path) -> Result<SecretKey> {
    let pem = fs::read_to_string(path)
        .with_context(|| format!("failed to read private key {}", path.display()))?;
    SecretKey::from_pkcs8_pem(&pem)
        .with_context(|| format!("failed to parse P-256 private key {}", path.display()))
}

pub fn load_authorized_key(path: &Path) -> Result<PublicKey> {
    let pem = fs::read_to_string(path)
        .with_context(|| format!("failed to read authorized key {}", path.display()))?;
    PublicKey::from_public_key_pem(&pem)
        .with_context(|| format!("failed to parse P-256 public key {}", path.display()))
}

pub fn public_key_bytes(public_key: &PublicKey) -> [u8; 65] {
    let encoded = public_key.to_encoded_point(false);
    let mut bytes = [0u8; 65];
    bytes.copy_from_slice(encoded.as_bytes());
    bytes
}

pub fn decode_public_key(bytes: &[u8; 65]) -> Result<PublicKey> {
    PublicKey::from_sec1_bytes(bytes).context("failed to decode peer ephemeral key")
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn new_server_ephemeral() -> ServerEphemeral {
    let secret = EphemeralSecret::random(&mut OsRng);
    let public = PublicKey::from(&secret);
    ServerEphemeral {
        secret,
        public_bytes: public_key_bytes(&public),
    }
}

pub fn derive_server_secret(
    ephemeral: ServerEphemeral,
    client_public: &PublicKey,
) -> HandshakeSecret {
    let shared = ephemeral.secret.diffie_hellman(client_public);
    HandshakeSecret(shared.raw_secret_bytes().to_vec())
}

pub fn derive_client_secret(
    client_private: &SecretKey,
    server_ephemeral_public: &PublicKey,
) -> HandshakeSecret {
    let shared = diffie_hellman(
        client_private.to_nonzero_scalar(),
        server_ephemeral_public.as_affine(),
    );
    HandshakeSecret(shared.raw_secret_bytes().to_vec())
}

pub fn derive_main_session_keys(
    secret: &HandshakeSecret,
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
    session_id: &[u8; 16],
    server_ephemeral_public: &[u8; 65],
) -> Result<SessionKeys> {
    let context = build_main_context(
        client_nonce,
        server_nonce,
        session_id,
        server_ephemeral_public,
    );
    expand_session_keys(secret, &context)
}

pub fn derive_stream_session_keys(
    secret: &HandshakeSecret,
    session_id: &[u8; 16],
    stream_id: u64,
    server_nonce: &[u8; 16],
    server_ephemeral_public: &[u8; 65],
) -> Result<SessionKeys> {
    let context =
        build_stream_context(session_id, stream_id, server_nonce, server_ephemeral_public);
    expand_session_keys(secret, &context)
}

fn expand_session_keys(secret: &HandshakeSecret, context: &[u8]) -> Result<SessionKeys> {
    let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), &secret.0);
    let mut okm = [0u8; AES_KEY_LEN + (NONCE_PREFIX_LEN * 2)];
    hkdf.expand(context, &mut okm)
        .map_err(|_| anyhow!("failed to expand session keys"))?;

    let mut key = [0u8; AES_KEY_LEN];
    key.copy_from_slice(&okm[..AES_KEY_LEN]);
    let mut client_to_server_prefix = [0u8; NONCE_PREFIX_LEN];
    client_to_server_prefix.copy_from_slice(&okm[AES_KEY_LEN..AES_KEY_LEN + NONCE_PREFIX_LEN]);
    let mut server_to_client_prefix = [0u8; NONCE_PREFIX_LEN];
    server_to_client_prefix.copy_from_slice(&okm[AES_KEY_LEN + NONCE_PREFIX_LEN..]);

    Ok(SessionKeys {
        key,
        client_to_server_prefix,
        server_to_client_prefix,
    })
}

fn build_main_context(
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
    session_id: &[u8; 16],
    server_ephemeral_public: &[u8; 65],
) -> [u8; MAIN_CONTEXT_LEN] {
    let mut context = [0u8; MAIN_CONTEXT_LEN];
    let mut offset = 0;
    offset = copy_context_part(&mut context, offset, MAIN_CONTEXT_LABEL);
    offset = copy_context_part(&mut context, offset, client_nonce);
    offset = copy_context_part(&mut context, offset, server_nonce);
    offset = copy_context_part(&mut context, offset, session_id);
    let _ = copy_context_part(&mut context, offset, server_ephemeral_public);
    context
}

fn build_stream_context(
    session_id: &[u8; 16],
    stream_id: u64,
    server_nonce: &[u8; 16],
    server_ephemeral_public: &[u8; 65],
) -> [u8; STREAM_CONTEXT_LEN] {
    let mut context = [0u8; STREAM_CONTEXT_LEN];
    let mut offset = 0;
    offset = copy_context_part(&mut context, offset, STREAM_CONTEXT_LABEL);
    offset = copy_context_part(&mut context, offset, session_id);
    offset = copy_context_part(&mut context, offset, &stream_id.to_be_bytes());
    offset = copy_context_part(&mut context, offset, server_nonce);
    let _ = copy_context_part(&mut context, offset, server_ephemeral_public);
    context
}

fn copy_context_part<const N: usize>(context: &mut [u8; N], offset: usize, part: &[u8]) -> usize {
    let end = offset + part.len();
    context[offset..end].copy_from_slice(part);
    end
}

impl SessionKeys {
    pub fn for_role(&self, role: Role) -> SessionCrypters {
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("AES-256 key length is fixed");
        let (send_prefix, recv_prefix) = match role {
            Role::Client => (self.client_to_server_prefix, self.server_to_client_prefix),
            Role::Server => (self.server_to_client_prefix, self.client_to_server_prefix),
        };

        SessionCrypters {
            send: Encryptor {
                cipher: cipher.clone(),
                prefix: send_prefix,
                next_counter: 0,
            },
            recv: Decryptor {
                cipher,
                prefix: recv_prefix,
                last_counter: None,
            },
        }
    }
}

impl Encryptor {
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<EncryptedPayload> {
        let counter = self.next_counter;
        self.next_counter = self
            .next_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("nonce counter exhausted"))?;

        let mut nonce = [0u8; NONCE_LEN];
        nonce[..NONCE_PREFIX_LEN].copy_from_slice(&self.prefix);
        nonce[NONCE_PREFIX_LEN..].copy_from_slice(&counter.to_be_bytes());

        let ciphertext = self
            .cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("failed to encrypt payload"))?;

        Ok(EncryptedPayload { nonce, ciphertext })
    }
}

impl Decryptor {
    pub fn decrypt(&mut self, payload: &EncryptedPayload, aad: &[u8]) -> Result<Vec<u8>> {
        if payload.nonce[..NONCE_PREFIX_LEN] != self.prefix {
            bail!("received payload with unexpected nonce prefix");
        }

        let counter = u64::from_be_bytes(
            payload.nonce[NONCE_PREFIX_LEN..]
                .try_into()
                .expect("nonce counter length is fixed"),
        );

        if let Some(last_counter) = self.last_counter
            && counter <= last_counter
        {
            bail!("received non-monotonic nonce");
        }

        let plaintext = self
            .cipher
            .decrypt(
                (&payload.nonce).into(),
                Payload {
                    msg: &payload.ciphertext,
                    aad,
                },
            )
            .map_err(|_| anyhow!("failed to decrypt payload"))?;

        self.last_counter = Some(counter);
        Ok(plaintext)
    }
}

pub fn ready_proof() -> &'static [u8] {
    READY_PROOF
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};
    use tempfile::NamedTempFile;

    #[test]
    fn pem_loading_round_trips() -> Result<()> {
        let secret = SecretKey::random(&mut OsRng);
        let public = secret.public_key();

        let private_pem = secret.to_pkcs8_pem(LineEnding::LF)?.to_string();
        let public_pem = public.to_public_key_pem(LineEnding::LF)?;

        let private_file = NamedTempFile::new()?;
        std::fs::write(private_file.path(), private_pem)?;
        let public_file = NamedTempFile::new()?;
        std::fs::write(public_file.path(), public_pem)?;

        let loaded_secret = load_private_key(private_file.path())?;
        let loaded_public = load_authorized_key(public_file.path())?;

        assert_eq!(
            public_key_bytes(&loaded_secret.public_key()),
            public_key_bytes(&public)
        );
        assert_eq!(public_key_bytes(&loaded_public), public_key_bytes(&public));
        Ok(())
    }

    #[test]
    fn main_session_derivation_matches() -> Result<()> {
        let client_secret = SecretKey::random(&mut OsRng);
        let client_public = client_secret.public_key();
        let ephemeral = new_server_ephemeral();
        let server_public_bytes = ephemeral.public_bytes;
        let server_secret = derive_server_secret(ephemeral, &client_public);
        let client_peer_public = decode_public_key(&server_public_bytes)?;
        let client_secret_bytes = derive_client_secret(&client_secret, &client_peer_public);

        let client_nonce = random_bytes::<16>();
        let server_nonce = random_bytes::<16>();
        let session_id = random_bytes::<16>();

        let server_keys = derive_main_session_keys(
            &server_secret,
            &client_nonce,
            &server_nonce,
            &session_id,
            &server_public_bytes,
        )?;
        let client_keys = derive_main_session_keys(
            &client_secret_bytes,
            &client_nonce,
            &server_nonce,
            &session_id,
            &server_public_bytes,
        )?;

        let mut server = server_keys.for_role(Role::Server);
        let mut client = client_keys.for_role(Role::Client);
        let encrypted = client.send.encrypt(b"hello", b"test")?;
        let plaintext = server.recv.decrypt(&encrypted, b"test")?;
        assert_eq!(plaintext, b"hello");

        let encrypted = server.send.encrypt(b"world", b"test")?;
        let plaintext = client.recv.decrypt(&encrypted, b"test")?;
        assert_eq!(plaintext, b"world");
        Ok(())
    }

    #[test]
    fn decryptor_rejects_nonce_reuse() -> Result<()> {
        let client_secret = SecretKey::random(&mut OsRng);
        let client_public = client_secret.public_key();
        let ephemeral = new_server_ephemeral();
        let server_public_bytes = ephemeral.public_bytes;
        let server_secret = derive_server_secret(ephemeral, &client_public);
        let client_peer_public = decode_public_key(&server_public_bytes)?;
        let client_secret_bytes = derive_client_secret(&client_secret, &client_peer_public);
        let client_nonce = random_bytes::<16>();
        let server_nonce = random_bytes::<16>();
        let session_id = random_bytes::<16>();
        let keys = derive_main_session_keys(
            &server_secret,
            &client_nonce,
            &server_nonce,
            &session_id,
            &server_public_bytes,
        )?;
        let client_keys = derive_main_session_keys(
            &client_secret_bytes,
            &client_nonce,
            &server_nonce,
            &session_id,
            &server_public_bytes,
        )?;

        let mut sender = client_keys.for_role(Role::Client).send;
        let mut recv = keys.for_role(Role::Server).recv;
        let payload = sender.encrypt(b"x", b"aad")?;
        recv.decrypt(&payload, b"aad")?;
        assert!(recv.decrypt(&payload, b"aad").is_err());
        Ok(())
    }
}
