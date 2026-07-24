use tracing::info;
use x25519_dalek::PublicKey;

use super::aead;
use super::kdf::derive_session_key;
use super::keys::ServerKeyPair;
use crate::protocol::CheckIn;
use crate::wire;

/// Error during key exchange.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error("invalid ephemeral public key length: {0}")]
    InvalidPubkeyLength(usize),
    #[error("failed to decrypt checkin data: {0}")]
    DecryptionFailed(#[from] aead::AeadError),
    #[error("failed to deserialize checkin: {0}")]
    WireFormatError(#[from] wire::WireError),
    #[error("encryption of response failed: {0}")]
    EncryptionFailed(aead::AeadError),
}

/// Result of a successful key exchange.
pub struct ExchangeResult {
    pub session_key: [u8; 32],
    pub checkin: CheckIn,
    /// Encrypted ack payload + nonce + server pubkey for the response.
    pub encrypted_ack: Vec<u8>,
    pub ack_nonce: Vec<u8>,
    pub server_pubkey: Vec<u8>,
}

/// Perform the server side of the X25519 key exchange.
pub fn perform_key_exchange(
    server_keypair: &ServerKeyPair,
    exchange: &wire::ParsedKeyExchange,
) -> Result<ExchangeResult, ExchangeError> {
    if exchange.ephemeral_pubkey.len() != 32 {
        return Err(ExchangeError::InvalidPubkeyLength(
            exchange.ephemeral_pubkey.len(),
        ));
    }
    let mut ephem_bytes = [0u8; 32];
    ephem_bytes.copy_from_slice(&exchange.ephemeral_pubkey);
    let agent_ephemeral = PublicKey::from(ephem_bytes);

    let shared_secret = server_keypair.private_key.diffie_hellman(&agent_ephemeral);
    info!("ECDH completed for key exchange");

    let session_key = derive_session_key(shared_secret.as_bytes());

    let checkin_bytes =
        aead::decrypt(&session_key, &exchange.nonce, &exchange.encrypted_checkin)?;
    let checkin = wire::parse_checkin(&checkin_bytes)?;
    info!(
        agent_id = %checkin.agent_id,
        hostname = %checkin.hostname,
        username = %checkin.username,
        "Decrypted agent check-in during key exchange"
    );

    // Encrypt a simple ack for the response (agent currently ignores this).
    let ack = b"ok";
    let (encrypted_ack, ack_nonce) =
        aead::encrypt(&session_key, ack).map_err(ExchangeError::EncryptionFailed)?;

    Ok(ExchangeResult {
        session_key,
        checkin,
        encrypted_ack,
        ack_nonce,
        server_pubkey: server_keypair.pubkey_bytes().to_vec(),
    })
}
