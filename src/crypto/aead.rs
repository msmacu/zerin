use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;

/// AEAD encryption error.
#[derive(Debug, thiserror::Error)]
pub enum AeadError {
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed — invalid key, nonce, or corrupted ciphertext")]
    DecryptionFailed,
    #[error("invalid key length (expected 32 bytes, got {0})")]
    InvalidKeyLength(usize),
    #[error("invalid nonce length (expected 12 bytes, got {0})")]
    InvalidNonceLength(usize),
}

/// Encrypt `plaintext` with ChaCha20-Poly1305 using the given 32-byte key.
/// Returns `(ciphertext, nonce)`.  The nonce is randomly generated.
///
/// # Nonce collision risk
/// ChaCha20-Poly1305 uses a 96-bit (12-byte) random nonce. Birthday-bound
/// collision probability reaches ~1% after ~2^48 encryptions under the same
/// key. In practice this is safe for typical C2 traffic volumes (millions of
/// beacons), but for extremely high-volume deployments consider migrating to
/// XChaCha20-Poly1305 which uses a 192-bit nonce (birthday bound ~2^96).
pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), AeadError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));

    // Random nonce — see doc comment above regarding collision risk.
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| AeadError::EncryptionFailed)?;

    Ok((ciphertext, nonce_bytes.to_vec()))
}

/// Decrypt `ciphertext` with ChaCha20-Poly1305 using the given key and nonce.
pub fn decrypt(key: &[u8; 32], nonce_bytes: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, AeadError> {
    if nonce_bytes.len() != 12 {
        return Err(AeadError::InvalidNonceLength(nonce_bytes.len()));
    }

    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| AeadError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip() {
        let key = [0x42u8; 32];
        let plaintext = b"hello zerin";
        let (ct, nonce) = encrypt(&key, plaintext).unwrap();
        let pt = decrypt(&key, &nonce, &ct).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn test_wrong_key() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let (ct, nonce) = encrypt(&key, b"secret").unwrap();
        assert!(decrypt(&wrong_key, &nonce, &ct).is_err());
    }
}
