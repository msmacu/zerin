use hkdf::Hkdf;
use sha2::Sha256;

const SESSION_INFO: &[u8] = b"zerin_session_v1";
/// Fixed application-level salt for HKDF. Using a non-secret, fixed salt is
/// better than `None` — it domain-separates Zerin's KDF from other
/// applications that might use the same shared secret material.
const HKDF_SALT: &[u8] = b"zerin_webrat_hkdf_salt_v1";

/// Derive a 32-byte session key from a shared secret using HKDF-SHA256.
///
/// The `info` context string is `zerin_session_v1` to domain-separate
/// from any other keys we might derive in the future.
pub fn derive_session_key(shared_secret: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), shared_secret);
    let mut session_key = [0u8; 32];
    hk.expand(SESSION_INFO, &mut session_key)
        .expect("HKDF expand should never fail for 32-byte output");
    session_key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_deterministic() {
        let secret = [0xABu8; 32];
        let k1 = derive_session_key(&secret);
        let k2 = derive_session_key(&secret);
        assert_eq!(k1, k2);
    }

    #[test]
    fn test_derive_different_inputs() {
        let k1 = derive_session_key(&[0x01; 32]);
        let k2 = derive_session_key(&[0x02; 32]);
        assert_ne!(k1, k2);
    }
}
