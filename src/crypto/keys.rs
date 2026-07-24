use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// The server's long-lived X25519 key pair used for key exchange.
pub struct ServerKeyPair {
    pub private_key: StaticSecret,
    pub public_key: PublicKey,
}

impl ServerKeyPair {
    /// Generate a fresh server key pair.
    pub fn generate() -> Self {
        let private_key = StaticSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&private_key);
        Self {
            private_key,
            public_key,
        }
    }

    /// Serialize the keypair to 64 bytes (32 private + 32 public).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&self.private_key.to_bytes());
        buf[32..].copy_from_slice(self.public_key.as_bytes());
        buf
    }

    /// Reconstruct a keypair from 64 bytes (32 private + 32 public).
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        let mut priv_bytes = [0u8; 32];
        priv_bytes.copy_from_slice(&bytes[..32]);
        let private_key = StaticSecret::from(priv_bytes);
        let public_key = PublicKey::from(&private_key);
        Self {
            private_key,
            public_key,
        }
    }

    /// SHA256 hash of the server's public key bytes.
    pub fn pubkey_hash(&self) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(self.public_key.as_bytes());
        hasher.finalize().to_vec()
    }

    /// Raw public key bytes (32 bytes).
    pub fn pubkey_bytes(&self) -> [u8; 32] {
        *self.public_key.as_bytes()
    }
}

impl std::fmt::Debug for ServerKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerKeyPair")
            .field("public_key", &hex::encode(self.public_key.as_bytes()))
            .finish()
    }
}

/// Helper: encode bytes as hex string. We keep a tiny inline implementation
/// so we don't need the `hex` crate just for debug logging.
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}
