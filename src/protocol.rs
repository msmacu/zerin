//! Wire protocol types mirroring zerin.proto but using serde + bincode
//! for serialization instead of protobuf codegen.

use serde::{Deserialize, Serialize};

// ============================================================================
// Key Exchange
// ============================================================================

/// Agent -> Server: initial key exchange (first check-in).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExchange {
    /// SHA256(agent's compiled-in X25519 public key)
    pub agent_pubkey_hash: Vec<u8>,
    /// Ephemeral X25519 public key (32 bytes)
    pub ephemeral_pubkey: Vec<u8>,
    /// ChaCha20-Poly1305 encrypted CheckIn (using derived session key)
    pub encrypted_checkin: Vec<u8>,
    /// 12-byte nonce for the encrypted checkin
    pub nonce: Vec<u8>,
}

/// Server -> Agent: key exchange response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyExchangeResponse {
    /// Encrypted acknowledgement + initial tasking
    pub encrypted_payload: Vec<u8>,
    /// 12-byte nonce
    pub nonce: Vec<u8>,
    /// Server's ephemeral public key so the agent can derive the same shared secret
    pub server_pubkey: Vec<u8>,
}

// ============================================================================
// Agent Check-In
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckIn {
    pub agent_id: String,
    pub hostname: String,
    pub username: String,
    pub domain: String,
    pub internal_ip: String,
    pub pid: u32,
    pub ppid: u32,
    pub os_version: String,
    pub arch: String,
    pub process_name: String,
    pub elevated: bool,
    pub integrity_level: u32,
    pub sleep_interval: u32,
    pub jitter_percent: u32,
    pub kill_date: i64,
    #[serde(default)]
    pub av_product: String,
}

// ============================================================================
// Envelope (encrypted wrapper)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub message_type: u32,
    pub sequence_number: u64,
    pub agent_id: String,
    pub payload: Vec<u8>,
    pub timestamp: i64,
}

/// Message type constants matching the proto enum.
#[allow(dead_code)]
pub mod message_type {
    pub const MSG_UNKNOWN: u32 = 0;
    pub const MSG_CHECKIN: u32 = 1;
    pub const MSG_CHECKIN_ACK: u32 = 2;
    pub const MSG_TASK_REQUEST: u32 = 3;
    pub const MSG_TASK_RESPONSE: u32 = 4;
    pub const MSG_TASK_RESULT: u32 = 5;
    pub const MSG_HEARTBEAT: u32 = 6;
    pub const MSG_HEARTBEAT_ACK: u32 = 7;
    pub const MSG_EXIT: u32 = 8;
}

// ============================================================================
// Tasking
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRequest {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskResponse {
    pub tasks: Vec<Task>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Task {
    pub task_id: String,
    pub command: String,
    pub args: Vec<String>,
    #[serde(with = "serde_bytes_compat")]
    pub data: Vec<u8>,
    pub timeout: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskResult {
    pub task_id: String,
    pub success: bool,
    pub output: String,
    #[serde(with = "serde_bytes_compat")]
    pub data: Vec<u8>,
    pub error_code: i32,
    pub error_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskResultBatch {
    pub results: Vec<TaskResult>,
}

// ============================================================================
// Heartbeat
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub timestamp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatAck {
    pub timestamp: i64,
    pub pending_tasks: u32,
}

// ============================================================================
// Configuration update
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigUpdate {
    pub sleep_interval: Option<u32>,
    pub jitter_percent: Option<u32>,
    pub kill_date: Option<i64>,
    pub callback_urls: Vec<String>,
}

// ============================================================================
// Encrypted beacon wrapper (over the wire)
// ============================================================================

/// The raw encrypted blob sent from the agent on the beacon endpoint.
/// agent_id is sent in cleartext so the server can look up the session key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub agent_id: String,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
}

// ============================================================================
// Helper: serde_bytes compatibility for bincode
// ============================================================================

mod serde_bytes_compat {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(data: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        data.serialize(s)
    }

    /// Accepts either a JSON array of numbers OR a base64 string.
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        use serde::de;

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum BytesOrString {
            Bytes(Vec<u8>),
            Base64(String),
        }

        match BytesOrString::deserialize(d)? {
            BytesOrString::Bytes(v) => Ok(v),
            BytesOrString::Base64(s) => {
                if s.is_empty() {
                    return Ok(Vec::new());
                }
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(&s)
                    .map_err(|e| de::Error::custom(format!("invalid base64: {}", e)))
            }
        }
    }
}
