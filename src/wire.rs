//! C agent wire format serialization/deserialization.
//!
//! The C agent uses a custom binary wire format with:
//! - Little-endian integers
//! - 4-byte (u32) length prefixes for strings and byte arrays
//! - 1-byte booleans
//!
//! This differs from bincode which uses 8-byte (u64) length prefixes.
//! This module provides parsing and serialization that matches the C agent.

use crate::protocol::{
    CheckIn, Envelope, Task, TaskResponse, TaskResult, TaskResultBatch,
};

/// Wire format parsing/serialization error.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("unexpected end of data at offset {0}")]
    UnexpectedEof(usize),
    #[error("invalid UTF-8 string")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    #[error("length too large: {0}")]
    TooLarge(usize),
}

// ============================================================================
// Reader — parses C wire format
// ============================================================================

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, WireError> {
        if self.pos + 1 > self.data.len() {
            return Err(WireError::UnexpectedEof(self.pos));
        }
        let val = self.data[self.pos];
        self.pos += 1;
        Ok(val)
    }

    fn read_u32(&mut self) -> Result<u32, WireError> {
        if self.pos + 4 > self.data.len() {
            return Err(WireError::UnexpectedEof(self.pos));
        }
        let val = u32::from_le_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(val)
    }

    fn read_u64(&mut self) -> Result<u64, WireError> {
        if self.pos + 8 > self.data.len() {
            return Err(WireError::UnexpectedEof(self.pos));
        }
        let val = u64::from_le_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
            self.data[self.pos + 4],
            self.data[self.pos + 5],
            self.data[self.pos + 6],
            self.data[self.pos + 7],
        ]);
        self.pos += 8;
        Ok(val)
    }

    fn read_i64(&mut self) -> Result<i64, WireError> {
        Ok(self.read_u64()? as i64)
    }

    fn read_raw(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        // Use checked_add to prevent integer overflow on 32-bit targets
        let end = self.pos.checked_add(len).ok_or(WireError::TooLarge(len))?;
        if end > self.data.len() {
            return Err(WireError::UnexpectedEof(self.pos));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Read a length-prefixed byte array (4-byte LE u32 length + data).
    /// Per-field limit: 1 MiB (reduced from 8 MiB to limit aggregate allocations).
    fn read_bytes(&mut self) -> Result<Vec<u8>, WireError> {
        let len = self.read_u32()? as usize;
        if len > 1024 * 1024 {
            return Err(WireError::TooLarge(len));
        }
        Ok(self.read_raw(len)?.to_vec())
    }

    /// Read a length-prefixed UTF-8 string (4-byte LE u32 length + data).
    /// Uses lossy conversion — invalid UTF-8 bytes become U+FFFD rather than
    /// rejecting the entire message (agent creds output may contain raw bytes).
    fn read_string(&mut self) -> Result<String, WireError> {
        let bytes = self.read_bytes()?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Return the number of unconsumed bytes remaining.
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

// ============================================================================
// Writer — produces C wire format
// ============================================================================

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(1024),
        }
    }

    fn write_u8(&mut self, val: u8) {
        self.buf.push(val);
    }

    fn write_u32(&mut self, val: u32) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    fn write_u64(&mut self, val: u64) {
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    fn write_i64(&mut self, val: i64) {
        self.write_u64(val as u64);
    }

    fn write_raw(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Write a length-prefixed byte array (4-byte LE u32 length + data).
    /// Silently truncates data exceeding u32::MAX (4 GiB).
    fn write_bytes(&mut self, data: &[u8]) {
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        self.write_u32(len);
        self.buf.extend_from_slice(&data[..len as usize]);
    }

    /// Write a length-prefixed UTF-8 string (4-byte LE u32 length + data).
    fn write_string(&mut self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

// ============================================================================
// Key Exchange (agent → server)
// Wire: [32:pubkey_hash][32:ephemeral_pubkey][12:nonce][4:encrypted_len][N:encrypted]
// ============================================================================

pub struct ParsedKeyExchange {
    pub agent_pubkey_hash: Vec<u8>,
    pub ephemeral_pubkey: Vec<u8>,
    pub nonce: Vec<u8>,
    pub encrypted_checkin: Vec<u8>,
}

pub fn parse_key_exchange(data: &[u8]) -> Result<ParsedKeyExchange, WireError> {
    let mut r = WireReader::new(data);
    let hash = r.read_raw(32)?.to_vec();
    let ephemeral = r.read_raw(32)?.to_vec();
    let nonce = r.read_raw(12)?.to_vec();
    let encrypted_len = r.read_u32()? as usize;
    if encrypted_len > 1024 * 1024 {
        return Err(WireError::TooLarge(encrypted_len));
    }
    let encrypted = r.read_raw(encrypted_len)?.to_vec();

    Ok(ParsedKeyExchange {
        agent_pubkey_hash: hash,
        ephemeral_pubkey: ephemeral,
        nonce,
        encrypted_checkin: encrypted,
    })
}

// ============================================================================
// CheckIn (decrypted from key exchange)
// Wire: [str:agent_id][str:hostname][str:username][str:domain][str:internal_ip]
//       [u32:pid][u32:ppid][str:os_version][str:arch][str:process_name]
//       [u8:elevated][u32:integrity_level][u32:sleep_interval][u32:jitter_percent]
//       [i64:kill_date]
// ============================================================================

pub fn parse_checkin(data: &[u8]) -> Result<CheckIn, WireError> {
    let mut r = WireReader::new(data);
    let checkin = CheckIn {
        agent_id: r.read_string()?,
        hostname: r.read_string()?,
        username: r.read_string()?,
        domain: r.read_string()?,
        internal_ip: r.read_string()?,
        pid: r.read_u32()?,
        ppid: r.read_u32()?,
        os_version: r.read_string()?,
        arch: r.read_string()?,
        process_name: r.read_string()?,
        elevated: r.read_u8()? != 0,
        integrity_level: r.read_u32()?,
        sleep_interval: r.read_u32()?,
        jitter_percent: r.read_u32()?,
        kill_date: r.read_i64()?,
        av_product: if r.remaining() > 0 { r.read_string()? } else { String::new() },
    };
    if r.remaining() > 0 {
        tracing::warn!("parse_checkin: {} trailing bytes ignored", r.remaining());
    }
    Ok(checkin)
}

// ============================================================================
// Beacon request (agent → server)
// Wire: [str:agent_id][12:nonce][4:encrypted_len][N:ciphertext]
// ============================================================================

pub struct ParsedBeacon {
    /// The agent ID transmitted in cleartext before the encrypted payload.
    ///
    /// **Known information leak:** The agent_id is sent unencrypted so the
    /// server can look up the correct session key for decryption (the key is
    /// per-agent). A network observer can therefore correlate beacons to a
    /// specific agent without decrypting the payload. This is an accepted
    /// trade-off for routing purposes; encrypting the agent_id would require
    /// a server-wide key trial or a separate key-lookup mechanism.
    pub agent_id: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub fn parse_beacon(data: &[u8]) -> Result<ParsedBeacon, WireError> {
    let mut r = WireReader::new(data);
    // NOTE: agent_id is read in cleartext here — see ParsedBeacon doc comment.
    let agent_id = r.read_string()?;
    let nonce = r.read_raw(12)?.to_vec();
    let encrypted_len = r.read_u32()? as usize;
    if encrypted_len > 2 * 1024 * 1024 {
        return Err(WireError::TooLarge(encrypted_len));
    }
    let ciphertext = r.read_raw(encrypted_len)?.to_vec();

    Ok(ParsedBeacon {
        agent_id,
        nonce,
        ciphertext,
    })
}

// ============================================================================
// Beacon response (server → agent)
// Wire: [12:nonce][4:encrypted_len][N:ciphertext]
// ============================================================================

pub fn serialize_beacon_response(nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_raw(nonce);
    w.write_u32(ciphertext.len() as u32);
    w.write_raw(ciphertext);
    w.into_bytes()
}

// ============================================================================
// Envelope (inside encrypted beacon, both directions)
// Wire: [u32:message_type][u64:sequence_number][str:agent_id]
//       [i64:timestamp][bytes:payload]
// ============================================================================

pub fn parse_envelope(data: &[u8]) -> Result<Envelope, WireError> {
    let mut r = WireReader::new(data);
    let message_type = r.read_u32()?;
    let sequence_number = r.read_u64()?;
    let agent_id = r.read_string()?;
    let timestamp = r.read_i64()?;
    let payload = r.read_bytes()?;

    if r.remaining() > 0 {
        tracing::warn!("parse_envelope: {} trailing bytes ignored", r.remaining());
    }

    Ok(Envelope {
        message_type,
        sequence_number,
        agent_id,
        payload,
        timestamp,
    })
}

pub fn serialize_envelope(env: &Envelope) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_u32(env.message_type);
    w.write_u64(env.sequence_number);
    w.write_string(&env.agent_id);
    w.write_i64(env.timestamp);
    w.write_bytes(&env.payload);
    w.into_bytes()
}

// ============================================================================
// TaskResponse (server → agent, inside envelope payload)
// Wire: [u32:num_tasks][task1][task2]...
// Each task: [str:task_id][str:command][u32:num_args][args...][bytes:data][u32:timeout]
// ============================================================================

pub fn serialize_task_response(resp: &TaskResponse) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_u32(resp.tasks.len() as u32);
    for task in &resp.tasks {
        serialize_task_into(&mut w, task);
    }
    w.into_bytes()
}

fn serialize_task_into(w: &mut WireWriter, task: &Task) {
    w.write_string(&task.task_id);
    w.write_string(&task.command);
    w.write_u32(task.args.len() as u32);
    for arg in &task.args {
        w.write_string(arg);
    }
    w.write_bytes(&task.data);
    w.write_u32(task.timeout);
}

// ============================================================================
// TaskResultBatch (agent → server, inside envelope payload)
// Wire: [u32:num_results][result1][result2]...
// Each result: [str:task_id][u8:success][str:output][bytes:data]
//              [u32:error_code][str:error_message]
// ============================================================================

pub fn parse_task_result_batch(data: &[u8]) -> Result<TaskResultBatch, WireError> {
    let mut r = WireReader::new(data);
    let count = r.read_u32()? as usize;
    if count > 64 {
        return Err(WireError::TooLarge(count));
    }

    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        results.push(parse_task_result(&mut r)?);
    }

    Ok(TaskResultBatch { results })
}

fn parse_task_result(r: &mut WireReader) -> Result<TaskResult, WireError> {
    let task_id = r.read_string()?;
    let success = r.read_u8()? != 0;
    let output = r.read_string()?;
    let data = r.read_bytes()?;
    let error_code = r.read_u32()? as i32;
    let error_message = r.read_string()?;

    Ok(TaskResult {
        task_id,
        success,
        output,
        data,
        error_code,
        error_message,
    })
}

// ============================================================================
// HeartbeatAck (server → agent, inside envelope payload)
// Wire: [i64:timestamp][u32:pending_tasks]
// ============================================================================

pub fn serialize_heartbeat_ack(timestamp: i64, pending_tasks: u32) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_i64(timestamp);
    w.write_u32(pending_tasks);
    w.into_bytes()
}
