use bytes::{Bytes, BytesMut, BufMut};
use dashmap::DashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

// ── Wire Protocol Constants ─────────────────────────────────────────

pub const MSG_OPEN: u8 = 0x01;
pub const MSG_OPEN_OK: u8 = 0x02;
pub const MSG_OPEN_FAIL: u8 = 0x03;
pub const MSG_DATA: u8 = 0x04;
pub const MSG_CLOSE: u8 = 0x05;
pub const MSG_PING: u8 = 0x06;
pub const MSG_PONG: u8 = 0x07;

// ── Wire Helpers ────────────────────────────────────────────────────

/// Build an OPEN message: [0x01][channel_id u32 LE][host_len u8][host][port u16 LE]
pub fn build_open(channel_id: u32, host: &str, port: u16) -> Bytes {
    let host_bytes = host.as_bytes();
    let len = 1 + 4 + 1 + host_bytes.len() + 2;
    let mut buf = BytesMut::with_capacity(len);
    buf.put_u8(MSG_OPEN);
    buf.put_u32_le(channel_id);
    buf.put_u8(host_bytes.len() as u8);
    buf.put_slice(host_bytes);
    buf.put_u16_le(port);
    buf.freeze()
}

/// Build a DATA message: [0x04][channel_id u32 LE][data_len u16 LE][data]
///
/// Panics in debug builds if `data.len() > u16::MAX`. Callers must
/// chunk data appropriately (the relay loop uses a 32 KB buffer).
pub fn build_data(channel_id: u32, data: &[u8]) -> Bytes {
    debug_assert!(
        data.len() <= u16::MAX as usize,
        "build_data: payload {} exceeds u16::MAX",
        data.len()
    );
    let len = 1 + 4 + 2 + data.len();
    let mut buf = BytesMut::with_capacity(len);
    buf.put_u8(MSG_DATA);
    buf.put_u32_le(channel_id);
    buf.put_u16_le(data.len() as u16);
    buf.put_slice(data);
    buf.freeze()
}

/// Build a CLOSE message: [0x05][channel_id u32 LE]
pub fn build_close(channel_id: u32) -> Bytes {
    let mut buf = BytesMut::with_capacity(5);
    buf.put_u8(MSG_CLOSE);
    buf.put_u32_le(channel_id);
    buf.freeze()
}

/// Build a PING message: [0x06][0x00000000]
pub fn build_ping() -> Bytes {
    let mut buf = BytesMut::with_capacity(5);
    buf.put_u8(MSG_PING);
    buf.put_u32_le(0);
    buf.freeze()
}

/// Parse an incoming wire message. Returns (msg_type, channel_id, payload).
pub fn parse_message(data: &[u8]) -> Option<(u8, u32, &[u8])> {
    if data.len() < 5 {
        return None;
    }
    let msg_type = data[0];
    let channel_id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let payload = &data[5..];
    Some((msg_type, channel_id, payload))
}

// ── Per-Channel State ───────────────────────────────────────────────

/// State for a single SOCKS5 client connection (one proxied TCP stream).
pub struct Socks5Channel {
    pub channel_id: u32,
    /// Send data from agent → SOCKS5 client TCP socket.
    pub client_tx: mpsc::Sender<Bytes>,
    /// Oneshot to signal OPEN_OK or OPEN_FAIL back to the SOCKS5 handshake.
    pub open_result_tx: Option<oneshot::Sender<Result<(), String>>>,
}

// ── Session ─────────────────────────────────────────────────────────

/// A single SOCKS5 reverse proxy session for one agent.
pub struct Socks5Session {
    pub agent_id: String,
    pub token: String,
    pub listen_port: u16,
    pub active: AtomicBool,
    pub next_channel_id: AtomicU32,
    pub channels: DashMap<u32, Socks5Channel>,
    /// Sender for messages going server → agent over the WebSocket.
    pub agent_tx: mpsc::Sender<Bytes>,
    /// Receiver for agent_tx — taken once by the agent WebSocket handler.
    pub agent_rx: tokio::sync::Mutex<Option<mpsc::Receiver<Bytes>>>,
    /// TCP listener task handle (for cleanup).
    pub listener_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    /// Keepalive task handle.
    pub keepalive_handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    /// Traffic counters.
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

impl Socks5Session {
    pub fn alloc_channel_id(&self) -> u32 {
        self.next_channel_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn close_channel(&self, channel_id: u32) {
        self.channels.remove(&channel_id);
    }

    pub fn close_all_channels(&self) {
        self.channels.clear();
    }
}

// ── Session Manager ─────────────────────────────────────────────────

const MAX_SESSIONS: usize = 100;

#[derive(Clone)]
pub struct Socks5Manager {
    by_token: Arc<DashMap<String, Arc<Socks5Session>>>,
    by_agent: Arc<DashMap<String, String>>, // agent_id -> token
}

impl Socks5Manager {
    pub fn new() -> Self {
        Self {
            by_token: Arc::new(DashMap::new()),
            by_agent: Arc::new(DashMap::new()),
        }
    }

    /// Create a new SOCKS5 session. Returns (token, session).
    /// The agent_rx is stored inside the session and taken by the agent WS handler.
    pub fn create_session(
        &self,
        agent_id: &str,
        listen_port: u16,
    ) -> Option<(String, Arc<Socks5Session>)> {
        if self.by_token.len() >= MAX_SESSIONS {
            tracing::warn!("SOCKS5 session cap ({}) reached", MAX_SESSIONS);
            return None;
        }

        let token: String = (0..32)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect();

        let (agent_tx, agent_rx) = mpsc::channel(4096);

        let session = Arc::new(Socks5Session {
            agent_id: agent_id.to_string(),
            token: token.clone(),
            listen_port,
            active: AtomicBool::new(true),
            next_channel_id: AtomicU32::new(1),
            channels: DashMap::new(),
            agent_tx,
            agent_rx: tokio::sync::Mutex::new(Some(agent_rx)),
            listener_handle: tokio::sync::Mutex::new(None),
            keepalive_handle: tokio::sync::Mutex::new(None),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        });

        self.by_token.insert(token.clone(), session.clone());
        self.by_agent.insert(agent_id.to_string(), token.clone());

        Some((token, session))
    }

    pub fn get_by_token(&self, token: &str) -> Option<Arc<Socks5Session>> {
        self.by_token.get(token).map(|r| r.value().clone())
    }

    pub fn get_by_agent(&self, agent_id: &str) -> Option<Arc<Socks5Session>> {
        let token = self.by_agent.get(agent_id)?;
        self.by_token.get(token.value().as_str()).map(|r| r.value().clone())
    }

    pub async fn stop_session(&self, agent_id: &str) {
        if let Some((_, token)) = self.by_agent.remove(agent_id) {
            if let Some((_, session)) = self.by_token.remove(&token) {
                session.active.store(false, Ordering::Release);
                session.close_all_channels();
                // Abort the TCP listener task
                if let Some(handle) = session.listener_handle.lock().await.take() {
                    handle.abort();
                }
                if let Some(handle) = session.keepalive_handle.lock().await.take() {
                    handle.abort();
                }
            }
        }
    }
}
