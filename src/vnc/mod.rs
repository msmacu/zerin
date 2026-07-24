use bytes::Bytes;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, Notify};

// ── Session Mode ─────────────────────────────────────────────────────

/// Distinguishes VNC, hVNC, Webcam, and Microphone sessions so each
/// gets its own broadcast channel even for the same agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionMode {
    Vnc,
    Hvnc,
    Webcam,
    Microphone,
}

// ── Input Event Types ────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VncInputEvent {
    MouseMove { x: u16, y: u16 },
    MouseButton { button: u8, action: u8, x: u16, y: u16 },
    MouseScroll { delta: i16, x: u16, y: u16 },
    Key { action: u8, vk: u16, scan: u32 },
    Clipboard { text: String },
    Control { action: u8, value: u8 },
}

// ── Frame ────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct VncFrame {
    pub width: u16,
    pub height: u16,
    pub timestamp_ms: u64,
    pub frame_type: u8,      // 0x00 = legacy JPEG, 0x01 = tiled
    pub payload: Bytes,      // Zero-copy: avoids cloning per subscriber
}

// ── Audio Chunk (for Microphone) ─────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AudioChunk {
    pub sample_rate: u16,
    pub bits_per_sample: u8,
    pub channels: u8,
    pub timestamp_ms: u64,
    pub pcm_data: Vec<u8>,
}

// ── Session ──────────────────────────────────────────────────────────

pub struct VncSession {
    pub agent_id: String,
    pub session_mode: SessionMode,
    pub token: String,
    pub active: std::sync::atomic::AtomicBool,
    pub quality: std::sync::atomic::AtomicU8,
    pub frame_sender: broadcast::Sender<VncFrame>,
    pub audio_sender: broadcast::Sender<AudioChunk>,
    pub input_queue: Mutex<VecDeque<VncInputEvent>>,
    pub frame_count: AtomicU64,
    /// Notify handle for agent WebSocket — signals when new input is queued.
    pub input_notify: Mutex<Option<Arc<Notify>>>,
}

// ── Session Manager ──────────────────────────────────────────────────

/// Maximum concurrent VNC/hVNC/Webcam/Mic sessions.
const MAX_SESSIONS: usize = 500;
/// Maximum queued input events per session before dropping oldest.
const MAX_INPUT_QUEUE: usize = 1024;
/// Maximum clipboard text size in bytes.
const MAX_CLIPBOARD_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct VncSessionManager {
    by_token: Arc<DashMap<String, Arc<VncSession>>>,
    by_agent: Arc<DashMap<(String, SessionMode), String>>, // (agent_id, mode) -> token
}

impl VncSessionManager {
    pub fn new() -> Self {
        Self {
            by_token: Arc::new(DashMap::new()),
            by_agent: Arc::new(DashMap::new()),
        }
    }

    /// Create a new session for the given agent and mode, returning the token.
    pub fn create_session(&self, agent_id: &str, mode: SessionMode) -> String {
        // Enforce concurrent session cap
        if self.by_token.len() >= MAX_SESSIONS {
            tracing::warn!("VNC session cap ({}) reached, refusing new session", MAX_SESSIONS);
            return String::new();
        }

        // Generate 64-char hex token (256-bit entropy)
        let token: String = (0..32)
            .map(|_| format!("{:02x}", rand::random::<u8>()))
            .collect();

        let (frame_sender, _) = broadcast::channel(300);
        let (audio_sender, _) = broadcast::channel(300);

        let session = Arc::new(VncSession {
            agent_id: agent_id.to_string(),
            session_mode: mode,
            token: token.clone(),
            active: std::sync::atomic::AtomicBool::new(true),
            quality: std::sync::atomic::AtomicU8::new(35),
            frame_sender,
            audio_sender,
            input_queue: Mutex::new(VecDeque::new()),
            frame_count: AtomicU64::new(0),
            input_notify: Mutex::new(None),
        });

        self.by_token.insert(token.clone(), session);
        self.by_agent.insert((agent_id.to_string(), mode), token.clone());

        token
    }

    pub fn get_by_token(&self, token: &str) -> Option<Arc<VncSession>> {
        self.by_token.get(token).map(|r| r.value().clone())
    }

    pub fn get_by_agent(&self, agent_id: &str, mode: SessionMode) -> Option<Arc<VncSession>> {
        let token = self.by_agent.get(&(agent_id.to_string(), mode))?;
        self.by_token.get(token.value().as_str()).map(|r| r.value().clone())
    }

    pub fn stop_session(&self, agent_id: &str, mode: SessionMode) {
        if let Some((_, token)) = self.by_agent.remove(&(agent_id.to_string(), mode)) {
            if let Some((_, session)) = self.by_token.remove(&token) {
                session.active.store(false, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    pub fn queue_input(&self, token: &str, event: VncInputEvent) {
        // Enforce clipboard size limit
        if let VncInputEvent::Clipboard { ref text } = event {
            if text.len() > MAX_CLIPBOARD_BYTES {
                tracing::warn!("Clipboard text too large ({} bytes), dropping", text.len());
                return;
            }
        }
        if let Some(session) = self.by_token.get(token) {
            if let Ok(mut queue) = session.input_queue.lock() {
                // Drop oldest events if queue is full
                while queue.len() >= MAX_INPUT_QUEUE {
                    queue.pop_front();
                }
                queue.push_back(event);
            }
            // Signal agent WebSocket that input is available
            if let Ok(guard) = session.input_notify.lock() {
                if let Some(ref notify) = *guard {
                    notify.notify_one();
                }
            }
        }
    }

    /// Set the input notify handle for agent WebSocket push.
    pub fn set_input_notify(&self, token: &str, notify: Arc<Notify>) {
        if let Some(session) = self.by_token.get(token) {
            if let Ok(mut guard) = session.input_notify.lock() {
                *guard = Some(notify);
            }
        }
    }

    /// Clear the input notify handle (agent WS disconnected).
    pub fn clear_input_notify(&self, token: &str) {
        if let Some(session) = self.by_token.get(token) {
            if let Ok(mut guard) = session.input_notify.lock() {
                *guard = None;
            }
        }
    }

    pub fn drain_input(&self, token: &str) -> Vec<VncInputEvent> {
        if let Some(session) = self.by_token.get(token) {
            if let Ok(mut queue) = session.input_queue.lock() {
                return queue.drain(..).collect();
            }
        }
        Vec::new()
    }

    pub fn relay_frame(&self, token: &str, frame: VncFrame) {
        if let Some(session) = self.by_token.get(token) {
            session.frame_count.fetch_add(1, Ordering::Relaxed);
            let _ = session.frame_sender.send(frame);
        }
    }

    pub fn relay_audio(&self, token: &str, chunk: AudioChunk) {
        if let Some(session) = self.by_token.get(token) {
            let _ = session.audio_sender.send(chunk);
        }
    }
}
