use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::Mutex;
use tokio::sync::broadcast;

/// Serialize a unix timestamp (seconds) as an ISO 8601 string for JSON output.
fn serialize_timestamp_as_iso<S: serde::Serializer>(ts: &i64, s: S) -> Result<S::Ok, S::Error> {
    let dt = DateTime::from_timestamp(*ts, 0).unwrap_or_default();
    s.serialize_str(&dt.to_rfc3339())
}

/// Deserialize timestamp from either i64 or ISO 8601 string (for flexibility).
fn deserialize_timestamp<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    use serde::de;
    struct TimestampVisitor;
    impl<'de> de::Visitor<'de> for TimestampVisitor {
        type Value = i64;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an integer or ISO 8601 timestamp string")
        }
        fn visit_i64<E: de::Error>(self, v: i64) -> Result<i64, E> { Ok(v) }
        fn visit_u64<E: de::Error>(self, v: u64) -> Result<i64, E> { Ok(v as i64) }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<i64, E> {
            DateTime::parse_from_rfc3339(v)
                .map(|dt| dt.timestamp())
                .map_err(de::Error::custom)
        }
    }
    d.deserialize_any(TimestampVisitor)
}

/// A system event that can be stored and broadcast.
/// Field names are renamed for JSON serialization to match the dashboard's
/// `ZerinEvent` interface (`id`, `type`, ISO 8601 `timestamp`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    #[serde(rename = "id")]
    pub event_id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub agent_id: String,
    pub operator: String,
    pub message: String,
    #[serde(serialize_with = "serialize_timestamp_as_iso", deserialize_with = "deserialize_timestamp")]
    pub timestamp: i64,
    pub severity: String,
}

impl Event {
    pub fn new(
        event_type: &str,
        agent_id: &str,
        operator: &str,
        message: &str,
        severity: &str,
    ) -> Self {
        Self {
            event_id: uuid::Uuid::new_v4().to_string(),
            event_type: event_type.to_string(),
            agent_id: agent_id.to_string(),
            operator: operator.to_string(),
            message: message.to_string(),
            timestamp: Utc::now().timestamp(),
            severity: severity.to_string(),
        }
    }
}

/// Broadcast-based event bus with a rolling in-memory log.
#[derive(Clone)]
pub struct EventBus {
    sender: broadcast::Sender<Event>,
    /// Recent events kept in memory for the REST API.
    /// Uses std::sync::Mutex since writes are fast (push only) and this avoids
    /// ordering issues with spawned async tasks.
    history: Arc<Mutex<Vec<Event>>>,
    max_history: usize,
}

impl EventBus {
    pub fn new(capacity: usize, max_history: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity);
        Self {
            sender,
            history: Arc::new(Mutex::new(Vec::with_capacity(max_history))),
            max_history,
        }
    }

    /// Publish an event to all subscribers and store it in history.
    pub fn emit(&self, event: Event) {
        // Store in history synchronously to preserve ordering.
        {
            let mut h = self.history.lock().unwrap_or_else(|e| e.into_inner());
            h.push(event.clone());
            // Trim oldest events if we exceed max
            if h.len() > self.max_history {
                let excess = h.len() - self.max_history;
                h.drain(0..excess);
            }
        }

        // Broadcast to live WebSocket subscribers.
        match self.sender.send(event) {
            Ok(_) => {}
            Err(_) => {
                // No active receivers — this is normal when no WebSocket clients
                // are connected. Only log at trace level to avoid spam.
            }
        }
    }

    /// Subscribe to live events (used by WebSocket handlers).
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.sender.subscribe()
    }

    /// Get recent event history.
    // NOTE: The Mutex is held during the `.to_vec()` clone, which could cause
    // contention under high load if many WebSocket clients request history
    // concurrently. Acceptable for current scale; consider RwLock or a
    // lock-free ring buffer if this becomes a bottleneck.
    pub async fn recent(&self, limit: usize) -> Vec<Event> {
        let h = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let start = if h.len() > limit { h.len() - limit } else { 0 };
        h[start..].to_vec()
    }
}
