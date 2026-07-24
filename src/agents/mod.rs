use chrono::{DateTime, Utc};
use dashmap::{DashMap, DashSet};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::VecDeque;
use std::sync::Arc;
use tracing::{info, warn};

use crate::events::EventBus;
use crate::protocol::{CheckIn, Task};

/// Live status of an agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AgentStatus {
    Alive,
    Stale,
    Dead,
}

impl std::fmt::Display for AgentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentStatus::Alive => write!(f, "alive"),
            AgentStatus::Stale => write!(f, "stale"),
            AgentStatus::Dead => write!(f, "dead"),
        }
    }
}

/// Full in-memory state for a single agent.
#[derive(Debug, Clone)]
pub struct AgentState {
    pub agent_id: String,
    pub checkin_data: CheckIn,
    pub session_key: [u8; 32],
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub status: AgentStatus,
    pub listener_id: String,
    pub external_ip: String,
    pub task_queue: VecDeque<Task>,
    pub sequence_number: u64,
    /// Timestamp when the agent was first marked Dead (for eviction).
    pub dead_since: Option<DateTime<Utc>>,
    /// Operator who owns this agent (via payload built_by). Empty = unattributed (admin-only).
    pub owner: String,
    /// Whether this agent is banned (reject future check-ins).
    pub banned: bool,
}

/// Thread-safe registry of all connected agents.
#[derive(Debug, Clone)]
pub struct AgentRegistry {
    pub agents: Arc<DashMap<String, AgentState>>,
    /// Agent IDs that have been touched since the last DB flush.
    dirty_agents: Arc<DashSet<String>>,
}

impl AgentRegistry {
    pub fn new() -> Self {
        Self {
            agents: Arc::new(DashMap::new()),
            dirty_agents: Arc::new(DashSet::new()),
        }
    }

    /// Register a brand-new agent from its initial check-in.
    pub fn register_agent(
        &self,
        agent_id: String,
        mut checkin: CheckIn,
        session_key: [u8; 32],
        listener_id: String,
        external_ip: String,
        owner: String,
    ) {
        // Enforce minimum sleep interval (1 second) to prevent DoS via
        // ultra-fast beaconing.
        if checkin.sleep_interval == 0 {
            checkin.sleep_interval = 1;
        }

        let now = Utc::now();
        let mut task_queue = VecDeque::new();

        // BUG 7 FIX: Preserve pending tasks from previous registration
        if let Some(old_entry) = self.agents.get(&agent_id) {
            if !old_entry.task_queue.is_empty() {
                warn!(
                    agent_id = %agent_id,
                    pending = old_entry.task_queue.len(),
                    "Re-registration: preserving {} pending tasks from previous entry",
                    old_entry.task_queue.len()
                );
                task_queue = old_entry.task_queue.clone();
            }
        }

        // Use a random starting sequence number on (re-)registration to prevent
        // replay attacks that rely on predicting sequence values after reconnect.
        let initial_seq = rand::random::<u32>() as u64;

        let state = AgentState {
            agent_id: agent_id.clone(),
            checkin_data: checkin,
            session_key,
            first_seen: now,
            last_seen: now,
            status: AgentStatus::Alive,
            listener_id,
            external_ip,
            task_queue,
            sequence_number: initial_seq,
            dead_since: None,
            owner,
            banned: false,
        };
        self.agents.insert(agent_id, state);
    }

    /// Load agents from the database on startup to repopulate the in-memory registry.
    pub async fn load_from_db(&self, pool: &PgPool) {
        let agents = match crate::db::queries::get_all_agents(pool).await {
            Ok(a) => a,
            Err(e) => {
                warn!("Failed to load agents from DB: {}", e);
                return;
            }
        };

        let session_keys = match crate::db::queries::get_all_session_keys(pool).await {
            Ok(k) => k,
            Err(e) => {
                warn!("Failed to load session keys from DB: {}", e);
                return;
            }
        };

        let key_map: std::collections::HashMap<String, Vec<u8>> = session_keys.into_iter().collect();

        let mut loaded = 0u32;
        let now = Utc::now();
        for (checkin, listener_id, external_ip, owner, first_seen_str, last_seen_str) in agents {
            // Parse timestamps from DB; fall back to now if unparseable
            let first_seen = chrono::NaiveDateTime::parse_from_str(&first_seen_str, "%Y-%m-%d %H:%M:%S%.f")
                .map(|ndt| ndt.and_utc())
                .unwrap_or(now);
            let last_seen = chrono::NaiveDateTime::parse_from_str(&last_seen_str, "%Y-%m-%d %H:%M:%S%.f")
                .map(|ndt| ndt.and_utc())
                .unwrap_or(now);
            let agent_id = checkin.agent_id.clone();
            let session_key = match key_map.get(&agent_id) {
                Some(k) if k.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(k);
                    arr
                }
                _ => continue, // Skip agents without a valid session key
            };

            // Compute correct status from last_seen and sleep interval
            let interval = std::time::Duration::from_secs(checkin.sleep_interval.max(1) as u64);
            let elapsed = (now - last_seen).to_std().unwrap_or(std::time::Duration::from_secs(u64::MAX));
            let (status, dead_since) = if elapsed > interval * 10 {
                (AgentStatus::Dead, Some(last_seen + chrono::Duration::from_std(interval * 10).unwrap_or(chrono::Duration::seconds(600))))
            } else if elapsed > interval * 3 {
                (AgentStatus::Stale, None)
            } else {
                (AgentStatus::Alive, None)
            };

            let state = AgentState {
                agent_id: agent_id.clone(),
                checkin_data: checkin,
                session_key,
                first_seen,
                last_seen,
                status,
                listener_id,
                external_ip,
                task_queue: VecDeque::new(),
                sequence_number: 0,
                dead_since,
                owner,
                banned: false, // Will be loaded from DB when ban_agent/is_agent_banned is called
            };
            self.agents.insert(agent_id, state);
            loaded += 1;
        }

        info!(count = loaded, "Loaded agents from database into registry");
    }

    /// Set the status of an agent (and update the DB).
    pub fn set_agent_status(&self, agent_id: &str, status: AgentStatus) {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            if status == AgentStatus::Dead && entry.dead_since.is_none() {
                entry.dead_since = Some(Utc::now());
            }
            if status != AgentStatus::Dead {
                entry.dead_since = None;
            }
            entry.status = status;
        }
    }

    /// Update last_seen and mark the agent alive.
    /// The DB write is deferred — call `flush_last_seen` periodically.
    pub fn touch_agent(&self, agent_id: &str) {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            entry.last_seen = Utc::now();
            entry.status = AgentStatus::Alive;
            entry.dead_since = None;
            self.dirty_agents.insert(agent_id.to_string());
        }
    }

    /// Flush all pending last_seen updates to the database in a single transaction.
    /// Call this from a background task every few seconds.
    pub async fn flush_last_seen(&self, pool: &PgPool) {
        // Drain the dirty set atomically
        let ids: Vec<String> = self.dirty_agents.iter().map(|r| r.key().clone()).collect();
        for id in &ids {
            self.dirty_agents.remove(id);
        }

        if ids.is_empty() {
            return;
        }

        // Batch UPDATE in a single transaction
        let mut tx = match pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                warn!("flush_last_seen: failed to begin transaction: {}", e);
                return;
            }
        };

        for id in &ids {
            if let Err(e) = sqlx::query(
                "UPDATE agents SET last_seen = CURRENT_TIMESTAMP, status = 'alive' WHERE agent_id = $1"
            )
            .bind(id)
            .execute(&mut *tx)
            .await
            {
                warn!(agent_id = %id, "flush_last_seen: update failed: {}", e);
            }
        }

        if let Err(e) = tx.commit().await {
            warn!("flush_last_seen: commit failed: {}", e);
        }
    }

    /// Maximum pending tasks per agent before rejecting new ones.
    const MAX_QUEUE_SIZE: usize = 1024;

    /// Push a task onto an agent's queue. Returns false if agent not found
    /// or if the queue is full.
    pub fn queue_task(&self, agent_id: &str, task: Task) -> bool {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            if entry.task_queue.len() >= Self::MAX_QUEUE_SIZE {
                warn!(agent_id = %agent_id, "Task queue full ({} tasks), rejecting", Self::MAX_QUEUE_SIZE);
                return false;
            }
            entry.task_queue.push_back(task);
            true
        } else {
            false
        }
    }

    /// Drain all pending tasks for an agent (called when agent beacons in).
    pub fn drain_tasks(&self, agent_id: &str) -> Vec<Task> {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            entry.task_queue.drain(..).collect()
        } else {
            Vec::new()
        }
    }

    /// Get the next sequence number for outbound messages to this agent.
    pub fn next_sequence(&self, agent_id: &str) -> u64 {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            entry.sequence_number += 1;
            entry.sequence_number
        } else {
            0
        }
    }

    /// Get session key for a given agent.
    pub fn get_session_key(&self, agent_id: &str) -> Option<[u8; 32]> {
        self.agents.get(agent_id).map(|e| e.session_key)
    }

    /// Build a flattened snapshot from an agent entry.
    fn snapshot_from(e: &AgentState, pending: usize) -> AgentInfoSnapshot {
        AgentInfoSnapshot {
            id: e.agent_id.clone(),
            hostname: e.checkin_data.hostname.clone(),
            username: e.checkin_data.username.clone(),
            os: e.checkin_data.os_version.clone(),
            arch: e.checkin_data.arch.clone(),
            pid: e.checkin_data.pid,
            integrity: integrity_label(e.checkin_data.integrity_level).to_string(),
            internal_ip: e.checkin_data.internal_ip.clone(),
            external_ip: e.external_ip.clone(),
            elevated: e.checkin_data.elevated,
            status: e.status.clone(),
            first_seen: e.first_seen,
            last_seen: e.last_seen,
            sleep_interval: e.checkin_data.sleep_interval,
            jitter: e.checkin_data.jitter_percent,
            listener_id: e.listener_id.clone(),
            pending_tasks: pending,
            owner: e.owner.clone(),
            banned: e.banned,
            av_product: e.checkin_data.av_product.clone(),
            checkin_data: e.checkin_data.clone(),
        }
    }

    /// Ban an agent (set in-memory flag).
    pub fn ban_agent(&self, agent_id: &str) -> bool {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            entry.banned = true;
            true
        } else {
            false
        }
    }

    /// Unban an agent (clear in-memory flag).
    pub fn unban_agent(&self, agent_id: &str) -> bool {
        if let Some(mut entry) = self.agents.get_mut(agent_id) {
            entry.banned = false;
            true
        } else {
            false
        }
    }

    /// Check if an agent is banned (in-memory check).
    pub fn is_banned(&self, agent_id: &str) -> bool {
        self.agents.get(agent_id).map(|e| e.banned).unwrap_or(false)
    }

    /// Get a snapshot of agent info for the API.
    pub fn get_agent_info(&self, agent_id: &str) -> Option<AgentInfoSnapshot> {
        self.agents.get(agent_id).map(|e| {
            Self::snapshot_from(&e, e.task_queue.len())
        })
    }

    /// List all agents as snapshots.
    pub fn list_agents(&self) -> Vec<AgentInfoSnapshot> {
        self.agents
            .iter()
            .map(|e| Self::snapshot_from(&e, e.task_queue.len()))
            .collect()
    }

    /// List agents scoped by operator ownership.
    /// Admins see all agents. Operators only see agents they own.
    pub fn list_agents_for_operator(&self, operator: &str, role: &str) -> Vec<AgentInfoSnapshot> {
        if role == "admin" {
            return self.list_agents();
        }
        self.agents
            .iter()
            .filter(|e| e.owner == operator)
            .map(|e| Self::snapshot_from(&e, e.task_queue.len()))
            .collect()
    }

    /// Remove an agent from the in-memory registry.
    pub fn remove_agent(&self, agent_id: &str) -> bool {
        self.dirty_agents.remove(agent_id);
        self.agents.remove(agent_id).is_some()
    }

    /// Run the reaper: mark agents stale or dead based on their sleep interval.
    /// Also evict agents that have been dead for longer than dead_mult * 2 * interval.
    pub async fn reap(&self, stale_mult: u64, dead_mult: u64, event_bus: &EventBus) {
        let now = Utc::now();
        let mut to_evict: Vec<String> = Vec::new();

        for mut entry in self.agents.iter_mut() {
            let interval = entry.checkin_data.sleep_interval.max(1) as u64;
            let elapsed = (now - entry.last_seen).num_seconds().max(0) as u64;

            let old_status = entry.status.clone();

            if elapsed > interval * dead_mult {
                entry.status = AgentStatus::Dead;
            } else if elapsed > interval * stale_mult {
                entry.status = AgentStatus::Stale;
            }

            // Track dead_since timestamp
            if entry.status == AgentStatus::Dead && entry.dead_since.is_none() {
                entry.dead_since = Some(now);
            }
            if entry.status != AgentStatus::Dead {
                entry.dead_since = None;
            }

            // Check if this dead agent should be evicted
            if let Some(dead_since) = entry.dead_since {
                let dead_elapsed = (now - dead_since).num_seconds().max(0) as u64;
                let evict_threshold = dead_mult * 2 * interval;
                if dead_elapsed > evict_threshold {
                    to_evict.push(entry.agent_id.clone());
                }
            }

            // Emit events on status transitions
            if entry.status != old_status {
                match entry.status {
                    AgentStatus::Stale => {
                        event_bus.emit(crate::events::Event::new(
                            "agent_stale",
                            &entry.agent_id,
                            "",
                            &format!("Agent {} marked stale", entry.agent_id),
                            "warning",
                        ));
                    }
                    AgentStatus::Dead => {
                        event_bus.emit(crate::events::Event::new(
                            "agent_dead",
                            &entry.agent_id,
                            "",
                            &format!("Agent {} marked dead", entry.agent_id),
                            "warning",
                        ));
                    }
                    _ => {}
                }
            }
        }

        // Evict agents that have been dead long enough
        for agent_id in to_evict {
            self.agents.remove(&agent_id);
            info!(agent_id = %agent_id, "Evicted dead agent from registry");
        }
    }
}

/// Serializable snapshot of agent info for API responses.
/// Flattened to match the web dashboard's expected format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentInfoSnapshot {
    pub id: String,
    pub hostname: String,
    pub username: String,
    pub os: String,
    pub arch: String,
    pub pid: u32,
    pub integrity: String,
    pub internal_ip: String,
    pub external_ip: String,
    pub elevated: bool,
    pub status: AgentStatus,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub sleep_interval: u32,
    pub jitter: u32,
    pub listener_id: String,
    pub pending_tasks: usize,
    pub owner: String,
    pub banned: bool,
    pub av_product: String,
    // Keep full checkin data for internal use
    #[serde(skip)]
    pub checkin_data: CheckIn,
}

fn integrity_label(level: u32) -> &'static str {
    match level {
        0 => "Untrusted",
        1 => "Low",
        2 => "Medium",
        3 => "High",
        4 => "System",
        _ => "Unknown",
    }
}
