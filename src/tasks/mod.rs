use serde::{Deserialize, Serialize};

use crate::agents::AgentRegistry;
use crate::events::EventBus;
use crate::protocol::{Task, TaskResult};

/// Serializable task record for database / API responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    /// Serialized as "id" to match the web dashboard's expected format.
    #[serde(rename = "id")]
    pub task_id: String,
    pub agent_id: String,
    pub command: String,
    pub args: Vec<String>,
    pub timeout: u32,
    pub status: String,
    pub created_at: String,
    pub operator: String,
}

/// Serializable task result record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskResultRecord {
    pub task_id: String,
    #[serde(skip_serializing)]
    pub agent_id: String,
    pub success: bool,
    pub output: String,
    pub error_code: i32,
    /// Serialized as "error" to match the web dashboard.
    #[serde(rename = "error")]
    pub error_message: String,
    /// Base64-encoded binary data (e.g. screenshots). None if no data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    /// Serialized as "completed_at" to match the web dashboard.
    #[serde(rename = "completed_at")]
    pub received_at: String,
}

/// Enqueue a task for a specific agent. Returns true if the agent exists.
pub fn enqueue_task(
    registry: &AgentRegistry,
    event_bus: &EventBus,
    agent_id: &str,
    task: Task,
    operator: &str,
) -> bool {
    let queued = registry.queue_task(agent_id, task.clone());
    if queued {
        event_bus.emit(crate::events::Event::new(
            "task_queued",
            agent_id,
            operator,
            &format!("Task {} ({}) queued for agent {}", task.task_id, task.command, agent_id),
            "info",
        ));
    }
    queued
}

/// Process a batch of task results from an agent beacon.
pub fn process_results(
    event_bus: &EventBus,
    agent_id: &str,
    results: Vec<TaskResult>,
) {
    for result in &results {
        let status = if result.success { "success" } else { "failed" };
        event_bus.emit(crate::events::Event::new(
            "task_result",
            agent_id,
            "",
            &format!(
                "Task {} result: {} (code {})",
                result.task_id, status, result.error_code
            ),
            "info",
        ));
    }
}
