use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::IntoResponse,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::{error, info, warn};

use crate::api::auth;
use crate::events::Event;
use crate::state::AppState;

/// Wrapper that matches the dashboard's expected WsMessage format:
/// `{ "type": "event" | "agent_update", "payload": ... }`
#[derive(Serialize)]
struct WsMessage {
    r#type: String,
    payload: serde_json::Value,
}

/// Post-connection auth message from client: {"type":"auth","token":"JWT"}
#[derive(Deserialize)]
struct AuthMessage {
    r#type: String,
    token: String,
}

/// Handler for WebSocket upgrade requests at GET /api/ws.
/// Accepts unauthenticated upgrade — auth happens post-connection via first message.
pub async fn ws_handler(
    State(state): State<Arc<AppState>>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket_auth(socket, state))
}

/// Wait for the first message to be an auth message, validate JWT, then proceed.
async fn handle_socket_auth(mut socket: WebSocket, state: Arc<AppState>) {
    // Give the client 10 seconds to send the auth message.
    let auth_timeout = tokio::time::Duration::from_secs(10);
    let msg = match tokio::time::timeout(auth_timeout, socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => {
            let _ = socket.close().await;
            return;
        }
    };

    let auth: AuthMessage = match serde_json::from_str::<AuthMessage>(&msg) {
        Ok(a) if a.r#type == "auth" => a,
        _ => {
            let _ = socket.close().await;
            return;
        }
    };

    if auth::is_token_revoked(&auth.token) {
        let _ = socket.close().await;
        return;
    }

    let claims = match auth::validate_token(&auth.token, &state.config.jwt_secret) {
        Ok(c) => c,
        Err(_) => {
            let _ = socket.close().await;
            return;
        }
    };

    let operator = claims.sub.clone();
    let role = claims.role.clone();
    handle_socket(socket, state, operator, role).await;
}

/// Build the appropriate WsMessage(s) for a given event, filtered by ownership.
/// For agent-related events, we also send an `agent_update` message
/// with the full AgentInfoSnapshot so the dashboard can update in real-time.
fn build_ws_messages(evt: &Event, state: &AppState, operator: &str, role: &str) -> Vec<WsMessage> {
    let mut messages = Vec::new();

    // For agent-related events, check ownership before sending anything
    let agent_events = [
        "agent_checkin",
        "agent_stale",
        "agent_dead",
        "task_queued",
        "task_result",
    ];
    if agent_events.contains(&evt.event_type.as_str()) && !evt.agent_id.is_empty() {
        if role != "admin" {
            // Check if operator owns this agent
            if let Some(snapshot) = state.agents.get_agent_info(&evt.agent_id) {
                if snapshot.owner != operator {
                    return messages; // Skip — operator doesn't own this agent
                }
            } else {
                return messages; // Agent not found, skip
            }
        }
    }

    // Send the event
    if let Ok(payload) = serde_json::to_value(evt) {
        messages.push(WsMessage {
            r#type: "event".to_string(),
            payload,
        });
    }

    // For agent-related events, also push an agent_update with the snapshot
    if agent_events.contains(&evt.event_type.as_str()) && !evt.agent_id.is_empty() {
        if let Some(snapshot) = state.agents.get_agent_info(&evt.agent_id) {
            if let Ok(payload) = serde_json::to_value(&snapshot) {
                messages.push(WsMessage {
                    r#type: "agent_update".to_string(),
                    payload,
                });
            }
        }
    }

    messages
}

/// Handle a single WebSocket connection. Subscribes to the event bus
/// and forwards every event as JSON to the connected operator client.
/// Events are filtered by operator ownership (admins see all).
async fn handle_socket(mut socket: WebSocket, state: Arc<AppState>, operator: String, role: String) {
    info!(operator = %operator, role = %role, "WebSocket client connected");

    let mut rx = state.event_bus.subscribe();
    // Idle timeout: close the WebSocket if no message is received from the
    // client within 30 minutes. Server-sent events and pings reset the timer.
    let idle_duration = std::time::Duration::from_secs(1800);
    let idle_timeout = tokio::time::sleep(idle_duration);
    tokio::pin!(idle_timeout);

    // Server-side keepalive: send a ping every 60s to prevent intermediate
    // proxies (nginx, load balancers) from closing idle connections.
    let mut ping_interval = tokio::time::interval(std::time::Duration::from_secs(60));
    ping_interval.tick().await; // consume the immediate first tick

    loop {
        tokio::select! {
            // Forward events from the bus to the WebSocket client.
            event = rx.recv() => {
                match event {
                    Ok(evt) => {
                        let messages = build_ws_messages(&evt, &state, &operator, &role);
                        for msg in messages {
                            match serde_json::to_string(&msg) {
                                Ok(json) => {
                                    if socket.send(Message::Text(json.into())).await.is_err() {
                                        info!("WebSocket client disconnected (send failed)");
                                        return;
                                    }
                                    // Reset idle timer — connection is clearly active
                                    idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                                }
                                Err(e) => {
                                    error!("Failed to serialize WsMessage: {}", e);
                                }
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!("WebSocket client lagged, missed {} events", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        info!("Event bus closed, terminating WebSocket");
                        break;
                    }
                }
            }
            // Watch for incoming messages (e.g., pings or close).
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => {
                        info!("WebSocket client disconnected");
                        break;
                    }
                    Some(Ok(Message::Ping(data))) => {
                        // Reset idle timer on any client activity
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {
                        // Reset idle timer on any client activity
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                    }
                    Some(Err(e)) => {
                        warn!("WebSocket error: {}", e);
                        break;
                    }
                }
            }
            // Server-side keepalive ping
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(vec![].into())).await.is_err() {
                    info!("WebSocket client disconnected (keepalive ping failed)");
                    break;
                }
            }
            // Idle timeout: close connection if client has been silent too long
            _ = &mut idle_timeout => {
                info!(operator = %operator, "WebSocket idle timeout (30 min), closing");
                let _ = socket.close().await;
                break;
            }
        }
    }
}
