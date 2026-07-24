use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        FromRequest, Path, Query, State,
    },
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::api::auth;
use crate::protocol::Task;
use crate::state::AppState;
use crate::vnc::{AudioChunk, SessionMode, VncFrame, VncInputEvent};

// ── DTOs ─────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct VncStartResponse {
    token: String,
    ws_url: String,
}

#[derive(Deserialize)]
pub struct WsQuery {
    #[serde(default)]
    mode: Option<String>,
}

/// Post-connection auth message from client: {"type":"auth","token":"JWT"}
#[derive(Deserialize)]
struct WsAuthMessage {
    r#type: String,
    token: String,
}

/// Wait for the first WS text message to authenticate the operator.
/// Returns validated claims or None (caller should close the socket).
async fn ws_auth(socket: &mut WebSocket, state: &AppState) -> Option<auth::Claims> {
    let timeout = tokio::time::Duration::from_secs(10);
    let msg = match tokio::time::timeout(timeout, socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => return None,
    };
    let auth: WsAuthMessage = match serde_json::from_str::<WsAuthMessage>(&msg) {
        Ok(a) if a.r#type == "auth" => a,
        _ => return None,
    };
    if auth::is_token_revoked(&auth.token) {
        return None;
    }
    auth::validate_token(&auth.token, &state.config.jwt_secret).ok()
}

/// Query params for agent-side VNC WebSocket.
#[derive(Deserialize)]
pub struct AgentWsQuery {
    token: String,
}

// ── Helpers ──────────────────────────────────────────────────────────

/// Parse mode query param string into SessionMode.
fn parse_mode(mode: Option<&str>) -> SessionMode {
    match mode {
        Some("hvnc") => SessionMode::Hvnc,
        Some("webcam") => SessionMode::Webcam,
        Some("microphone") => SessionMode::Microphone,
        _ => SessionMode::Vnc,
    }
}

/// Auth + agent access check helper. Returns claims on success.
fn check_auth_and_access(
    state: &AppState,
    agent_id: &str,
    req: &axum::extract::Request,
) -> Result<auth::Claims, axum::response::Response> {
    let claims = req
        .extensions()
        .get::<auth::Claims>()
        .cloned()
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;
    crate::api::routes::check_agent_access(state, agent_id, &claims)
        .map_err(|s| s.into_response())?;
    Ok(claims)
}

/// Verify agent exists, returning error response if not.
fn verify_agent_exists(state: &AppState, agent_id: &str) -> Result<(), axum::response::Response> {
    if state.agents.get_agent_info(agent_id).is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "agent not found"})),
        )
            .into_response());
    }
    Ok(())
}

/// Build callback URL from state config.
fn callback_url(state: &AppState) -> String {
    let port = state
        .config
        .listener_bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8443);
    format!("https://{}:{}", state.config.listener_host, port)
}

// ============================================================================
// POST /api/agents/:id/vnc/start
// ============================================================================

pub async fn start_vnc(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let _ = match check_auth_and_access(&state, &agent_id, &req) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = verify_agent_exists(&state, &agent_id) {
        return r;
    }

    // Stop existing VNC session (not hVNC)
    if state.vnc_sessions.get_by_agent(&agent_id, SessionMode::Vnc).is_some() {
        state.vnc_sessions.stop_session(&agent_id, SessionMode::Vnc);
    }

    let token = state.vnc_sessions.create_session(&agent_id, SessionMode::Vnc);
    if token.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "too many active VNC sessions"})),
        )
            .into_response();
    }

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "vnc_start".to_string(),
        args: vec![token.clone(), callback_url(&state)],
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    let ws_url = format!("/api/vnc/{}/ws?mode=vnc", agent_id);
    info!(agent_id = %agent_id, "VNC session started");

    Json(VncStartResponse { token, ws_url }).into_response()
}

// ============================================================================
// POST /api/agents/:id/vnc/stop
// ============================================================================

pub async fn stop_vnc(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    if let Err(r) = check_auth_and_access(&state, &agent_id, &req) {
        return r;
    }
    state.vnc_sessions.stop_session(&agent_id, SessionMode::Vnc);

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "vnc_stop".to_string(),
        args: Vec::new(),
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    info!(agent_id = %agent_id, "VNC session stopped");
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// POST /api/agents/:id/hvnc/start
// ============================================================================

pub async fn start_hvnc(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let _ = match check_auth_and_access(&state, &agent_id, &req) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = verify_agent_exists(&state, &agent_id) {
        return r;
    }

    // Stop existing hVNC session (not VNC)
    if state.vnc_sessions.get_by_agent(&agent_id, SessionMode::Hvnc).is_some() {
        state.vnc_sessions.stop_session(&agent_id, SessionMode::Hvnc);
    }

    let token = state.vnc_sessions.create_session(&agent_id, SessionMode::Hvnc);
    if token.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "too many active VNC sessions"})),
        )
            .into_response();
    }

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "hvnc_start".to_string(),
        args: vec![token.clone(), callback_url(&state)],
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    let ws_url = format!("/api/vnc/{}/ws?mode=hvnc", agent_id);
    info!(agent_id = %agent_id, "hVNC session started");

    Json(VncStartResponse { token, ws_url }).into_response()
}

// ============================================================================
// POST /api/agents/:id/hvnc/stop
// ============================================================================

pub async fn stop_hvnc(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    if let Err(r) = check_auth_and_access(&state, &agent_id, &req) {
        return r;
    }
    state.vnc_sessions.stop_session(&agent_id, SessionMode::Hvnc);

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "hvnc_stop".to_string(),
        args: Vec::new(),
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    info!(agent_id = %agent_id, "hVNC session stopped");
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// POST /api/agents/:id/hvnc/exec
// ============================================================================

pub async fn hvnc_exec(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let _ = match check_auth_and_access(&state, &agent_id, &req) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = verify_agent_exists(&state, &agent_id) {
        return r;
    }

    let body: serde_json::Value =
        match axum::Json::<serde_json::Value>::from_request(req, &state).await {
            Ok(axum::Json(b)) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": format!("invalid request: {}", e)})),
                )
                    .into_response();
            }
        };

    let command = match body.get("command").and_then(|v| v.as_str()) {
        Some(c) => c.to_string(),
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "missing 'command' field"})),
            )
                .into_response();
        }
    };

    let clone_session = body
        .get("clone_session")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut args = vec![command.clone()];
    if clone_session {
        args.push("clone".to_string());
    }

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "hvnc_exec".to_string(),
        args,
        data: Vec::new(),
        timeout: 0,
    };

    state.agents.queue_task(&agent_id, task);

    info!(agent_id = %agent_id, clone_session = clone_session, "hVNC exec queued");
    Json(serde_json::json!({"status": "queued"})).into_response()
}

// ============================================================================
// POST /api/agents/:id/webcam/start
// ============================================================================

pub async fn start_webcam(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let _ = match check_auth_and_access(&state, &agent_id, &req) {
        Ok(c) => c,
        Err(r) => return r,
    };

    // Parse optional body for device_index
    let body: Option<serde_json::Value> =
        match axum::Json::<serde_json::Value>::from_request(req, &state).await {
            Ok(axum::Json(b)) => Some(b),
            Err(_) => None,
        };
    let device_index = body
        .as_ref()
        .and_then(|b| b.get("device_index"))
        .and_then(|v| v.as_i64())
        .map(|v| v.to_string())
        .unwrap_or_else(|| "-1".to_string());

    if let Err(r) = verify_agent_exists(&state, &agent_id) {
        return r;
    }

    if state.vnc_sessions.get_by_agent(&agent_id, SessionMode::Webcam).is_some() {
        state.vnc_sessions.stop_session(&agent_id, SessionMode::Webcam);
    }

    let token = state.vnc_sessions.create_session(&agent_id, SessionMode::Webcam);
    if token.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "too many active sessions"})),
        )
            .into_response();
    }

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "webcam_start".to_string(),
        args: vec![token.clone(), callback_url(&state), "60".to_string(), device_index],
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    let ws_url = format!("/api/vnc/{}/ws?mode=webcam", agent_id);
    info!(agent_id = %agent_id, "Webcam session started");

    Json(VncStartResponse { token, ws_url }).into_response()
}

// ============================================================================
// POST /api/agents/:id/webcam/stop
// ============================================================================

pub async fn stop_webcam(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    if let Err(r) = check_auth_and_access(&state, &agent_id, &req) {
        return r;
    }
    state.vnc_sessions.stop_session(&agent_id, SessionMode::Webcam);

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "webcam_stop".to_string(),
        args: Vec::new(),
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    info!(agent_id = %agent_id, "Webcam session stopped");
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// POST /api/agents/:id/mic/start
// ============================================================================

pub async fn start_mic(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let _ = match check_auth_and_access(&state, &agent_id, &req) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = verify_agent_exists(&state, &agent_id) {
        return r;
    }

    if state.vnc_sessions.get_by_agent(&agent_id, SessionMode::Microphone).is_some() {
        state.vnc_sessions.stop_session(&agent_id, SessionMode::Microphone);
    }

    let token = state.vnc_sessions.create_session(&agent_id, SessionMode::Microphone);
    if token.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error": "too many active sessions"})),
        )
            .into_response();
    }

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "mic_start".to_string(),
        args: vec![token.clone(), callback_url(&state)],
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    let ws_url = format!("/api/mic/{}/ws", agent_id);
    info!(agent_id = %agent_id, "Microphone session started");

    Json(VncStartResponse { token, ws_url }).into_response()
}

// ============================================================================
// POST /api/agents/:id/mic/stop
// ============================================================================

pub async fn stop_mic(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    if let Err(r) = check_auth_and_access(&state, &agent_id, &req) {
        return r;
    }
    state.vnc_sessions.stop_session(&agent_id, SessionMode::Microphone);

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "mic_stop".to_string(),
        args: Vec::new(),
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    info!(agent_id = %agent_id, "Microphone session stopped");
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// POST /api/vnc/frame — agent posts JPEG frames here (token-authenticated)
// ============================================================================

pub async fn handle_vnc_frame(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> impl IntoResponse {
    // Parse binary body:
    // [4:token_len u32 LE][token][8:frame_number u64 LE][2:width u16 LE][2:height u16 LE][4:jpeg_len u32 LE][N:jpeg]
    let data = body.as_ref();

    if data.len() < 4 {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let token_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut offset = 4;

    // Cap token length to prevent excessive memory allocation from malicious input
    if token_len > 256 {
        return StatusCode::BAD_REQUEST.into_response();
    }

    if data.len() < offset + token_len {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let token = match std::str::from_utf8(&data[offset..offset + token_len]) {
        Ok(t) => t,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    offset += token_len;

    // Validate token
    let session = match state.vnc_sessions.get_by_token(token) {
        Some(s) => s,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };

    // Check if session is still active
    if !session.active.load(std::sync::atomic::Ordering::Relaxed) {
        return StatusCode::GONE.into_response();
    }

    // Parse remaining header: [8:frame_num] then detect frame type
    if data.len() < offset + 8 + 1 {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let _frame_number = u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ]);
    offset += 8;

    // Detect frame type: 0x01 = tiled, anything else = legacy
    let frame_type_byte = data[offset];

    let (frame_type, width, height, payload) = if frame_type_byte == 0x01 {
        // Tiled format: [1:frame_type=0x01][2:w][2:h][...tiled_data...]
        if data.len() < offset + 1 + 2 + 2 {
            return StatusCode::BAD_REQUEST.into_response();
        }
        offset += 1; // skip frame_type byte
        let w = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        let h = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        let payload = body.slice(offset..);
        (0x01u8, w, h, payload)
    } else {
        // Legacy format: [2:w][2:h][4:jpeg_len][jpeg]
        if data.len() < offset + 2 + 2 + 4 {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let w = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        let h = u16::from_le_bytes([data[offset], data[offset + 1]]);
        offset += 2;
        let jpeg_len = u32::from_le_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        offset += 4;
        if data.len() < offset + jpeg_len {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let payload = body.slice(offset..offset + jpeg_len);
        (0x00u8, w, h, payload)
    };

    // Relay frame to WebSocket subscribers
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let frame = VncFrame {
        width,
        height,
        timestamp_ms,
        frame_type,
        payload,
    };

    state.vnc_sessions.relay_frame(token, frame);

    // Drain input queue and serialize to binary response
    let events = state.vnc_sessions.drain_input(token);
    if !events.is_empty() {
        info!(
            "VNC frame: draining {} input events for agent",
            events.len()
        );
    }
    let response_data = serialize_input_events(&events);

    (StatusCode::OK, response_data).into_response()
}

/// Serialize input events to binary format for the agent.
///
/// Format:
/// [4:num_events u32 LE]
/// Per event:
///   0x01 mouse_move:   [2:x][2:y]
///   0x02 mouse_button: [1:button][1:action][2:x][2:y]
///   0x03 mouse_scroll: [2:delta_i16][2:x][2:y]
///   0x04 key:          [1:action][2:vk][4:scan]
///   0x05 clipboard:    [4:text_len][N:utf8]
///   0x06 control:      [1:action][1:value]
fn serialize_input_events(events: &[VncInputEvent]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&(events.len() as u32).to_le_bytes());

    for event in events {
        match event {
            VncInputEvent::MouseMove { x, y } => {
                buf.push(0x01);
                buf.extend_from_slice(&x.to_le_bytes());
                buf.extend_from_slice(&y.to_le_bytes());
            }
            VncInputEvent::MouseButton {
                button,
                action,
                x,
                y,
            } => {
                buf.push(0x02);
                buf.push(*button);
                buf.push(*action);
                buf.extend_from_slice(&x.to_le_bytes());
                buf.extend_from_slice(&y.to_le_bytes());
            }
            VncInputEvent::MouseScroll { delta, x, y } => {
                buf.push(0x03);
                buf.extend_from_slice(&delta.to_le_bytes());
                buf.extend_from_slice(&x.to_le_bytes());
                buf.extend_from_slice(&y.to_le_bytes());
            }
            VncInputEvent::Key { action, vk, scan } => {
                buf.push(0x04);
                buf.push(*action);
                buf.extend_from_slice(&vk.to_le_bytes());
                buf.extend_from_slice(&scan.to_le_bytes());
            }
            VncInputEvent::Clipboard { text } => {
                buf.push(0x05);
                let text_bytes = text.as_bytes();
                buf.extend_from_slice(&(text_bytes.len() as u32).to_le_bytes());
                buf.extend_from_slice(text_bytes);
            }
            VncInputEvent::Control { action, value } => {
                buf.push(0x06);
                buf.push(*action);
                buf.push(*value);
            }
        }
    }

    buf
}

// ============================================================================
// POST /api/mic/frame — agent posts audio chunks here (token-authenticated)
// ============================================================================

pub async fn handle_mic_frame(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> impl IntoResponse {
    // Parse: [4:token_len][token][8:chunk_num][2:sample_rate][1:bps][1:channels][4:pcm_len][pcm]
    let data = body.as_ref();

    if data.len() < 4 {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let token_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut offset = 4;

    if token_len > 256 || data.len() < offset + token_len {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let token = match std::str::from_utf8(&data[offset..offset + token_len]) {
        Ok(t) => t,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    offset += token_len;

    let session = match state.vnc_sessions.get_by_token(token) {
        Some(s) => s,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };

    if !session.active.load(std::sync::atomic::Ordering::Relaxed) {
        return StatusCode::GONE.into_response();
    }

    // [8:chunk_num][2:sr][1:bps][1:ch][4:pcm_len][pcm]
    if data.len() < offset + 8 + 2 + 1 + 1 + 4 {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // skip chunk_num
    offset += 8;

    let sample_rate = u16::from_le_bytes([data[offset], data[offset + 1]]);
    offset += 2;
    let bits_per_sample = data[offset];
    offset += 1;
    let channels = data[offset];
    offset += 1;
    let pcm_len = u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]) as usize;
    offset += 4;

    if data.len() < offset + pcm_len {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let pcm_data = data[offset..offset + pcm_len].to_vec();

    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let chunk = AudioChunk {
        sample_rate,
        bits_per_sample,
        channels,
        timestamp_ms,
        pcm_data,
    };

    state.vnc_sessions.relay_audio(token, chunk);

    StatusCode::OK.into_response()
}

// ============================================================================
// GET /api/vnc/:agent_id/ws — WebSocket for dashboard VNC/hVNC/Webcam viewer
// ============================================================================

pub async fn vnc_ws_handler(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    Query(query): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let mode = parse_mode(query.mode.as_deref());

    ws.max_message_size(4 * 1024 * 1024)
        .on_upgrade(move |mut socket| async move {
            // Post-connection auth: wait for {"type":"auth","token":"JWT"}
            let claims = match ws_auth(&mut socket, &state).await {
                Some(c) => c,
                None => { let _ = socket.close().await; return; }
            };
            // Check agent access
            if let Err(_) = crate::api::routes::check_agent_access(&state, &agent_id, &claims) {
                let _ = socket.close().await;
                return;
            }
            handle_vnc_ws(socket, agent_id, mode, state).await;
        })
        .into_response()
}

/// Parse a binary input event from the dashboard.
/// Format matches the agent serialization: [type:u8][payload...]
fn parse_binary_input_event(data: &[u8]) -> Option<VncInputEvent> {
    if data.is_empty() {
        return None;
    }
    match data[0] {
        0x01 if data.len() >= 5 => {
            // mouse_move: [0x01][x:u16 LE][y:u16 LE]
            let x = u16::from_le_bytes([data[1], data[2]]);
            let y = u16::from_le_bytes([data[3], data[4]]);
            Some(VncInputEvent::MouseMove { x, y })
        }
        0x02 if data.len() >= 7 => {
            // mouse_button: [0x02][btn:u8][act:u8][x:u16 LE][y:u16 LE]
            let button = data[1];
            let action = data[2];
            let x = u16::from_le_bytes([data[3], data[4]]);
            let y = u16::from_le_bytes([data[5], data[6]]);
            Some(VncInputEvent::MouseButton { button, action, x, y })
        }
        0x03 if data.len() >= 7 => {
            // mouse_scroll: [0x03][delta:i16 LE][x:u16 LE][y:u16 LE]
            let delta = i16::from_le_bytes([data[1], data[2]]);
            let x = u16::from_le_bytes([data[3], data[4]]);
            let y = u16::from_le_bytes([data[5], data[6]]);
            Some(VncInputEvent::MouseScroll { delta, x, y })
        }
        0x04 if data.len() >= 8 => {
            // key: [0x04][act:u8][vk:u16 LE][scan:u32 LE]
            let action = data[1];
            let vk = u16::from_le_bytes([data[2], data[3]]);
            let scan = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            Some(VncInputEvent::Key { action, vk, scan })
        }
        0x05 if data.len() >= 5 => {
            // clipboard: [0x05][len:u32 LE][utf8]
            let text_len = u32::from_le_bytes([data[1], data[2], data[3], data[4]]) as usize;
            if data.len() < 5 + text_len {
                return None;
            }
            let text = String::from_utf8_lossy(&data[5..5 + text_len]).into_owned();
            Some(VncInputEvent::Clipboard { text })
        }
        0x06 if data.len() >= 3 => {
            // control: [0x06][act:u8][val:u8]
            let action = data[1];
            let value = data[2];
            Some(VncInputEvent::Control { action, value })
        }
        _ => None,
    }
}

async fn handle_vnc_ws(
    mut socket: WebSocket,
    agent_id: String,
    mode: SessionMode,
    state: Arc<AppState>,
) {
    info!(agent_id = %agent_id, mode = ?mode, "VNC WebSocket client connected");

    let session = match state.vnc_sessions.get_by_agent(&agent_id, mode) {
        Some(s) => s,
        None => {
            warn!(agent_id = %agent_id, mode = ?mode, "VNC WebSocket: no active session");
            let _ = socket.close().await;
            return;
        }
    };

    let token = session.token.clone();
    let mut frame_rx = session.frame_sender.subscribe();

    let idle_duration = std::time::Duration::from_secs(300);
    let idle_timeout = tokio::time::sleep(idle_duration);
    tokio::pin!(idle_timeout);

    loop {
        tokio::select! {
            frame = frame_rx.recv() => {
                match frame {
                    Ok(f) => {
                        // Serialize: [2:w][2:h][8:timestamp_ms][1:frame_type][N:payload]
                        let mut buf = Vec::with_capacity(13 + f.payload.len());
                        buf.extend_from_slice(&f.width.to_le_bytes());
                        buf.extend_from_slice(&f.height.to_le_bytes());
                        buf.extend_from_slice(&f.timestamp_ms.to_le_bytes());
                        buf.push(f.frame_type);
                        buf.extend_from_slice(&f.payload);

                        // Timeout send to prevent slow clients from blocking relay
                        let send_result = tokio::time::timeout(
                            std::time::Duration::from_secs(5),
                            socket.send(Message::Binary(buf.into()))
                        ).await;
                        match send_result {
                            Ok(Err(_)) => {
                                info!(agent_id = %agent_id, "VNC WebSocket disconnected (send failed)");
                                break;
                            }
                            Err(_) => {
                                warn!(agent_id = %agent_id, "VNC WebSocket send timeout (slow client)");
                                break;
                            }
                            Ok(Ok(())) => {}
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(agent_id = %agent_id, "VNC WebSocket lagged, missed {} frames", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        info!(agent_id = %agent_id, "VNC frame channel closed");
                        break;
                    }
                }
            }

            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Text(text))) => {
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                        match serde_json::from_str::<VncInputEvent>(&text) {
                            Ok(event) => {
                                state.vnc_sessions.queue_input(&token, event);
                            }
                            Err(e) => {
                                warn!("VNC WebSocket: invalid JSON input event: {}", e);
                            }
                        }
                    }
                    Some(Ok(Message::Binary(data))) => {
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                        if let Some(event) = parse_binary_input_event(&data) {
                            state.vnc_sessions.queue_input(&token, event);
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        info!(agent_id = %agent_id, "VNC WebSocket client disconnected");
                        break;
                    }
                    Some(Ok(Message::Ping(data))) => {
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                    }
                    Some(Err(e)) => {
                        warn!(agent_id = %agent_id, "VNC WebSocket error: {}", e);
                        break;
                    }
                }
            }

            _ = &mut idle_timeout => {
                info!(agent_id = %agent_id, "VNC WebSocket idle timeout (5 min), closing");
                let _ = socket.close().await;
                break;
            }
        }
    }
}

// ============================================================================
// GET /api/vnc/ws — Agent-side WebSocket (replaces HTTP POST for frame upload)
// ============================================================================

pub async fn handle_agent_vnc_ws(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AgentWsQuery>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    // Authenticate via token query param
    let session = match state.vnc_sessions.get_by_token(&query.token) {
        Some(s) => s,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };

    if !session.active.load(std::sync::atomic::Ordering::Relaxed) {
        return StatusCode::GONE.into_response();
    }

    let ws: WebSocketUpgrade =
        match axum::extract::ws::WebSocketUpgrade::from_request(req, &state).await {
            Ok(ws) => ws,
            Err(e) => {
                warn!("Agent VNC WebSocket upgrade failed: {}", e);
                return StatusCode::BAD_REQUEST.into_response();
            }
        };

    let token = query.token.clone();
    ws.max_message_size(10 * 1024 * 1024) // 10 MiB for frame data
        .on_upgrade(move |socket| handle_agent_vnc_ws_inner(socket, token, state))
        .into_response()
}

async fn handle_agent_vnc_ws_inner(
    mut socket: WebSocket,
    token: String,
    state: Arc<AppState>,
) {
    info!(token = %&token[..8], "Agent VNC WebSocket connected");

    // Set up input notification
    let input_notify = Arc::new(Notify::new());
    state.vnc_sessions.set_input_notify(&token, input_notify.clone());

    // Periodic fallback drain interval (safety net)
    let mut drain_interval = tokio::time::interval(std::time::Duration::from_millis(5));
    drain_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            // Receive binary frame from agent
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Binary(raw_data))) => {
                        let data_bytes = Bytes::from(raw_data);
                        let data: &[u8] = &data_bytes;
                        // Parse: [8:frame_number u64 LE][tiled_payload...]
                        if data.len() < 8 + 1 {
                            warn!("Agent WS: frame too short ({} bytes)", data.len());
                            continue;
                        }
                        let _frame_number = u64::from_le_bytes([
                            data[0], data[1], data[2], data[3],
                            data[4], data[5], data[6], data[7],
                        ]);
                        let payload_start = 8;
                        let frame_type_byte = data[payload_start];

                        let (frame_type, width, height, payload) = if frame_type_byte == 0x01 {
                            // Tiled: [1:type][2:w][2:h][rest...]
                            if data.len() < payload_start + 5 {
                                continue;
                            }
                            let off = payload_start + 1;
                            let w = u16::from_le_bytes([data[off], data[off + 1]]);
                            let h = u16::from_le_bytes([data[off + 2], data[off + 3]]);
                            let payload = data_bytes.slice(off + 4..);
                            (0x01u8, w, h, payload)
                        } else {
                            // Legacy: [2:w][2:h][4:jpeg_len][jpeg]
                            if data.len() < payload_start + 8 {
                                continue;
                            }
                            let off = payload_start;
                            let w = u16::from_le_bytes([data[off], data[off + 1]]);
                            let h = u16::from_le_bytes([data[off + 2], data[off + 3]]);
                            let jpeg_len = u32::from_le_bytes([
                                data[off + 4], data[off + 5], data[off + 6], data[off + 7],
                            ]) as usize;
                            let pstart = off + 8;
                            if data.len() < pstart + jpeg_len {
                                continue;
                            }
                            let payload = data_bytes.slice(pstart..pstart + jpeg_len);
                            (0x00u8, w, h, payload)
                        };

                        let timestamp_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;

                        let frame = VncFrame {
                            width, height, timestamp_ms, frame_type, payload,
                        };
                        state.vnc_sessions.relay_frame(&token, frame);
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        info!(token = %&token[..8], "Agent VNC WebSocket disconnected");
                        break;
                    }
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {} // ignore text/pong
                    Some(Err(e)) => {
                        warn!(token = %&token[..8], "Agent VNC WebSocket error: {}", e);
                        break;
                    }
                }
            }

            // Input notify — drain and send to agent
            _ = input_notify.notified() => {
                let events = state.vnc_sessions.drain_input(&token);
                if !events.is_empty() {
                    let data = serialize_input_events(&events);
                    if socket.send(Message::Binary(data.into())).await.is_err() {
                        break;
                    }
                }
            }

            // Periodic fallback drain (safety net)
            _ = drain_interval.tick() => {
                let events = state.vnc_sessions.drain_input(&token);
                if !events.is_empty() {
                    let data = serialize_input_events(&events);
                    if socket.send(Message::Binary(data.into())).await.is_err() {
                        break;
                    }
                }
            }
        }

        // Check session still active
        if let Some(session) = state.vnc_sessions.get_by_token(&token) {
            if !session.active.load(std::sync::atomic::Ordering::Relaxed) {
                info!(token = %&token[..8], "Agent VNC WS: session deactivated, closing");
                break;
            }
        } else {
            break;
        }
    }

    state.vnc_sessions.clear_input_notify(&token);
    let _ = socket.close().await;
}

// ============================================================================
// GET /api/mic/:agent_id/ws — WebSocket for microphone audio stream
// ============================================================================

pub async fn mic_ws_handler(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    ws.max_message_size(256 * 1024)
        .on_upgrade(move |mut socket| async move {
            // Post-connection auth: wait for {"type":"auth","token":"JWT"}
            let claims = match ws_auth(&mut socket, &state).await {
                Some(c) => c,
                None => { let _ = socket.close().await; return; }
            };
            // Check agent access
            if let Err(_) = crate::api::routes::check_agent_access(&state, &agent_id, &claims) {
                let _ = socket.close().await;
                return;
            }
            handle_mic_ws(socket, agent_id, state).await;
        })
        .into_response()
}

async fn handle_mic_ws(mut socket: WebSocket, agent_id: String, state: Arc<AppState>) {
    info!(agent_id = %agent_id, "Mic WebSocket client connected");

    let session = match state
        .vnc_sessions
        .get_by_agent(&agent_id, SessionMode::Microphone)
    {
        Some(s) => s,
        None => {
            warn!(agent_id = %agent_id, "Mic WebSocket: no active session");
            let _ = socket.close().await;
            return;
        }
    };

    let mut audio_rx = session.audio_sender.subscribe();

    let idle_duration = std::time::Duration::from_secs(300);
    let idle_timeout = tokio::time::sleep(idle_duration);
    tokio::pin!(idle_timeout);

    loop {
        tokio::select! {
            chunk = audio_rx.recv() => {
                match chunk {
                    Ok(c) => {
                        // Binary: [2:sr][1:bps][1:ch][8:ts][pcm]
                        let mut buf = Vec::with_capacity(12 + c.pcm_data.len());
                        buf.extend_from_slice(&c.sample_rate.to_le_bytes());
                        buf.push(c.bits_per_sample);
                        buf.push(c.channels);
                        buf.extend_from_slice(&c.timestamp_ms.to_le_bytes());
                        buf.extend_from_slice(&c.pcm_data);

                        if socket.send(Message::Binary(buf.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        warn!(agent_id = %agent_id, "Mic WebSocket lagged, missed {} chunks", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        break;
                    }
                }
            }

            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Ping(data))) => {
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                        if socket.send(Message::Pong(data)).await.is_err() { break; }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {
                        idle_timeout.as_mut().reset(tokio::time::Instant::now() + idle_duration);
                    }
                    Some(Err(_)) => break,
                }
            }

            _ = &mut idle_timeout => {
                let _ = socket.close().await;
                break;
            }
        }
    }
}
