use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        FromRequest, Path, Query, State,
    },
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, info, warn};

use crate::api::auth;
use crate::protocol::Task;
use crate::socks5::*;
use crate::state::AppState;

// ── DTOs ─────────────────────────────────────────────────────────────

#[derive(Serialize)]
struct Socks5StartResponse {
    token: String,
    port: u16,
    bind: String,
}

#[derive(Serialize)]
struct Socks5StatusResponse {
    active: bool,
    port: u16,
    channels: usize,
    bytes_in: u64,
    bytes_out: u64,
}

#[derive(Deserialize)]
pub struct AgentWsQuery {
    token: String,
}

// ── Helpers ──────────────────────────────────────────────────────────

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

fn callback_url(state: &AppState) -> String {
    let port = state
        .config
        .listener_bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(8443);
    format!("https://{}:{}", state.config.listener_host, port)
}

fn random_port() -> u16 {
    10000 + (rand::random::<u16>() % 50000)
}

// ============================================================================
// POST /api/agents/:id/socks5/start
// ============================================================================

pub async fn start_socks5(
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

    // Stop existing session if any
    if state.socks5_sessions.get_by_agent(&agent_id).is_some() {
        state.socks5_sessions.stop_session(&agent_id).await;
    }

    // Bind a TCP port for the SOCKS5 listener
    let mut listen_port = random_port();
    let listener = {
        let mut attempts = 0;
        loop {
            match TcpListener::bind(format!("127.0.0.1:{}", listen_port)).await {
                Ok(l) => break l,
                Err(_) if attempts < 10 => {
                    listen_port = random_port();
                    attempts += 1;
                }
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({"error": format!("failed to bind port: {}", e)})),
                    )
                        .into_response();
                }
            }
        }
    };

    // Create session (agent_rx is stored inside for the WS handler to take)
    let (token, session) = match state.socks5_sessions.create_session(&agent_id, listen_port) {
        Some(v) => v,
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "too many active SOCKS5 sessions"})),
            )
                .into_response();
        }
    };

    // Spawn the TCP listener task
    let session_clone = session.clone();
    let handle = tokio::spawn(socks5_tcp_accept_loop(listener, session_clone));
    *session.listener_handle.lock().await = Some(handle);

    // Spawn keepalive task
    let session_ka = session.clone();
    let ka_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            interval.tick().await;
            if !session_ka.active.load(Ordering::Relaxed) {
                break;
            }
            let _ = session_ka.agent_tx.send(build_ping()).await;
        }
    });
    *session.keepalive_handle.lock().await = Some(ka_handle);

    // Queue socks5_start task to agent
    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "socks5_start".to_string(),
        args: vec![token.clone(), callback_url(&state)],
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    info!(agent_id = %agent_id, port = listen_port, "SOCKS5 session started");

    Json(Socks5StartResponse {
        token,
        port: listen_port,
        bind: "127.0.0.1".to_string(),
    })
    .into_response()
}

// ============================================================================
// POST /api/agents/:id/socks5/stop
// ============================================================================

pub async fn stop_socks5(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    if let Err(r) = check_auth_and_access(&state, &agent_id, &req) {
        return r;
    }

    state.socks5_sessions.stop_session(&agent_id).await;

    let task = Task {
        task_id: uuid::Uuid::new_v4().to_string(),
        command: "socks5_stop".to_string(),
        args: Vec::new(),
        data: Vec::new(),
        timeout: 0,
    };
    state.agents.queue_task(&agent_id, task);

    info!(agent_id = %agent_id, "SOCKS5 session stopped");
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// GET /api/agents/:id/socks5/status
// ============================================================================

pub async fn socks5_status(
    State(state): State<Arc<AppState>>,
    Path(agent_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    if let Err(r) = check_auth_and_access(&state, &agent_id, &req) {
        return r;
    }

    let resp = match state.socks5_sessions.get_by_agent(&agent_id) {
        Some(session) if session.active.load(Ordering::Relaxed) => Socks5StatusResponse {
            active: true,
            port: session.listen_port,
            channels: session.channels.len(),
            bytes_in: session.bytes_in.load(Ordering::Relaxed),
            bytes_out: session.bytes_out.load(Ordering::Relaxed),
        },
        _ => Socks5StatusResponse {
            active: false,
            port: 0,
            channels: 0,
            bytes_in: 0,
            bytes_out: 0,
        },
    };

    Json(resp).into_response()
}

// ============================================================================
// GET /api/socks5/ws — Agent-side WebSocket for SOCKS5 tunnel
// ============================================================================

pub async fn agent_socks5_ws(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AgentWsQuery>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let session = match state.socks5_sessions.get_by_token(&query.token) {
        Some(s) => s,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };

    if !session.active.load(Ordering::Relaxed) {
        return StatusCode::GONE.into_response();
    }

    let ws: WebSocketUpgrade =
        match axum::extract::ws::WebSocketUpgrade::from_request(req, &state).await {
            Ok(ws) => ws,
            Err(e) => {
                warn!("SOCKS5 agent WS upgrade failed: {}", e);
                return StatusCode::BAD_REQUEST.into_response();
            }
        };

    let token = query.token.clone();
    ws.max_message_size(128 * 1024)
        .on_upgrade(move |socket| handle_agent_socks5_ws(socket, token, state))
        .into_response()
}

async fn handle_agent_socks5_ws(
    mut socket: WebSocket,
    token: String,
    state: Arc<AppState>,
) {
    info!(token = %&token[..8], "SOCKS5 agent WebSocket connected");

    let session = match state.socks5_sessions.get_by_token(&token) {
        Some(s) => s,
        None => return,
    };

    // Take the agent_rx from the session (one-time — only one WS handler per session)
    let mut agent_rx = match session.agent_rx.lock().await.take() {
        Some(rx) => rx,
        None => {
            warn!("SOCKS5 agent WS: agent_rx already taken");
            let _ = socket.close().await;
            return;
        }
    };

    loop {
        tokio::select! {
            // Forward messages from TCP accept loop → agent WebSocket
            msg = agent_rx.recv() => {
                match msg {
                    Some(data) => {
                        session.bytes_out.fetch_add(data.len() as u64, Ordering::Relaxed);
                        if socket.send(Message::Binary(data.to_vec().into())).await.is_err() {
                            warn!(token = %&token[..8], "SOCKS5 agent WS: send failed");
                            break;
                        }
                    }
                    None => {
                        info!(token = %&token[..8], "SOCKS5 agent WS: agent_tx closed");
                        break;
                    }
                }
            }

            // Receive messages from agent → route to appropriate channel
            ws_msg = socket.recv() => {
                match ws_msg {
                    Some(Ok(Message::Binary(data))) => {
                        let data: &[u8] = &data;
                        session.bytes_in.fetch_add(data.len() as u64, Ordering::Relaxed);
                        handle_agent_message(&session, data).await;
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        info!(token = %&token[..8], "SOCKS5 agent WS disconnected");
                        break;
                    }
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        warn!(token = %&token[..8], "SOCKS5 agent WS error: {}", e);
                        break;
                    }
                }
            }
        }

        if !session.active.load(Ordering::Relaxed) {
            info!(token = %&token[..8], "SOCKS5 session deactivated, closing WS");
            break;
        }
    }

    session.close_all_channels();
    let _ = socket.close().await;
}

/// Process a binary message from the agent.
async fn handle_agent_message(session: &Socks5Session, data: &[u8]) {
    let (msg_type, channel_id, payload) = match parse_message(data) {
        Some(v) => v,
        None => return,
    };

    match msg_type {
        MSG_OPEN_OK => {
            if let Some(mut ch) = session.channels.get_mut(&channel_id) {
                if let Some(tx) = ch.open_result_tx.take() {
                    let _ = tx.send(Ok(()));
                }
            }
        }
        MSG_OPEN_FAIL => {
            let reason = if payload.len() > 1 {
                let reason_len = payload[0] as usize;
                if payload.len() >= 1 + reason_len {
                    String::from_utf8_lossy(&payload[1..1 + reason_len]).to_string()
                } else {
                    "unknown".to_string()
                }
            } else {
                "unknown".to_string()
            };
            if let Some(mut ch) = session.channels.get_mut(&channel_id) {
                if let Some(tx) = ch.open_result_tx.take() {
                    let _ = tx.send(Err(reason));
                }
            }
            session.close_channel(channel_id);
        }
        MSG_DATA => {
            if payload.len() < 2 {
                return;
            }
            let data_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
            if payload.len() < 2 + data_len {
                return;
            }
            let chunk = Bytes::copy_from_slice(&payload[2..2 + data_len]);
            if let Some(ch) = session.channels.get(&channel_id) {
                if ch.client_tx.is_closed() {
                    drop(ch);
                    session.close_channel(channel_id);
                } else if ch.client_tx.try_send(chunk).is_err() {
                    warn!("SOCKS5 channel {} buffer full, closing", channel_id);
                    drop(ch);
                    session.close_channel(channel_id);
                }
            }
        }
        MSG_CLOSE => {
            session.close_channel(channel_id);
        }
        MSG_PONG => {}
        _ => {
            warn!("SOCKS5: unknown message type 0x{:02x}", msg_type);
        }
    }
}

// ============================================================================
// SOCKS5 TCP Accept Loop
// ============================================================================

async fn socks5_tcp_accept_loop(listener: TcpListener, session: Arc<Socks5Session>) {
    info!(port = session.listen_port, "SOCKS5 TCP listener started");

    loop {
        if !session.active.load(Ordering::Relaxed) {
            break;
        }

        let (stream, addr) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                if session.active.load(Ordering::Relaxed) {
                    error!("SOCKS5 accept error: {}", e);
                }
                break;
            }
        };

        info!(addr = %addr, "SOCKS5 client connected");

        let session = session.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_socks5_client(stream, &session).await {
                warn!(addr = %addr, "SOCKS5 client error: {}", e);
            }
        });
    }

    info!(port = session.listen_port, "SOCKS5 TCP listener stopped");
}

/// Handle a single SOCKS5 client: greeting → CONNECT → relay.
async fn handle_socks5_client(
    mut stream: tokio::net::TcpStream,
    session: &Socks5Session,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // ── SOCKS5 Greeting (with timeout to prevent Slowloris) ─────────
    let mut buf = [0u8; 258];
    let handshake = async {
        stream.read_exact(&mut buf[..2]).await
    };
    tokio::time::timeout(std::time::Duration::from_secs(15), handshake)
        .await
        .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> { "handshake timeout".into() })??;
    if buf[0] != 0x05 {
        return Err("not SOCKS5".into());
    }
    let num_methods = buf[1] as usize;
    if num_methods > 0 {
        stream.read_exact(&mut buf[..num_methods]).await?;
    }
    // No-auth reply
    stream.write_all(&[0x05, 0x00]).await?;

    // ── SOCKS5 CONNECT Request ───────────────────────────────────────
    stream.read_exact(&mut buf[..4]).await?;
    if buf[0] != 0x05 || buf[1] != 0x01 {
        stream.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Err("only CONNECT supported".into());
    }

    let addr_type = buf[3];
    let (host, port) = match addr_type {
        0x01 => {
            // IPv4
            stream.read_exact(&mut buf[..6]).await?;
            let ip = format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            (ip, port)
        }
        0x03 => {
            // Domain name
            stream.read_exact(&mut buf[..1]).await?;
            let domain_len = buf[0] as usize;
            stream.read_exact(&mut buf[..domain_len + 2]).await?;
            let domain = String::from_utf8_lossy(&buf[..domain_len]).to_string();
            let port = u16::from_be_bytes([buf[domain_len], buf[domain_len + 1]]);
            (domain, port)
        }
        0x04 => {
            // IPv6
            stream.read_exact(&mut buf[..18]).await?;
            let ip = format!(
                "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                u16::from_be_bytes([buf[0], buf[1]]),
                u16::from_be_bytes([buf[2], buf[3]]),
                u16::from_be_bytes([buf[4], buf[5]]),
                u16::from_be_bytes([buf[6], buf[7]]),
                u16::from_be_bytes([buf[8], buf[9]]),
                u16::from_be_bytes([buf[10], buf[11]]),
                u16::from_be_bytes([buf[12], buf[13]]),
                u16::from_be_bytes([buf[14], buf[15]]),
            );
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            (ip, port)
        }
        _ => {
            stream.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            return Err("unsupported address type".into());
        }
    };

    info!(host = %host, port = port, "SOCKS5 CONNECT request");

    // ── Allocate channel & send OPEN to agent ────────────────────────
    let channel_id = session.alloc_channel_id();
    let (client_tx, mut client_rx) = mpsc::channel::<Bytes>(4096);
    let (open_tx, open_rx) = oneshot::channel();

    session.channels.insert(channel_id, Socks5Channel {
        channel_id,
        client_tx,
        open_result_tx: Some(open_tx),
    });

    let open_msg = build_open(channel_id, &host, port);
    if session.agent_tx.send(open_msg).await.is_err() {
        session.close_channel(channel_id);
        stream.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        return Err("agent channel closed".into());
    }

    // Wait for OPEN_OK or OPEN_FAIL
    let open_result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        open_rx,
    )
    .await;

    match open_result {
        Ok(Ok(Ok(()))) => {
            // Success reply
            stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        }
        Ok(Ok(Err(reason))) => {
            warn!(channel_id, "SOCKS5 OPEN_FAIL: {}", reason);
            stream.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            session.close_channel(channel_id);
            return Ok(());
        }
        _ => {
            warn!(channel_id, "SOCKS5 OPEN timeout");
            stream.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            session.close_channel(channel_id);
            return Ok(());
        }
    }

    // ── Bidirectional relay ──────────────────────────────────────────
    let (mut reader, mut writer) = stream.into_split();
    let agent_tx = session.agent_tx.clone();
    let ch_id = channel_id;

    // TCP client → agent (chunk to u16 max for wire protocol)
    let read_task = tokio::spawn(async move {
        let mut buf = [0u8; 32768];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let mut offset = 0;
                    while offset < n {
                        let chunk = (n - offset).min(u16::MAX as usize);
                        let msg = build_data(ch_id, &buf[offset..offset + chunk]);
                        if agent_tx.send(msg).await.is_err() {
                            let _ = agent_tx.send(build_close(ch_id)).await;
                            return;
                        }
                        offset += chunk;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = agent_tx.send(build_close(ch_id)).await;
    });

    // Agent → TCP client
    let write_task = tokio::spawn(async move {
        while let Some(data) = client_rx.recv().await {
            if writer.write_all(&data).await.is_err() {
                break;
            }
        }
    });

    tokio::select! {
        _ = read_task => {}
        _ = write_task => {}
    }

    session.close_channel(channel_id);
    Ok(())
}
