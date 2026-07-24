use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use hyper_util::rt::TokioIo;
use rustls::{Certificate, PrivateKey};
use serde::{Deserialize, Serialize};
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use tracing::{error, info, warn};

use crate::config::ServerConfig;
use crate::crypto;
use crate::db::queries;
use crate::events::Event;
use crate::protocol::{
    message_type, CheckIn, Envelope, Task, TaskResponse, TaskResult,
};
use crate::state::AppState;
use crate::wire;

/// Simple rate limiter for agent-facing endpoints (key exchange).
/// Tracks (count, window_start) globally. Allows MAX_EXCHANGES per WINDOW_SECS.
static EXCHANGE_RATE: std::sync::OnceLock<tokio::sync::Mutex<(u32, std::time::Instant)>> =
    std::sync::OnceLock::new();
const MAX_EXCHANGES_PER_WINDOW: u32 = 2000;
const EXCHANGE_WINDOW_SECS: u64 = 60;

/// Validate that an agent_id looks like a UUID (prevents arbitrary strings as IDs).
fn is_valid_agent_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok()
}

/// Build the Axum router for agent-facing HTTPS endpoints.
fn agent_router(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/api/exchange", post(handle_key_exchange))
        .route("/api/beacon", post(handle_beacon))
        .route("/api/vnc/frame", post(crate::api::vnc::handle_vnc_frame))
        .route("/api/vnc/ws", get(crate::api::vnc::handle_agent_vnc_ws))
        .route("/api/mic/frame", post(crate::api::vnc::handle_mic_frame))
        .route("/api/socks5/ws", get(crate::api::socks5::agent_socks5_ws));

    // Only register debug routes on the agent listener when ZERIN_DEBUG is set
    if std::env::var("ZERIN_DEBUG").map(|v| v == "1").unwrap_or(false) {
        router = router
            .route("/api/debug/checkin", post(handle_debug_checkin))
            .route("/api/debug/beacon", post(handle_debug_beacon));
        warn!("Debug routes enabled on agent TLS listener — do NOT use in production!");
    }

    router
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024)) // 10 MiB (reduced from 50)
        .with_state(state)
}

/// Generate a self-signed TLS certificate if the cert/key files don't exist.
fn generate_self_signed_cert(config: &ServerConfig) -> anyhow::Result<()> {
    if config.tls_cert_path.exists() && config.tls_key_path.exists() {
        info!(
            cert = %config.tls_cert_path.display(),
            key = %config.tls_key_path.display(),
            "TLS cert/key files found"
        );
        return Ok(());
    }

    info!("Generating self-signed TLS certificate");

    let subject_alt_names = vec![
        config.listener_host.clone(),
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ];

    let cert = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|e| anyhow::anyhow!("Failed to generate self-signed cert: {}", e))?;

    std::fs::write(&config.tls_cert_path, cert.serialize_pem()
        .map_err(|e| anyhow::anyhow!("Failed to serialize cert: {}", e))?)?;
    std::fs::write(&config.tls_key_path, cert.serialize_private_key_pem())?;

    info!(
        cert = %config.tls_cert_path.display(),
        key = %config.tls_key_path.display(),
        "Self-signed TLS certificate generated"
    );

    Ok(())
}

/// Load TLS certificate and key from PEM files into a rustls ServerConfig.
fn load_rustls_config(config: &ServerConfig) -> anyhow::Result<rustls::ServerConfig> {
    let cert_pem = std::fs::read(&config.tls_cert_path)?;
    let key_pem = std::fs::read(&config.tls_key_path)?;

    let certs: Vec<Certificate> = rustls_pemfile::certs(&mut BufReader::new(&cert_pem[..]))?
        .into_iter()
        .map(Certificate)
        .collect();

    let keys = rustls_pemfile::pkcs8_private_keys(&mut BufReader::new(&key_pem[..]))?;
    let key = PrivateKey(
        keys.into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("No PKCS8 private key found in PEM file"))?,
    );

    let tls_config = rustls::ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    Ok(tls_config)
}

/// Start the HTTPS listener on the configured address with TLS.
pub async fn start(state: Arc<AppState>) -> anyhow::Result<()> {
    let bind_addr = state.config.listener_bind.clone();
    let app = agent_router(state.clone());

    info!(bind = %bind_addr, "Starting agent listener (TLS)");

    // Auto-generate self-signed cert if missing
    generate_self_signed_cert(&state.config)?;

    // Load TLS config
    let tls_config = load_rustls_config(&state.config)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    // Record listener in DB (skip if already exists from a previous run)
    let existing = match queries::get_listeners(&state.db).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to query existing listeners, assuming none");
            Vec::new()
        }
    };
    if !existing.iter().any(|l| l.name == "default-https") {
        let listener_record = queries::ListenerRecord {
            listener_id: uuid::Uuid::new_v4().to_string(),
            name: "default-https".to_string(),
            protocol: "https".to_string(),
            bind_address: bind_addr.clone(),
            bind_port: bind_addr
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse().ok())
                .unwrap_or(8443),
            active: true,
            tls_cert_path: state.config.tls_cert_path.display().to_string(),
            tls_key_path: state.config.tls_key_path.display().to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
        };
        if let Err(e) = queries::insert_listener(&state.db, &listener_record).await {
            warn!("Could not record default listener in DB: {}", e);
        }
    }

    state.event_bus.emit(Event::new(
        "listener_start",
        "",
        "",
        &format!("Agent TLS listener started on {}", bind_addr),
        "info",
    ));

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    info!("Agent TLS listener bound to {}", bind_addr);

    loop {
        let (stream, addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    warn!("TLS handshake failed from {}: {}", addr, e);
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);

            let service = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                // Inject ConnectInfo so handlers can extract the client address
                req.extensions_mut().insert(ConnectInfo(addr));
                let mut svc = app.clone();
                async move { svc.call(req).await }
            });

            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .with_upgrades()
                .await
            {
                if !e.to_string().contains("connection closed") {
                    warn!("Error serving TLS connection from {}: {}", addr, e);
                }
            }
        });
    }
}

// ============================================================================
// POST /api/exchange — X25519 key exchange (C wire format)
// ============================================================================

async fn handle_key_exchange(
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> impl IntoResponse {
    let external_ip = addr.ip().to_string();
    // Parse the C wire format: [32:hash][32:ephemeral][12:nonce][4:len][encrypted]
    let exchange = match wire::parse_key_exchange(&body) {
        Ok(ke) => ke,
        Err(e) => {
            warn!("Invalid key exchange payload: {}", e);
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    info!(
        pubkey_hash_len = exchange.agent_pubkey_hash.len(),
        ephem_len = exchange.ephemeral_pubkey.len(),
        "Received key exchange request"
    );

    // Perform the ECDH exchange and decrypt the embedded checkin.
    let result = match crypto::perform_key_exchange(&state.server_keypair, &exchange) {
        Ok(r) => r,
        Err(e) => {
            error!("Key exchange failed: {}", e);
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let agent_id = result.checkin.agent_id.clone();

    // Validate agent_id format to prevent arbitrary ID injection / session hijacking
    if !is_valid_agent_id(&agent_id) {
        warn!(agent_id = %agent_id, "Key exchange rejected: invalid agent_id format");
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Rate limit key exchanges to prevent DoS
    {
        let limiter = EXCHANGE_RATE.get_or_init(|| {
            tokio::sync::Mutex::new((0, std::time::Instant::now()))
        });
        let mut state_guard = limiter.lock().await;
        let elapsed = state_guard.1.elapsed().as_secs();
        if elapsed >= EXCHANGE_WINDOW_SECS {
            state_guard.0 = 0;
            state_guard.1 = std::time::Instant::now();
        }
        if state_guard.0 >= MAX_EXCHANGES_PER_WINDOW {
            warn!("Key exchange rate limit exceeded");
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        state_guard.0 += 1;
    }

    // Resolve agent owner from payload pubkey hash.
    let owner = queries::lookup_payload_owner_by_pubkey_hash(&state.db, &exchange.agent_pubkey_hash)
        .await
        .unwrap_or_default();

    if owner.is_empty() {
        warn!(agent_id = %agent_id, "No payload matched agent pubkey hash — agent will be admin-only");
    } else {
        info!(agent_id = %agent_id, owner = %owner, "Agent matched to operator payload");
    }

    // Persist agent in DB.
    if let Err(e) = queries::upsert_agent(&state.db, &result.checkin, "default-https", &external_ip, &owner).await {
        error!("Failed to upsert agent in DB: {}", e);
    }

    // Persist session key in DB.
    if let Err(e) = queries::store_session_key(&state.db, &agent_id, &result.session_key).await {
        error!("Failed to store session key: {}", e);
    }

    // Register agent in the in-memory registry.
    state.agents.register_agent(
        agent_id.clone(),
        result.checkin.clone(),
        result.session_key,
        "default-https".to_string(),
        external_ip,
        owner,
    );

    // Emit event.
    state.event_bus.emit(Event::new(
        "agent_checkin",
        &agent_id,
        "",
        &format!(
            "New agent checked in: {} ({}@{}, {})",
            agent_id,
            result.checkin.username,
            result.checkin.hostname,
            result.checkin.os_version,
        ),
        "info",
    ));

    info!(
        agent_id = %agent_id,
        hostname = %result.checkin.hostname,
        "Agent registered via key exchange"
    );

    // Return 200 OK — the agent doesn't parse the response body, just checks HTTP status.
    StatusCode::OK.into_response()
}

// ============================================================================
// POST /api/beacon — Encrypted agent beacon (C wire format)
// ============================================================================

async fn handle_beacon(
    State(state): State<Arc<AppState>>,
    body: Bytes,
) -> impl IntoResponse {
    // Parse the C wire format: [str:agent_id][12:nonce][4:len][ciphertext]
    let beacon = match wire::parse_beacon(&body) {
        Ok(b) => b,
        Err(e) => {
            warn!("Invalid beacon payload: {}", e);
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    let agent_id = &beacon.agent_id;

    // Look up session key.
    let session_key = match state.agents.get_session_key(agent_id) {
        Some(k) => k,
        None => {
            warn!(agent_id = %agent_id, "Beacon from unknown agent (no session key)");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    // Check if agent is banned — silently reject.
    if state.agents.is_banned(agent_id) {
        warn!(agent_id = %agent_id, "Beacon from banned agent, rejecting");
        return StatusCode::FORBIDDEN.into_response();
    }

    // Decrypt the ciphertext.
    let plaintext = match crypto::decrypt(&session_key, &beacon.nonce, &beacon.ciphertext) {
        Ok(pt) => pt,
        Err(e) => {
            warn!(agent_id = %agent_id, "Beacon decryption failed: {}", e);
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    // Deserialize the inner Envelope (C wire format).
    let envelope = match wire::parse_envelope(&plaintext) {
        Ok(env) => env,
        Err(e) => {
            warn!(agent_id = %agent_id, "Failed to deserialize envelope: {}", e);
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    // Touch the agent (update last_seen in memory; DB flush is batched).
    state.agents.touch_agent(agent_id);

    // Route based on message type.
    match envelope.message_type {
        message_type::MSG_TASK_REQUEST => {
            handle_task_request(&state, agent_id, &session_key).await
        }
        message_type::MSG_TASK_RESULT => {
            handle_task_results(&state, agent_id, &envelope.payload).await
        }
        message_type::MSG_HEARTBEAT => {
            handle_heartbeat(&state, agent_id, &session_key).await
        }
        message_type::MSG_EXIT => {
            info!(agent_id = %agent_id, "Agent sent exit message");
            state.event_bus.emit(Event::new(
                "agent_dead",
                agent_id,
                "",
                &format!("Agent {} exited", agent_id),
                "warning",
            ));
            state.agents.set_agent_status(agent_id, crate::agents::AgentStatus::Dead);
            if let Err(e) = queries::update_agent_status(&state.db, agent_id, "dead").await {
                error!("Failed to update agent status in DB: {}", e);
            }
            StatusCode::OK.into_response()
        }
        other => {
            warn!(agent_id = %agent_id, msg_type = other, "Unknown message type");
            StatusCode::BAD_REQUEST.into_response()
        }
    }
}

/// Build an encrypted beacon response in C wire format.
fn build_encrypted_response(
    session_key: &[u8; 32],
    agent_id: &str,
    message_type: u32,
    seq: u64,
    payload: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let envelope = Envelope {
        message_type,
        sequence_number: seq,
        agent_id: agent_id.to_string(),
        payload,
        timestamp: chrono::Utc::now().timestamp(),
    };
    let envelope_bytes = wire::serialize_envelope(&envelope);

    let (ciphertext, nonce) = crypto::encrypt(session_key, &envelope_bytes)
        .map_err(|e| format!("encrypt failed: {}", e))?;

    Ok(wire::serialize_beacon_response(&nonce, &ciphertext))
}

/// Handle MSG_TASK_REQUEST: drain the agent's task queue and return pending tasks.
async fn handle_task_request(
    state: &AppState,
    agent_id: &str,
    session_key: &[u8; 32],
) -> axum::response::Response {
    let pending = state.agents.drain_tasks(agent_id);

    // Mark tasks as "sent" in DB.
    for task in &pending {
        if let Err(e) = queries::update_task_status(&state.db, &task.task_id, "sent").await {
            error!("Failed to update task status: {}", e);
        }
    }

    let task_response = TaskResponse { tasks: pending };
    let payload = wire::serialize_task_response(&task_response);

    let seq = state.agents.next_sequence(agent_id);
    match build_encrypted_response(session_key, agent_id, message_type::MSG_TASK_RESPONSE, seq, payload) {
        Ok(bytes) => (StatusCode::OK, bytes).into_response(),
        Err(e) => {
            error!("Failed to build task response: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Handle MSG_TASK_RESULT: store results and broadcast events.
async fn handle_task_results(
    state: &AppState,
    agent_id: &str,
    payload: &[u8],
) -> axum::response::Response {
    let batch = match wire::parse_task_result_batch(payload) {
        Ok(b) => b,
        Err(e) => {
            warn!(agent_id = %agent_id, "Failed to deserialize task results: {}", e);
            return StatusCode::BAD_REQUEST.into_response();
        }
    };

    info!(
        agent_id = %agent_id,
        count = batch.results.len(),
        "Received task results"
    );

    // Store each result in DB and emit events.
    for result in &batch.results {
        info!(
            task_id = %result.task_id,
            data_len = result.data.len(),
            output_len = result.output.len(),
            "Storing task result (data={} bytes)",
            result.data.len()
        );
        if let Err(e) = queries::insert_task_result(&state.db, agent_id, result).await {
            error!("Failed to store task result: {}", e);
        }
    }

    crate::tasks::process_results(&state.event_bus, agent_id, batch.results);

    StatusCode::OK.into_response()
}

/// Handle MSG_HEARTBEAT: respond with a heartbeat ACK.
async fn handle_heartbeat(
    state: &AppState,
    agent_id: &str,
    session_key: &[u8; 32],
) -> axum::response::Response {
    let pending_count = state
        .agents
        .agents
        .get(agent_id)
        .map(|e| e.task_queue.len() as u32)
        .unwrap_or(0);

    let payload = wire::serialize_heartbeat_ack(chrono::Utc::now().timestamp(), pending_count);
    let seq = state.agents.next_sequence(agent_id);

    match build_encrypted_response(session_key, agent_id, message_type::MSG_HEARTBEAT_ACK, seq, payload) {
        Ok(bytes) => (StatusCode::OK, bytes).into_response(),
        Err(e) => {
            error!("Failed to build heartbeat response: {}", e);
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// ============================================================================
// DEBUG ROUTES — plaintext JSON, no crypto
// ============================================================================

/// POST /api/debug/checkin — register an agent via JSON (no encryption).
pub async fn handle_debug_checkin(
    State(state): State<Arc<AppState>>,
    Json(checkin): Json<CheckIn>,
) -> impl IntoResponse {
    let agent_id = checkin.agent_id.clone();

    // Validate agent_id format to prevent arbitrary ID injection.
    if !is_valid_agent_id(&agent_id) {
        warn!(agent_id = %agent_id, "Debug checkin rejected: invalid agent_id format");
        return StatusCode::BAD_REQUEST.into_response();
    }
    // Generate a random session key per debug agent instead of using a
    // hardcoded constant — prevents one compromised debug agent from
    // decrypting another's traffic.
    let mut debug_key = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut debug_key);
    warn!("Debug mode: using random session key for agent {}", agent_id);

    // Use the default operator as owner so debug agents are visible to operators.
    let owner = "zerin".to_string();
    if let Err(e) = queries::upsert_agent(&state.db, &checkin, "debug", "127.0.0.1", &owner).await {
        error!("Failed to upsert debug agent: {}", e);
    }
    if let Err(e) = queries::store_session_key(&state.db, &agent_id, &debug_key).await {
        error!("Failed to store debug session key: {}", e);
    }

    state.agents.register_agent(
        agent_id.clone(),
        checkin.clone(),
        debug_key,
        "debug".to_string(),
        "127.0.0.1".to_string(),
        owner,
    );

    state.event_bus.emit(Event::new(
        "agent_checkin",
        &agent_id,
        "",
        &format!(
            "Agent checked in: {} ({}@{}, {})",
            agent_id, checkin.username, checkin.hostname, checkin.os_version,
        ),
        "info",
    ));

    info!(
        agent_id = %agent_id,
        hostname = %checkin.hostname,
        username = %checkin.username,
        "Debug agent registered"
    );

    StatusCode::OK.into_response()
}

#[derive(Deserialize)]
pub struct DebugBeaconRequest {
    agent_id: String,
    #[serde(default)]
    results: Vec<TaskResult>,
}

#[derive(Serialize)]
pub struct DebugBeaconResponse {
    tasks: Vec<Task>,
}

/// POST /api/debug/beacon — plaintext JSON beacon (no encryption).
pub async fn handle_debug_beacon(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DebugBeaconRequest>,
) -> impl IntoResponse {
    let agent_id = &req.agent_id;

    // Check if agent exists before processing
    if state.agents.get_agent_info(agent_id).is_none() {
        return (StatusCode::NOT_FOUND, "Agent not registered").into_response();
    }

    // Touch agent (DB flush is batched in background)
    state.agents.touch_agent(agent_id);

    // Process any results
    if !req.results.is_empty() {
        info!(agent_id = %agent_id, count = req.results.len(), "Debug: received task results");
        for result in &req.results {
            tracing::debug!(
                agent_id = %agent_id,
                task_id = %result.task_id,
                data_len = result.data.len(),
                success = result.success,
                "Debug: task result data={} bytes",
                result.data.len(),
            );
            if let Err(e) = queries::insert_task_result(&state.db, agent_id, result).await {
                error!("Failed to store task result: {}", e);
            }
        }
        crate::tasks::process_results(&state.event_bus, agent_id, req.results);
    }

    // Drain pending tasks
    let pending = state.agents.drain_tasks(agent_id);
    for task in &pending {
        if let Err(e) = queries::update_task_status(&state.db, &task.task_id, "sent").await {
            error!("Failed to update task status: {}", e);
        }
    }

    if !pending.is_empty() {
        info!(agent_id = %agent_id, count = pending.len(), "Debug: sending tasks");
    }

    Json(DebugBeaconResponse { tasks: pending }).into_response()
}
