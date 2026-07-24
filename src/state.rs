use sqlx::PgPool;
use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::agents::AgentRegistry;
use crate::config::ServerConfig;
use crate::crypto::ServerKeyPair;
use crate::events::EventBus;
use crate::socks5::Socks5Manager;
use crate::vnc::VncSessionManager;

/// Shared application state accessible from all handlers.
#[derive(Clone)]
pub struct AppState {
    pub config: ServerConfig,
    pub db: PgPool,
    pub server_keypair: Arc<ServerKeyPair>,
    pub agents: AgentRegistry,
    pub event_bus: EventBus,
    pub vnc_sessions: VncSessionManager,
    pub socks5_sessions: Socks5Manager,
    /// Limits concurrent payload builds to 1 so GCC processes don't compete for CPU.
    pub build_semaphore: Arc<Semaphore>,
}

impl AppState {
    pub fn new(
        config: ServerConfig,
        db: PgPool,
        server_keypair: ServerKeyPair,
    ) -> Self {
        Self {
            config,
            db,
            server_keypair: Arc::new(server_keypair),
            agents: AgentRegistry::new(),
            event_bus: EventBus::new(65_536, 50_000),
            vnc_sessions: VncSessionManager::new(),
            socks5_sessions: Socks5Manager::new(),
            build_semaphore: Arc::new(Semaphore::new(1)),
        }
    }
}
