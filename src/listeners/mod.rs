pub mod https;

use std::sync::Arc;
use crate::state::AppState;

/// Start the HTTPS listener for agent communications on the configured address.
pub async fn start_https_listener(state: Arc<AppState>) -> anyhow::Result<()> {
    https::start(state).await
}
