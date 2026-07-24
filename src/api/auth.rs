use axum::{
    extract::Request,
    http::{header, StatusCode},
    middleware::Next,
    response::Response,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashSet;
use std::sync::RwLock;

type HmacSha256 = Hmac<Sha256>;

// ── Token Revocation Blocklist ──────────────────────────────────────

/// In-memory set of revoked JWT tokens. Tokens naturally expire via their
/// `exp` claim, so this only needs to persist for the server's lifetime.
///
/// NOTE: For full persistence across server restarts, revoked tokens should
/// be stored in the database. Currently, a server restart clears the
/// revocation list — but expired tokens are rejected by `validate_token()`
/// regardless, so only tokens that haven't yet reached their `exp` could
/// be reused after a restart within the remaining validity window.
static REVOKED_TOKENS: std::sync::OnceLock<RwLock<HashSet<String>>> = std::sync::OnceLock::new();

/// Counter for periodic cleanup of expired tokens from the revocation set.
static REVOKE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn get_revoked_tokens() -> &'static RwLock<HashSet<String>> {
    REVOKED_TOKENS.get_or_init(|| RwLock::new(HashSet::new()))
}

/// Check if a token has been revoked (e.g. via logout).
pub fn is_token_revoked(token: &str) -> bool {
    get_revoked_tokens()
        .read()
        .map(|set| set.contains(token))
        .unwrap_or(false)
}

/// Remove expired tokens from the revocation set to prevent unbounded growth.
/// Tokens whose `exp` claim has passed are no longer valid anyway (rejected by
/// `validate_token`), so keeping them in the set is unnecessary.
fn cleanup_expired_tokens() {
    let now = chrono::Utc::now().timestamp();
    if let Ok(mut set) = get_revoked_tokens().write() {
        set.retain(|token| {
            // Try to decode the payload (middle part) to read the exp claim.
            // If we can't decode it, keep it in the set (fail-safe).
            let parts: Vec<&str> = token.splitn(3, '.').collect();
            if parts.len() != 3 {
                return true; // malformed — keep it revoked
            }
            match URL_SAFE_NO_PAD.decode(parts[1]) {
                Ok(bytes) => {
                    match serde_json::from_slice::<Claims>(&bytes) {
                        Ok(claims) => claims.exp > now, // keep only non-expired
                        Err(_) => true,                 // can't parse — keep it
                    }
                }
                Err(_) => true, // can't decode — keep it
            }
        });
    }
}

/// Revoke a token (add to blocklist). Called on logout.
/// Periodically cleans up expired tokens (every 100 revocations) to bound
/// memory growth.
pub fn revoke_token(token: &str) {
    if let Ok(mut set) = get_revoked_tokens().write() {
        set.insert(token.to_string());
    }

    // Every 100th revocation, clean up expired tokens.
    let count = REVOKE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if count % 100 == 0 {
        cleanup_expired_tokens();
    }
}

/// JWT claims for operator authentication.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    /// Operator username.
    pub sub: String,
    /// Expiration time (Unix timestamp).
    pub exp: i64,
    /// Issued at (Unix timestamp).
    pub iat: i64,
    /// Operator role (e.g. "admin", "operator").
    #[serde(default = "default_role")]
    pub role: String,
}

fn default_role() -> String {
    "operator".to_string()
}

fn b64_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD.decode(s).map_err(|e| e.to_string())
}

/// Create a signed JWT (HS256) for an authenticated operator.
pub fn create_token(
    username: &str,
    secret: &str,
    lifetime_secs: i64,
    role: &str,
) -> Result<String, String> {
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        sub: username.to_string(),
        exp: now + lifetime_secs,
        iat: now,
        role: role.to_string(),
    };

    let header = b64_encode(b"{\"alg\":\"HS256\",\"typ\":\"JWT\"}");
    let payload = b64_encode(
        &serde_json::to_vec(&claims).map_err(|e| e.to_string())?,
    );
    let signing_input = format!("{}.{}", header, payload);

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| e.to_string())?;
    mac.update(signing_input.as_bytes());
    let signature = b64_encode(&mac.finalize().into_bytes());

    Ok(format!("{}.{}", signing_input, signature))
}

/// Validate a JWT (HS256) and return the claims.
pub fn validate_token(
    token: &str,
    secret: &str,
) -> Result<Claims, String> {
    let parts: Vec<&str> = token.splitn(3, '.').collect();
    if parts.len() != 3 {
        return Err("invalid token format".into());
    }

    // Verify signature
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|e| e.to_string())?;
    mac.update(signing_input.as_bytes());
    let sig_bytes = b64_decode(parts[2])?;
    mac.verify_slice(&sig_bytes).map_err(|_| "invalid signature".to_string())?;

    // Decode claims
    let claims_bytes = b64_decode(parts[1])?;
    let claims: Claims =
        serde_json::from_slice(&claims_bytes).map_err(|e| e.to_string())?;

    // Check expiration
    let now = chrono::Utc::now().timestamp();
    if claims.exp < now {
        return Err("token expired".into());
    }

    Ok(claims)
}

/// Axum middleware that checks for a valid Bearer token in the Authorization header.
pub async fn auth_middleware(
    mut request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    // Extract the JWT secret from the app state extension.
    let jwt_secret = request
        .extensions()
        .get::<JwtSecret>()
        .map(|s| s.0.clone())
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    // Extract Bearer token from Authorization header.
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.to_string())
        .ok_or(StatusCode::UNAUTHORIZED)?;

    // Validate JWT algorithm header (#13: prevent algorithm confusion)
    let header_b64 = token.split('.').next().unwrap_or("");
    if let Ok(header_bytes) = URL_SAFE_NO_PAD.decode(header_b64) {
        if let Ok(header_str) = std::str::from_utf8(&header_bytes) {
            if !header_str.contains("\"HS256\"") {
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
    }

    let claims = validate_token(&token, &jwt_secret).map_err(|_| StatusCode::UNAUTHORIZED)?;

    // Check JWT against revocation list
    if is_token_revoked(&token) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // License expiry check: fail closed if DbPool is missing (#11)
    // Admins (bootstrap operator) skip license check — they have no key.
    if claims.role != "admin" {
        let db_pool = request.extensions().get::<DbPool>().cloned()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = chrono::Utc::now().timestamp();
        match crate::db::queries::get_operator_license_expiry(&db_pool.0, &claims.sub).await {
            Ok(Some(expires_at)) if expires_at > now => { /* valid */ }
            Ok(Some(_)) => return Err(StatusCode::UNAUTHORIZED), // expired
            Ok(None) => return Err(StatusCode::UNAUTHORIZED),    // no license
            Err(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    request.extensions_mut().insert(claims);

    Ok(next.run(request).await)
}

/// Wrapper to inject JWT secret into request extensions.
#[derive(Clone)]
pub struct JwtSecret(pub String);

/// Wrapper to inject DB pool into request extensions for license checks.
#[derive(Clone)]
pub struct DbPool(pub sqlx::PgPool);

/// Middleware that checks the operator has the "admin" role.
/// Must be layered after auth_middleware so that Claims are in extensions.
pub async fn admin_middleware(
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let claims = request
        .extensions()
        .get::<Claims>()
        .ok_or(StatusCode::UNAUTHORIZED)?;

    if claims.role != "admin" {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok(next.run(request).await)
}
