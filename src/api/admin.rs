use axum::{
    extract::{FromRequest, Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::{error, info};

use crate::db::queries;
use crate::state::AppState;
use crate::api::auth;

// ============================================================================
// Request / Response DTOs
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct GenerateKeyRequest {
    pub duration: String,
    #[serde(default)]
    pub max_agents: i64,
    /// License tier: "rat" or "rat_crypter". Defaults to "rat".
    pub tier: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GenerateKeyResponse {
    pub key: String,
    pub key_id: String,
    pub expires_at: i64,
}

#[derive(Debug, Serialize)]
pub struct AdminOperator {
    pub id: i64,
    pub username: String,
    pub role: String,
    pub created_at: String,
    pub license_status: Option<String>,
    pub license_expires_at: Option<i64>,
    pub tier: String,
}

// ============================================================================
// POST /api/admin/keys — Generate a new license key
// ============================================================================

pub async fn generate_key(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let operator = req
        .extensions()
        .get::<auth::Claims>()
        .map(|c| c.sub.clone())
        .unwrap_or_else(|| "admin".to_string());

    let body: GenerateKeyRequest = match axum::Json::from_request(req, &state).await {
        Ok(axum::Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid request: {}", e) })),
            )
                .into_response();
        }
    };

    let duration_secs = match crate::license::parse_duration(&body.duration) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid duration: {}", e) })),
            )
                .into_response();
        }
    };

    let key = crate::license::generate_license_key(&state.config.license_secret, duration_secs);

    // Parse back to get the key_id and timestamps
    let key_data = match crate::license::parse_license_key(&key, &state.config.license_secret) {
        Ok(kd) => kd,
        Err(e) => {
            error!("Failed to parse just-generated key: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "key generation failed" })),
            )
                .into_response();
        }
    };

    // Pre-insert the key record in the database
    if let Err(e) = queries::insert_license_key_record(
        &state.db,
        &key_data.key_id,
        key_data.created_at,
        key_data.expires_at,
        body.max_agents,
        &operator,
    )
    .await
    {
        error!("Failed to pre-insert license key: {}", e);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "failed to store key record" })),
        )
            .into_response();
    }

    // Set tier on the license key
    let tier = match body.tier.as_deref() {
        Some("rat_crypter") => "rat_crypter",
        _ => "rat",
    };
    let _ = queries::set_license_key_tier(&state.db, &key_data.key_id, tier).await;

    // Audit log
    let _ = queries::insert_license_audit(
        &state.db,
        "key_generated",
        Some(&key_data.key_id),
        Some(&operator),
        None,
        &format!("duration={}, max_agents={}, tier={}", body.duration, body.max_agents, tier),
    )
    .await;

    info!(key_id = %key_data.key_id, generated_by = %operator, "License key generated via admin panel");

    Json(GenerateKeyResponse {
        key,
        key_id: key_data.key_id,
        expires_at: key_data.expires_at,
    })
    .into_response()
}

// ============================================================================
// GET /api/admin/keys — List all license keys
// ============================================================================

pub async fn list_keys(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    match queries::get_all_license_keys(&state.db).await {
        Ok(keys) => Json(keys).into_response(),
        Err(e) => {
            error!("Failed to fetch license keys: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "database error" })),
            )
                .into_response()
        }
    }
}

// ============================================================================
// POST /api/admin/keys/:id/revoke — Revoke a license key
// ============================================================================

pub async fn revoke_key(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let operator = req
        .extensions()
        .get::<auth::Claims>()
        .map(|c| c.sub.clone())
        .unwrap_or_else(|| "admin".to_string());

    match queries::revoke_license_key(&state.db, &key_id, &operator).await {
        Ok(true) => {
            let _ = queries::insert_license_audit(
                &state.db,
                "key_revoked",
                Some(&key_id),
                Some(&operator),
                None,
                "",
            )
            .await;

            info!(key_id = %key_id, revoked_by = %operator, "License key revoked");
            Json(serde_json::json!({ "status": "revoked" })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "key not found or already revoked" })),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to revoke key: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "database error" })),
            )
                .into_response()
        }
    }
}

// ============================================================================
// POST /api/admin/operators/:id/extend — Extend an operator's license
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct ExtendLicenseRequest {
    /// Duration string like "7d", "30d", "365d", "lifetime"
    pub duration: String,
}

pub async fn extend_operator_license(
    State(state): State<Arc<AppState>>,
    Path(operator_id): Path<i64>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let admin = req
        .extensions()
        .get::<auth::Claims>()
        .map(|c| c.sub.clone())
        .unwrap_or_else(|| "admin".to_string());

    let body: ExtendLicenseRequest = match axum::Json::from_request(req, &state).await {
        Ok(axum::Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid request: {}", e) })),
            )
                .into_response();
        }
    };

    // Resolve operator username from ID
    let operators = match queries::get_all_operators(&state.db).await {
        Ok(ops) => ops,
        Err(e) => {
            error!("Failed to fetch operators: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": "database error" }))).into_response();
        }
    };

    let target_op = match operators.iter().find(|o| o.id == operator_id) {
        Some(op) => op.clone(),
        None => {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "operator not found" }))).into_response();
        }
    };

    let add_seconds = match crate::license::parse_duration(&body.duration) {
        Ok(d) => d,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid duration: {}", e) })),
            )
                .into_response();
        }
    };

    match queries::extend_operator_license(&state.db, &target_op.username, add_seconds).await {
        Ok(true) => {
            let _ = queries::insert_license_audit(
                &state.db,
                "license_extended",
                None,
                Some(&target_op.username),
                None,
                &format!("duration={}, by={}", body.duration, admin),
            )
            .await;

            info!(
                operator = %target_op.username,
                duration = %body.duration,
                extended_by = %admin,
                "Operator license extended"
            );
            Json(serde_json::json!({ "status": "extended" })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no active license found for this operator" })),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to extend license: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": "database error" }))).into_response()
        }
    }
}

// ============================================================================
// POST /api/admin/operators/:id/tier — Change an operator's license tier
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct SetTierRequest {
    pub tier: String,
}

pub async fn set_operator_tier(
    State(state): State<Arc<AppState>>,
    Path(operator_id): Path<i64>,
    req: axum::extract::Request,
) -> impl IntoResponse {
    let admin = req
        .extensions()
        .get::<auth::Claims>()
        .map(|c| c.sub.clone())
        .unwrap_or_else(|| "admin".to_string());

    let body: SetTierRequest = match axum::Json::from_request(req, &state).await {
        Ok(axum::Json(b)) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid request: {}", e) })),
            )
                .into_response();
        }
    };

    // Validate tier
    let tier = match body.tier.as_str() {
        "rat" | "rat_crypter" => body.tier.as_str(),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid tier: must be 'rat' or 'rat_crypter'" })),
            )
                .into_response();
        }
    };

    // Resolve operator
    let operators = match queries::get_all_operators(&state.db).await {
        Ok(ops) => ops,
        Err(e) => {
            error!("Failed to fetch operators: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": "database error" }))).into_response();
        }
    };

    let target_op = match operators.iter().find(|o| o.id == operator_id) {
        Some(op) => op.clone(),
        None => {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "error": "operator not found" }))).into_response();
        }
    };

    match queries::set_operator_license_tier(&state.db, &target_op.username, tier).await {
        Ok(_) => {
            let _ = queries::insert_license_audit(
                &state.db,
                "tier_changed",
                None,
                Some(&target_op.username),
                None,
                &format!("tier={}, by={}", tier, admin),
            )
            .await;

            info!(
                operator = %target_op.username,
                tier = %tier,
                changed_by = %admin,
                "Operator tier changed"
            );
            Json(serde_json::json!({ "status": "updated", "tier": tier })).into_response()
        }
        Err(e) => {
            error!("Failed to set tier: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": "database error" }))).into_response()
        }
    }
}

// ============================================================================
// GET /api/admin/operators — List all operators with license info
// ============================================================================

pub async fn list_operators(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let operators = match queries::get_all_operators(&state.db).await {
        Ok(ops) => ops,
        Err(e) => {
            error!("Failed to fetch operators: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": "database error" })),
            )
                .into_response();
        }
    };

    let mut result = Vec::with_capacity(operators.len());
    for op in operators {
        let (license_status, license_expires_at) =
            match queries::get_operator_license_expiry(&state.db, &op.username).await {
                Ok(Some(expires)) => {
                    let now = chrono::Utc::now().timestamp();
                    let status = if expires > now { "active" } else { "expired" };
                    (Some(status.to_string()), Some(expires))
                }
                _ => (None, None),
            };

        let tier = queries::get_operator_tier(&state.db, &op.username)
            .await
            .unwrap_or_else(|_| "rat".to_string());

        result.push(AdminOperator {
            id: op.id,
            username: op.username,
            role: op.role,
            created_at: op.created_at,
            license_status,
            license_expires_at,
            tier,
        });
    }

    Json(result).into_response()
}
