use axum::{
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{error, info, warn};

use crate::db::queries;
use crate::license;
use crate::payments;
use crate::state::AppState;

// ── DTOs ─────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreatePaymentRequest {
    /// Optional email for delivery (not used yet, but recorded).
    email: Option<String>,
    /// License tier: "rat" ($50) or "rat_crypter" ($100).
    tier: Option<String>,
}

#[derive(Serialize)]
struct CreatePaymentResponse {
    payment_id: String,
    invoice_url: String,
}

#[derive(Serialize)]
struct PaymentStatusResponse {
    payment_id: String,
    status: String,
    license_key: Option<String>,
    amount: f64,
    currency: String,
    tier: String,
}

// ── Constants ────────────────────────────────────────────────────────

const PRICE_CURRENCY: &str = "usd";

// ============================================================================
// POST /api/payments/create — Create a new payment invoice (public)
// ============================================================================

pub async fn create_payment(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(body): Json<CreatePaymentRequest>,
) -> impl IntoResponse {
    let api_key = match &state.config.nowpay_api_key {
        Some(k) => k.clone(),
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({"error": "payments not configured"})),
            )
                .into_response();
        }
    };

    // Resolve tier and price
    let tier = match body.tier.as_deref() {
        Some("rat_crypter") => "rat_crypter",
        _ => "rat",
    };
    let (price_amount, order_description) = match tier {
        "rat_crypter" => (100.0, "Zerin Lifetime License + Crypter"),
        _ => (50.0, "Zerin Lifetime License"),
    };

    // Generate a unique order/payment ID
    let payment_id = uuid::Uuid::new_v4().to_string();

    // Build callback URLs — use ZERIN_WEB_URL if set, else fall back to listener_host
    let base_url = if let Some(ref url) = state.config.web_url {
        url.trim_end_matches('/').to_string()
    } else {
        let host = &state.config.listener_host;
        if host == "127.0.0.1" || host == "localhost" {
            format!("http://{}:{}", host, state.config.api_bind.rsplit_once(':').map(|(_, p)| p).unwrap_or("8080"))
        } else {
            format!("https://{}", host)
        }
    };

    let ipn_callback_url = format!("{}/api/payments/webhook", base_url);
    let success_url = format!("{}/payment/{}", base_url, payment_id);
    let cancel_url = format!("{}/", base_url);

    // Create NOWPayments invoice
    let (invoice_id, invoice_url) = match payments::create_invoice(
        &api_key,
        price_amount,
        PRICE_CURRENCY,
        &payment_id,
        order_description,
        &ipn_callback_url,
        &success_url,
        &cancel_url,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            error!("Failed to create NOWPayments invoice: {}", e);
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": "failed to create payment invoice"})),
            )
                .into_response();
        }
    };

    // Store payment in DB
    if let Err(e) = payments::insert_payment(
        &state.db,
        &payment_id,
        &invoice_id,
        price_amount,
        PRICE_CURRENCY,
        &addr.ip().to_string(),
        tier,
    )
    .await
    {
        error!("Failed to insert payment record: {}", e);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": "failed to record payment"})),
        )
            .into_response();
    }

    info!(
        payment_id = %payment_id,
        invoice_id = %invoice_id,
        ip = %addr.ip(),
        email = body.email.as_deref().unwrap_or("-"),
        "Payment invoice created"
    );

    Json(CreatePaymentResponse {
        payment_id,
        invoice_url,
    })
    .into_response()
}

// ============================================================================
// POST /api/payments/webhook — NOWPayments IPN callback (public)
// ============================================================================

pub async fn payment_webhook(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    body: String,
) -> impl IntoResponse {
    let ipn_secret = match &state.config.nowpay_ipn_secret {
        Some(s) => s.clone(),
        None => {
            warn!("Payment webhook received but IPN secret not configured");
            return StatusCode::OK;
        }
    };

    // Parse body as JSON
    let json_body: serde_json::Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => {
            warn!("Payment webhook: invalid JSON: {}", e);
            return StatusCode::OK; // Return 200 to avoid retries
        }
    };

    // Verify HMAC-SHA512 signature
    let signature = headers
        .get("x-nowpayments-sig")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !payments::verify_ipn_signature(&ipn_secret, &json_body, signature) {
        warn!("Payment webhook: invalid signature");
        return StatusCode::OK;
    }

    // Extract fields
    let order_id = json_body["order_id"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let payment_status = json_body["payment_status"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let nowpay_payment_id = json_body["payment_id"]
        .as_i64()
        .map(|n| n.to_string())
        .or_else(|| json_body["payment_id"].as_str().map(String::from));

    if order_id.is_empty() {
        warn!("Payment webhook: missing order_id");
        return StatusCode::OK;
    }

    info!(
        order_id = %order_id,
        status = %payment_status,
        "Payment webhook received"
    );

    // Verify payment exists in our DB and fetch tier
    let payment_tier = match payments::get_payment_by_order_id(&state.db, &order_id).await {
        Ok(Some(tier)) => tier,
        Ok(None) => {
            warn!(order_id = %order_id, "Payment webhook: unknown order_id");
            return StatusCode::OK;
        }
        Err(e) => {
            error!("Payment webhook DB error: {}", e);
            return StatusCode::OK;
        }
    };

    match payment_status.as_str() {
        "finished" | "confirmed" => {
            // Generate a lifetime license key
            let license_key = license::generate_license_key(
                &state.config.license_secret,
                license::LIFETIME_DURATION,
            );

            if license_key.is_empty() {
                error!(order_id = %order_id, "Failed to generate license key");
                return StatusCode::OK;
            }

            // Parse back to extract key_id for DB record
            let key_data = match license::parse_license_key(
                &license_key,
                &state.config.license_secret,
            ) {
                Ok(kd) => kd,
                Err(e) => {
                    error!(order_id = %order_id, "Failed to parse generated key: {}", e);
                    return StatusCode::OK;
                }
            };

            // Pre-insert the license key record in the DB with the purchased tier
            if let Err(e) = queries::insert_license_key_record(
                &state.db,
                &key_data.key_id,
                key_data.created_at,
                key_data.expires_at,
                0, // unlimited agents
                "payment",
            )
            .await
            {
                error!(order_id = %order_id, "Failed to insert license key record: {}", e);
            }

            // Set the tier on the license key
            if let Err(e) = queries::set_license_key_tier(
                &state.db,
                &key_data.key_id,
                &payment_tier,
            )
            .await
            {
                error!(order_id = %order_id, "Failed to set license key tier: {}", e);
            }

            // Mark payment as completed with the full key string
            if let Err(e) = payments::complete_payment(
                &state.db,
                &order_id,
                &license_key,
            )
            .await
            {
                error!(order_id = %order_id, "Failed to complete payment: {}", e);
            }

            info!(
                order_id = %order_id,
                tier = %payment_tier,
                "Payment completed — lifetime license key generated"
            );
        }
        "waiting" | "confirming" | "sending" | "partially_paid" => {
            // Intermediate status — update in DB
            if let Err(e) = payments::update_payment_status(
                &state.db,
                &order_id,
                &payment_status,
                nowpay_payment_id.as_deref(),
            )
            .await
            {
                error!(order_id = %order_id, "Failed to update payment status: {}", e);
            }
        }
        "failed" | "refunded" | "expired" => {
            if let Err(e) = payments::update_payment_status(
                &state.db,
                &order_id,
                &payment_status,
                nowpay_payment_id.as_deref(),
            )
            .await
            {
                error!(order_id = %order_id, "Failed to update payment status: {}", e);
            }
            info!(order_id = %order_id, status = %payment_status, "Payment failed/expired");
        }
        _ => {
            warn!(
                order_id = %order_id,
                status = %payment_status,
                "Unknown payment status"
            );
        }
    }

    StatusCode::OK
}

// ============================================================================
// GET /api/payments/:id/status — Check payment status (public)
// ============================================================================

pub async fn payment_status(
    State(state): State<Arc<AppState>>,
    Path(payment_id): Path<String>,
) -> impl IntoResponse {
    match payments::get_payment(&state.db, &payment_id).await {
        Ok(Some(record)) => Json(PaymentStatusResponse {
            payment_id: record.payment_id,
            status: record.status,
            license_key: record.license_key,
            amount: record.amount,
            currency: record.currency,
            tier: record.tier,
        })
        .into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "payment not found"})),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to fetch payment: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "internal error"})),
            )
                .into_response()
        }
    }
}
