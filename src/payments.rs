//! NOWPayments integration for crypto payment processing.
//!
//! Flow:
//!   1. POST /api/payments/create → creates NOWPayments invoice → returns invoice_url
//!   2. User pays on NOWPayments hosted page
//!   3. NOWPayments POSTs IPN webhook → POST /api/payments/webhook
//!   4. On status=finished → generate lifetime license key, store in DB
//!   5. User's success page polls GET /api/payments/:id/status → gets key

use hmac::{Hmac, Mac};
use sha2::Sha512;
use sqlx::PgPool;

type HmacSha512 = Hmac<Sha512>;

const NOWPAY_BASE: &str = "https://api.nowpayments.io/v1";

// ── NOWPayments API Client ──────────────────────────────────────────

/// Create a NOWPayments invoice and return (invoice_id, invoice_url).
pub async fn create_invoice(
    api_key: &str,
    price_amount: f64,
    price_currency: &str,
    order_id: &str,
    order_description: &str,
    ipn_callback_url: &str,
    success_url: &str,
    cancel_url: &str,
) -> Result<(String, String), String> {
    let client = reqwest::Client::new();

    let body = serde_json::json!({
        "price_amount": price_amount,
        "price_currency": price_currency,
        "order_id": order_id,
        "order_description": order_description,
        "ipn_callback_url": ipn_callback_url,
        "success_url": success_url,
        "cancel_url": cancel_url,
    });

    let resp = client
        .post(format!("{}/invoice", NOWPAY_BASE))
        .header("x-api-key", api_key)
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("NOWPayments request failed: {}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("NOWPayments error {}: {}", status, text));
    }

    let data: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse NOWPayments response: {}", e))?;

    let invoice_id = data["id"]
        .as_str()
        .or_else(|| data["id"].as_i64().map(|_| ""))
        .unwrap_or("");

    // NOWPayments returns id as a number, convert to string
    let invoice_id = if invoice_id.is_empty() {
        data["id"]
            .as_i64()
            .map(|n| n.to_string())
            .unwrap_or_default()
    } else {
        invoice_id.to_string()
    };

    let invoice_url = data["invoice_url"]
        .as_str()
        .unwrap_or("")
        .to_string();

    if invoice_id.is_empty() || invoice_url.is_empty() {
        return Err(format!(
            "Missing invoice_id or invoice_url in response: {}",
            data
        ));
    }

    Ok((invoice_id, invoice_url))
}

// ── IPN Signature Verification ──────────────────────────────────────

/// Verify NOWPayments IPN webhook signature.
/// The signature is HMAC-SHA512 of the JSON body with keys sorted alphabetically.
pub fn verify_ipn_signature(
    ipn_secret: &str,
    body: &serde_json::Value,
    signature: &str,
) -> bool {
    // Sort keys and build canonical JSON
    let sorted = sort_json_value(body);
    let canonical = serde_json::to_string(&sorted).unwrap_or_default();

    let mut mac = match HmacSha512::new_from_slice(ipn_secret.as_bytes()) {
        Ok(m) => m,
        Err(_) => return false,
    };
    mac.update(canonical.as_bytes());
    let result = mac.finalize().into_bytes();
    let expected = hex::encode(result);

    // Constant-time comparison to prevent timing side-channel attacks
    if expected.len() != signature.len() {
        return false;
    }
    expected
        .bytes()
        .zip(signature.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Recursively sort JSON object keys alphabetically.
fn sort_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                sorted.insert(key.clone(), sort_json_value(&map[key]));
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(sort_json_value).collect())
        }
        other => other.clone(),
    }
}

// ── Database Queries ────────────────────────────────────────────────

pub async fn insert_payment(
    pool: &PgPool,
    payment_id: &str,
    nowpay_invoice_id: &str,
    amount: f64,
    currency: &str,
    ip_address: &str,
    tier: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO payments (payment_id, nowpay_invoice_id, amount, currency, ip_address, tier)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (payment_id) DO NOTHING",
    )
    .bind(payment_id)
    .bind(nowpay_invoice_id)
    .bind(amount)
    .bind(currency)
    .bind(ip_address)
    .bind(tier)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn update_payment_status(
    pool: &PgPool,
    payment_id: &str,
    status: &str,
    nowpay_payment_id: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE payments SET status = $2, nowpay_payment_id = COALESCE($3, nowpay_payment_id)
         WHERE payment_id = $1",
    )
    .bind(payment_id)
    .bind(status)
    .bind(nowpay_payment_id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn complete_payment(
    pool: &PgPool,
    payment_id: &str,
    license_key: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE payments SET status = 'finished', license_key = $2,
         completed_at = CURRENT_TIMESTAMP::text
         WHERE payment_id = $1",
    )
    .bind(payment_id)
    .bind(license_key)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, serde::Serialize)]
pub struct PaymentRecord {
    pub payment_id: String,
    pub status: String,
    pub license_key: Option<String>,
    pub amount: f64,
    pub currency: String,
    pub created_at: String,
    pub tier: String,
}

pub async fn get_payment(
    pool: &PgPool,
    payment_id: &str,
) -> Result<Option<PaymentRecord>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, String, Option<String>, f64, String, String, String)>(
        "SELECT payment_id, status, license_key, amount, currency, created_at, tier
         FROM payments WHERE payment_id = $1",
    )
    .bind(payment_id)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|(payment_id, status, license_key, amount, currency, created_at, tier)| {
        PaymentRecord {
            payment_id,
            status,
            license_key,
            amount,
            currency,
            created_at,
            tier,
        }
    }))
}

/// Find a payment by its NOWPayments order_id (which is our payment_id).
/// Returns the tier string so the webhook can propagate it to the license key.
pub async fn get_payment_by_order_id(
    pool: &PgPool,
    order_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    let row = sqlx::query_as::<_, (String,)>(
        "SELECT tier FROM payments WHERE payment_id = $1",
    )
    .bind(order_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(tier,)| tier))
}

// ── Hex encoding (minimal — avoids adding hex crate) ────────────────

mod hex {
    pub fn encode(data: impl AsRef<[u8]>) -> String {
        data.as_ref().iter().map(|b| format!("{:02x}", b)).collect()
    }
}
