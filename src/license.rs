use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const VERSION: u8 = 1;
const PAYLOAD_LEN: usize = 1 + 4 + 4; // version + key_id(u32) + expires_at(u32) = 9
// SECURITY NOTE: 72-bit HMAC truncation is below the 128-bit security margin.
// This is an intentional design trade-off for shorter license keys. The truncated
// HMAC is sufficient for license validation (not a high-value cryptographic target)
// and brute-forcing 72 bits is still computationally expensive.
const HMAC_TRUNC: usize = 9;          // truncated HMAC (72 bits)
const TOTAL_LEN: usize = PAYLOAD_LEN + HMAC_TRUNC; // 18 bytes → 29 base32 chars
const KEY_CHARS: usize = 30;           // 29 data chars + 1 check char → 6 groups of 5

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug)]
pub struct LicenseKeyData {
    pub version: u8,
    pub key_id: String,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Derive the HMAC signing key from the license secret.
fn derive_hmac_key(license_secret: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(license_secret.as_bytes())
        .expect("HMAC key derivation failed");
    mac.update(b"zerin-license-key-v1");
    mac.finalize().into_bytes().to_vec()
}

/// Compute a check character from raw bytes.
fn check_char(data: &[u8]) -> char {
    let sum = data.iter().fold(0u32, |acc, b| acc.wrapping_add(*b as u32));
    BASE32_ALPHABET[(sum % 32) as usize] as char
}

/// Generate a new license key valid for `duration_secs` seconds.
pub fn generate_license_key(license_secret: &str, duration_secs: i64) -> String {
    let hmac_key = derive_hmac_key(license_secret);
    let key_id = uuid::Uuid::new_v4();
    let key_id_bytes = &key_id.as_bytes()[..4]; // first 4 bytes of UUID
    let now = chrono::Utc::now().timestamp();
    let expires_at = if duration_secs == LIFETIME_DURATION {
        u32::MAX // lifetime key — expires ~year 2106
    } else {
        let expires_at_i64 = now + duration_secs;
        if expires_at_i64 < 0 || expires_at_i64 > u32::MAX as i64 {
            return String::new();
        }
        expires_at_i64 as u32
    };

    // Build binary payload (9 bytes)
    let mut payload = Vec::with_capacity(TOTAL_LEN);
    payload.push(VERSION);
    payload.extend_from_slice(key_id_bytes); // 4 bytes
    payload.extend_from_slice(&expires_at.to_le_bytes()); // 4 bytes

    // HMAC sign, truncate to 9 bytes
    let mut mac = HmacSha256::new_from_slice(&hmac_key).expect("HMAC failed");
    mac.update(&payload);
    let sig = mac.finalize().into_bytes();
    payload.extend_from_slice(&sig[..HMAC_TRUNC]); // 9 bytes

    // Base32 encode (18 bytes → 29 chars) + check char → 30 chars
    let encoded = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &payload);
    let padded = format!("{}{}", encoded, check_char(&payload));

    // Format as zer-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
    let chunks: Vec<&str> = padded.as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!("zer-{}", chunks.join("-"))
}

/// Parse and verify a license key string.
pub fn parse_license_key(key_str: &str, license_secret: &str) -> Result<LicenseKeyData, String> {
    // Strip prefix and dashes
    let stripped = key_str
        .trim()
        .strip_prefix("zer-")
        .ok_or("key must start with zer-")?
        .replace('-', "");

    if stripped.len() != KEY_CHARS {
        return Err(format!("invalid key length: expected {} chars, got {}", KEY_CHARS, stripped.len()));
    }

    // First 29 chars are data, 30th is check char
    let raw = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &stripped[..29])
        .ok_or("invalid base32 encoding")?;

    if raw.len() != TOTAL_LEN {
        return Err(format!("invalid key data: expected {} bytes, got {}", TOTAL_LEN, raw.len()));
    }

    // Verify check char
    let expected_check = check_char(&raw);
    let actual_check = stripped.chars().last().unwrap();
    if expected_check != actual_check {
        return Err("invalid check character".into());
    }

    let payload = &raw[..PAYLOAD_LEN];
    let signature = &raw[PAYLOAD_LEN..];

    // Verify truncated HMAC
    let hmac_key = derive_hmac_key(license_secret);
    let mut mac = HmacSha256::new_from_slice(&hmac_key).map_err(|e| e.to_string())?;
    mac.update(payload);
    let full_sig = mac.finalize().into_bytes();
    if full_sig[..HMAC_TRUNC] != *signature {
        return Err("invalid signature".into());
    }

    // Parse fields
    let version = payload[0];
    if version != VERSION {
        return Err(format!("unsupported key version: {}", version));
    }

    let key_id = u32::from_le_bytes(payload[1..5].try_into().unwrap());
    let expires_at = u32::from_le_bytes(payload[5..9].try_into().unwrap()) as i64;

    Ok(LicenseKeyData {
        version,
        key_id: format!("{:08X}", key_id),
        created_at: chrono::Utc::now().timestamp(),
        expires_at,
    })
}

/// Sentinel value returned by `parse_duration("lifetime")`.
/// `generate_license_key` recognises this and sets `expires_at = u32::MAX` (~year 2106).
pub const LIFETIME_DURATION: i64 = i64::MAX;

/// Parse a human-readable duration string like "7d", "24h", "30m", or "lifetime" into seconds.
pub fn parse_duration(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration string".into());
    }

    if s.eq_ignore_ascii_case("lifetime") {
        return Ok(LIFETIME_DURATION);
    }

    let (num_str, unit) = s.split_at(s.len() - 1);
    let value: i64 = num_str.parse().map_err(|_| format!("invalid number: {}", num_str))?;

    match unit {
        "d" => Ok(value * 86400),
        "h" => Ok(value * 3600),
        "m" => Ok(value * 60),
        _ => Err(format!("unknown duration unit '{}', use d/h/m or 'lifetime'", unit)),
    }
}
