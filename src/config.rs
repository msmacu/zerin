use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use std::path::PathBuf;

/// Server-wide configuration loaded at startup.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Address the operator API binds to (e.g. "0.0.0.0:9443").
    pub api_bind: String,
    /// Default listener bind address for HTTPS agent comms.
    pub listener_bind: String,
    /// External IP/hostname agents use to connect back to this server.
    pub listener_host: String,
    /// Path to TLS certificate PEM file (auto-generated if missing).
    pub tls_cert_path: PathBuf,
    /// Path to TLS private key PEM file (auto-generated if missing).
    pub tls_key_path: PathBuf,
    /// PostgreSQL connection URL.
    pub db_url: String,
    /// Secret used to sign and verify operator JWTs.
    pub jwt_secret: String,
    /// JWT token lifetime in seconds (default 8 hours).
    pub jwt_lifetime_secs: i64,
    /// Default operator credentials (bootstrap only).
    pub default_operator_user: String,
    pub default_operator_pass: String,
    /// Multiplier for sleep_interval before marking agent stale.
    pub stale_multiplier: u64,
    /// Multiplier for sleep_interval before marking agent dead.
    pub dead_multiplier: u64,
    /// How often the reaper task runs (seconds).
    pub reaper_interval_secs: u64,
    /// Path to the web dashboard build directory (for static serving).
    pub web_root: Option<PathBuf>,
    /// Path to the agent source directory (for payload builder).
    pub agent_source_dir: PathBuf,
    /// Path to GCC binary (for payload builder).
    pub gcc_path: String,
    /// Directory to store built payloads.
    pub payloads_dir: PathBuf,
    /// Path to the server keypair file.
    pub keys_path: PathBuf,
    /// Secret used to sign and verify license keys (separate from JWT).
    pub license_secret: String,
    /// NOWPayments API key for crypto payment processing.
    pub nowpay_api_key: Option<String>,
    /// NOWPayments IPN secret for webhook signature verification.
    pub nowpay_ipn_secret: Option<String>,
    /// Public-facing web URL for payment callbacks (e.g. "https://zerin.top").
    /// Falls back to listener_host if not set.
    pub web_url: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            // Default to localhost-only binding for safety. Operators should
            // explicitly set ZERIN_API_BIND=0.0.0.0:8080 (or another address)
            // to expose the API on external interfaces.
            api_bind: "127.0.0.1:8090".to_string(),
            listener_bind: "127.0.0.1:8091".to_string(),
            listener_host: "127.0.0.1".to_string(),
            tls_cert_path: PathBuf::from("zerin_tls_cert.pem"),
            tls_key_path: PathBuf::from("zerin_tls_key.pem"),
            db_url: "postgres://zerin:zerin@localhost/zerin".to_string(),
            jwt_secret: "zerin-default-jwt-secret-change-in-production".to_string(),
            jwt_lifetime_secs: 8 * 3600,
            default_operator_user: "zerin".to_string(),
            default_operator_pass: String::new(), // placeholder — replaced in from_env()
            stale_multiplier: 3,
            dead_multiplier: 10,
            reaper_interval_secs: 10,
            web_root: Some(PathBuf::from("./web/dist")),
            agent_source_dir: PathBuf::from("./agent"),
            gcc_path: "gcc.exe".to_string(),
            payloads_dir: PathBuf::from("./server/payloads"),
            keys_path: PathBuf::from("server_keys.bin"),
            license_secret: String::new(), // derived in from_env()
            nowpay_api_key: None,
            nowpay_ipn_secret: None,
            web_url: None,
        }
    }
}

/// Derive a license-specific secret from the JWT secret using HKDF-SHA256.
/// Used as a backwards-compatible fallback when ZERIN_LICENSE_SECRET is not set.
pub fn derive_license_secret(jwt_secret: &str) -> String {
    let hk = Hkdf::<Sha256>::new(None, jwt_secret.as_bytes());
    let mut okm = [0u8; 32];
    // HKDF expand with a 32-byte output will never fail (max output is
    // 255 * HashLen = 8160 bytes for SHA-256), so unwrap is safe here.
    // Using unwrap instead of expect to avoid panic message in binary.
    hk.expand(b"zerin-license-secret-derivation", &mut okm).unwrap();
    // Encode as hex for a printable secret string
    okm.iter().map(|b| format!("{:02x}", b)).collect()
}

impl ServerConfig {
    /// Build configuration from environment variables, falling back to defaults.
    pub fn from_env() -> Self {
        let mut cfg = Self::default();

        if let Ok(v) = std::env::var("ZERIN_API_BIND") {
            cfg.api_bind = v;
        }
        if let Ok(v) = std::env::var("ZERIN_LISTENER_BIND") {
            cfg.listener_bind = v;
        }
        if let Ok(v) = std::env::var("ZERIN_LISTENER_HOST") {
            cfg.listener_host = v;
        }
        if let Ok(v) = std::env::var("ZERIN_TLS_CERT") {
            cfg.tls_cert_path = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("ZERIN_TLS_KEY") {
            cfg.tls_key_path = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("ZERIN_DB_URL") {
            cfg.db_url = v;
        }
        if let Ok(v) = std::env::var("ZERIN_JWT_SECRET") {
            cfg.jwt_secret = v;
        } else {
            // No custom JWT secret set — generate a random one instead of using
            // the insecure default. Print it so the operator can save it.
            let random_secret: String = {
                let mut rng = rand::thread_rng();
                (0..64)
                    .map(|_| {
                        let idx = rng.gen_range(0..62);
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[idx]
                            as char
                    })
                    .collect()
            };
            eprintln!("========================================================");
            eprintln!("  No ZERIN_JWT_SECRET set — generated a random secret.");
            eprintln!("  Set ZERIN_JWT_SECRET to persist across restarts.");
            eprintln!("  Secret written to: zerin_jwt_secret.txt");
            eprintln!("========================================================");
            // Write to file instead of stderr to avoid leaking in logs.
            // NOTE: On Windows, we cannot easily set Unix-style file permissions
            // (e.g. chmod 600). The file is created with default ACLs.
            if let Err(e) = std::fs::write("zerin_jwt_secret.txt", &random_secret) {
                eprintln!("  WARNING: Failed to write secret file: {}", e);
            } else {
                // Restrict file permissions on Unix
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        "zerin_jwt_secret.txt",
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
                eprintln!("  JWT secret written to: zerin_jwt_secret.txt (permissions restricted)");
            }
            cfg.jwt_secret = random_secret;
        }
        if let Ok(v) = std::env::var("ZERIN_JWT_LIFETIME") {
            if let Ok(n) = v.parse::<i64>() {
                if n > 0 {
                    cfg.jwt_lifetime_secs = n;
                }
            }
        }
        if let Ok(v) = std::env::var("ZERIN_OPERATOR_USER") {
            cfg.default_operator_user = v;
        }
        if let Ok(v) = std::env::var("ZERIN_OPERATOR_PASS") {
            cfg.default_operator_pass = v;
        } else {
            // No ZERIN_OPERATOR_PASS set — generate a random 16-char alphanumeric
            // password instead of using a hardcoded default.
            let random_pass: String = {
                let mut rng = rand::thread_rng();
                (0..16)
                    .map(|_| {
                        let idx = rng.gen_range(0..62);
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[idx]
                            as char
                    })
                    .collect()
            };
            // Write generated password to file instead of stdout to avoid leaking in logs
            if let Err(e) = std::fs::write("zerin_operator_pass.txt", &random_pass) {
                eprintln!("WARNING: Failed to write operator password file: {}", e);
                eprintln!("Generated operator password: {}", random_pass);
            } else {
                // Restrict file permissions on Unix
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        "zerin_operator_pass.txt",
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
                eprintln!("Generated operator password written to: zerin_operator_pass.txt");
            }
            cfg.default_operator_pass = random_pass;
        }
        if let Ok(v) = std::env::var("ZERIN_WEB_ROOT") {
            cfg.web_root = Some(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("ZERIN_AGENT_SOURCE_DIR") {
            cfg.agent_source_dir = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("ZERIN_GCC_PATH") {
            cfg.gcc_path = v;
        }
        if let Ok(v) = std::env::var("ZERIN_PAYLOADS_DIR") {
            cfg.payloads_dir = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("ZERIN_KEYS_PATH") {
            cfg.keys_path = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("ZERIN_STALE_MULTIPLIER") {
            if let Ok(n) = v.parse::<u64>() {
                cfg.stale_multiplier = n;
            }
        }
        if let Ok(v) = std::env::var("ZERIN_DEAD_MULTIPLIER") {
            if let Ok(n) = v.parse::<u64>() {
                cfg.dead_multiplier = n;
            }
        }

        // Validate stale/dead multipliers: stale_multiplier must be >= 2,
        // and dead_multiplier must be strictly greater than stale_multiplier.
        if cfg.stale_multiplier < 2 {
            tracing::warn!(
                stale_multiplier = cfg.stale_multiplier,
                "stale_multiplier too low, clamping to 2"
            );
            cfg.stale_multiplier = 2;
        }
        if cfg.dead_multiplier <= cfg.stale_multiplier {
            let corrected = cfg.stale_multiplier + 1;
            tracing::warn!(
                dead_multiplier = cfg.dead_multiplier,
                stale_multiplier = cfg.stale_multiplier,
                corrected = corrected,
                "dead_multiplier must be > stale_multiplier, setting to {}",
                corrected
            );
            cfg.dead_multiplier = corrected;
        }
        if let Ok(v) = std::env::var("ZERIN_REAPER_INTERVAL") {
            if let Ok(n) = v.parse::<u64>() {
                cfg.reaper_interval_secs = n;
            }
        }

        // License secret: separate from JWT secret for defense-in-depth.
        // Falls back to HKDF derivation from JWT secret if not set.
        if let Ok(v) = std::env::var("ZERIN_LICENSE_SECRET") {
            cfg.license_secret = v;
        } else {
            cfg.license_secret = derive_license_secret(&cfg.jwt_secret);
        }

        // NOWPayments integration (optional — payments disabled if not set).
        if let Ok(v) = std::env::var("ZERIN_NOWPAY_API_KEY") {
            cfg.nowpay_api_key = Some(v);
        }
        if let Ok(v) = std::env::var("ZERIN_NOWPAY_IPN_SECRET") {
            cfg.nowpay_ipn_secret = Some(v);
        }
        if let Ok(v) = std::env::var("ZERIN_WEB_URL") {
            cfg.web_url = Some(v);
        }

        cfg
    }
}
