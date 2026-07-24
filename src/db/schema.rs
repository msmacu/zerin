use sqlx::PgPool;
use tracing::info;

/// Run all CREATE TABLE statements to initialize the database schema.
pub async fn initialize_database(pool: &PgPool) -> Result<(), sqlx::Error> {
    info!("Initializing database schema...");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS operators (
            id BIGSERIAL PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'operator',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS agents (
            agent_id TEXT PRIMARY KEY,
            hostname TEXT NOT NULL,
            username TEXT NOT NULL,
            domain TEXT NOT NULL DEFAULT '',
            internal_ip TEXT NOT NULL DEFAULT '',
            pid BIGINT NOT NULL DEFAULT 0,
            ppid BIGINT NOT NULL DEFAULT 0,
            os_version TEXT NOT NULL DEFAULT '',
            arch TEXT NOT NULL DEFAULT '',
            process_name TEXT NOT NULL DEFAULT '',
            elevated BIGINT NOT NULL DEFAULT 0,
            integrity_level BIGINT NOT NULL DEFAULT 0,
            sleep_interval BIGINT NOT NULL DEFAULT 60,
            jitter_percent BIGINT NOT NULL DEFAULT 0,
            kill_date BIGINT NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'alive',
            listener_id TEXT NOT NULL DEFAULT '',
            external_ip TEXT NOT NULL DEFAULT '',
            first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text,
            last_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text,
            owner TEXT NOT NULL DEFAULT ''
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS session_keys (
            agent_id TEXT PRIMARY KEY,
            session_key BYTEA NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text,
            FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS tasks (
            task_id TEXT PRIMARY KEY,
            agent_id TEXT NOT NULL,
            command TEXT NOT NULL,
            args TEXT NOT NULL DEFAULT '[]',
            data BYTEA,
            timeout BIGINT NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pending',
            operator TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text,
            FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS task_results (
            id BIGSERIAL PRIMARY KEY,
            task_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            success BIGINT NOT NULL DEFAULT 0,
            output TEXT NOT NULL DEFAULT '',
            data BYTEA,
            error_code BIGINT NOT NULL DEFAULT 0,
            error_message TEXT NOT NULL DEFAULT '',
            received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text,
            FOREIGN KEY (task_id) REFERENCES tasks(task_id),
            FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            event_type TEXT NOT NULL,
            agent_id TEXT NOT NULL DEFAULT '',
            operator TEXT NOT NULL DEFAULT '',
            message TEXT NOT NULL DEFAULT '',
            timestamp BIGINT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'info'
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS listeners (
            listener_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            protocol TEXT NOT NULL DEFAULT 'https',
            bind_address TEXT NOT NULL,
            bind_port BIGINT NOT NULL,
            active BIGINT NOT NULL DEFAULT 1,
            tls_cert_path TEXT NOT NULL DEFAULT '',
            tls_key_path TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS agent_tags (
            agent_id TEXT NOT NULL,
            tag TEXT NOT NULL,
            PRIMARY KEY (agent_id, tag),
            FOREIGN KEY (agent_id) REFERENCES agents(agent_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS payloads (
            payload_id   TEXT PRIMARY KEY,
            name         TEXT NOT NULL,
            config_json  TEXT NOT NULL,
            file_path    TEXT NOT NULL,
            file_size    BIGINT NOT NULL,
            agent_pubkey TEXT NOT NULL,
            built_by     TEXT NOT NULL,
            built_at     TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'ready'
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS license_keys (
            key_id       TEXT PRIMARY KEY,
            created_at   BIGINT NOT NULL,
            expires_at   BIGINT NOT NULL,
            activated_by TEXT,
            activated_at TEXT,
            revoked      BIGINT NOT NULL DEFAULT 0,
            revoked_at   TEXT,
            revoked_by   TEXT,
            activation_ip TEXT,
            use_count    BIGINT NOT NULL DEFAULT 0,
            max_agents   BIGINT NOT NULL DEFAULT 0,
            generated_by TEXT NOT NULL DEFAULT 'cli'
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS license_audit_log (
            id          BIGSERIAL PRIMARY KEY,
            event_type  TEXT NOT NULL,
            key_id      TEXT,
            username    TEXT,
            ip_address  TEXT,
            details     TEXT NOT NULL DEFAULT '',
            created_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS payments (
            payment_id       TEXT PRIMARY KEY,
            nowpay_invoice_id TEXT,
            nowpay_payment_id TEXT,
            amount           DOUBLE PRECISION NOT NULL,
            currency         TEXT NOT NULL DEFAULT 'usd',
            status           TEXT NOT NULL DEFAULT 'pending',
            license_key      TEXT,
            email            TEXT,
            ip_address       TEXT,
            created_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP::text,
            completed_at     TEXT
        )",
    )
    .execute(pool)
    .await?;

    // ── Tier columns (added for tiered licensing) ─────────────────────
    sqlx::query("ALTER TABLE license_keys ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT 'rat'")
        .execute(pool)
        .await
        .ok(); // Ignore if column already exists

    sqlx::query("ALTER TABLE operators ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT 'rat'")
        .execute(pool)
        .await
        .ok();

    sqlx::query("ALTER TABLE payments ADD COLUMN IF NOT EXISTS tier TEXT NOT NULL DEFAULT 'rat'")
        .execute(pool)
        .await
        .ok();

    // ── AV product column ─────────────────────────────────────────────
    sqlx::query("ALTER TABLE agents ADD COLUMN IF NOT EXISTS av_product TEXT NOT NULL DEFAULT ''")
        .execute(pool)
        .await
        .ok();

    // ── Banned column (for agent banning/blacklisting) ────────────────
    sqlx::query("ALTER TABLE agents ADD COLUMN IF NOT EXISTS banned BIGINT NOT NULL DEFAULT 0")
        .execute(pool)
        .await
        .ok();

    info!("Database schema initialized successfully");
    Ok(())
}
