-- Cryptomail baseline schema (section 10 of the brief).
-- Privacy rules encoded here:
--  * recipients are stored only as HMAC-SHA256 (recipient_hmac)
--  * tokens are stored only as SHA-256 hashes (*_hash columns)
--  * secrets/key material are encrypted blobs (*_enc) with a KMS key version
--  * audit_log and rate_limit_counters never store content, keys or plaintext addresses

CREATE TABLE users (
    id              UUID PRIMARY KEY,
    email_hmac      CHAR(64) NOT NULL UNIQUE,   -- HMAC-SHA256(normalized account email, pepper)
    email_enc       BYTEA NOT NULL,             -- envelope-encrypted plaintext email (needed to send mail)
    email_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    display_name    VARCHAR(200),
    password_hash   TEXT,                       -- Argon2id encoded (per-user salt + server pepper); NULL for social-only
    totp_enabled    BOOLEAN NOT NULL DEFAULT FALSE,
    status          VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE auth_identities (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider        VARCHAR(20) NOT NULL CHECK (provider IN ('google','facebook')),
    subject         VARCHAR(255) NOT NULL,
    email_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, subject)
);

CREATE TABLE totp_secrets (
    user_id             UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc          BYTEA NOT NULL,          -- envelope-encrypted TOTP shared secret
    recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,  -- HMAC-SHA256 hashes only
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE smtp_profiles (
    id              UUID PRIMARY KEY,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host            VARCHAR(255) NOT NULL,
    port            INT NOT NULL CHECK (port = 587 OR port = 465),
    security_mode   VARCHAR(10) NOT NULL CHECK (security_mode IN ('STARTTLS','IMPLICIT_TLS')),
    username        VARCHAR(320),
    password_enc    BYTEA,                       -- envelope-encrypted, recoverable for SMTP login
    kms_key_version VARCHAR(100),
    from_address    VARCHAR(320) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE plans (
    code                VARCHAR(20) PRIMARY KEY,
    name                VARCHAR(100) NOT NULL,
    messages_per_month  INT,                     -- NULL = custom/unlimited (Team)
    max_attachment_bytes BIGINT NOT NULL,
    max_validity_days   INT,                     -- NULL = custom (Team)
    price_cents         INT NOT NULL DEFAULT 0,
    active              BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO plans (code, name, messages_per_month, max_attachment_bytes, max_validity_days, price_cents) VALUES
    ('FREE', 'Free', 5,   1048576,  3,   0),
    ('PRO',  'Pro',  500, 15728640, 365, 900),
    ('TEAM', 'Team', NULL, 20971520, NULL, 0);   -- custom limits managed per subscription

CREATE TABLE subscriptions (
    id                  UUID PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan_code           VARCHAR(20) NOT NULL REFERENCES plans(code),
    status              VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','CANCELLED','PAST_DUE')),
    is_override         BOOLEAN NOT NULL DEFAULT FALSE,  -- manual admin assignment (payments not implemented)
    current_period_start TIMESTAMPTZ,
    current_period_end   TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE messages (
    id                  UUID PRIMARY KEY,            -- client-generated UUIDv4
    sender_id           UUID NOT NULL REFERENCES users(id),
    kind                VARCHAR(20) NOT NULL CHECK (kind IN ('recipient','sender_copy')),
    recipient_hmac      CHAR(64) NOT NULL,           -- HMAC-SHA256(normalized recipient email, pepper)
    b_encrypted         BYTEA,                       -- key part B, envelope-encrypted; DELETE = revoke/expiry
    kms_key_version     VARCHAR(100),
    algorithm_version   VARCHAR(50) NOT NULL DEFAULT 'cryptomail/v1',
    has_code            BOOLEAN NOT NULL DEFAULT FALSE,
    size_bytes          BIGINT NOT NULL,
    ciphertext_sha256   CHAR(64) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,
    status              VARCHAR(20) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SENT','EXPIRED','REVOKED')),
    release_count       INT NOT NULL DEFAULT 0,
    max_releases        INT                         -- NULL = unlimited (Free/Basic); set for Pro and up
);

CREATE TABLE access_requests (
    id                  UUID PRIMARY KEY,
    message_id          UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    token_hash          CHAR(64) NOT NULL UNIQUE,    -- SHA-256 of the 256-bit email login token
    poll_token_hash     CHAR(64) NOT NULL,           -- SHA-256 of the per-tab poll secret
    client_public_key   TEXT NOT NULL,               -- ephemeral hybrid KEM public key (JWK)
    match_code_hash     CHAR(64) NOT NULL,           -- HMAC-SHA256 of the number-matching code
    status              VARCHAR(20) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','CONFIRMED','RELEASED','EXPIRED','CANCELLED')),
    attempts            INT NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,        -- login token validity: 15 minutes
    confirmed_at        TIMESTAMPTZ,
    released_at         TIMESTAMPTZ
);

CREATE TABLE usage_counters (
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    period          VARCHAR(7) NOT NULL,             -- YYYY-MM
    messages        INT NOT NULL DEFAULT 0,
    attachment_bytes BIGINT NOT NULL DEFAULT 0,
    releases        INT NOT NULL DEFAULT 0,
    smtp_failures   INT NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, period)
);

CREATE TABLE daily_stats (
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    day             DATE NOT NULL,
    messages        INT NOT NULL DEFAULT 0,
    attachment_bytes BIGINT NOT NULL DEFAULT 0,
    releases        INT NOT NULL DEFAULT 0,
    smtp_failures   INT NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
);

CREATE TABLE abuse_reports (
    id              UUID PRIMARY KEY,
    message_id      UUID REFERENCES messages(id) ON DELETE SET NULL,
    reporter_email_hmac CHAR(64),
    reason          TEXT NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','REVIEWED','CLOSED')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id              BIGSERIAL PRIMARY KEY,
    actor_user_id   UUID,
    event_type      VARCHAR(80) NOT NULL,
    message_id      UUID,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,  -- no content, no keys, no plaintext addresses
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE rate_limit_counters (
    bucket          VARCHAR(120) NOT NULL,           -- e.g. ip:1.2.3.4:access-requests:2027-01-01T19
    window_start    TIMESTAMPTZ NOT NULL,
    counter         INT NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, window_start)
);

CREATE TABLE ip_log (
    id              BIGSERIAL PRIMARY KEY,
    ip              INET NOT NULL,
    user_id         UUID,
    event_type      VARCHAR(80) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()  -- purged after 7 days (section 11)
);

CREATE INDEX idx_messages_expires_at ON messages (expires_at);
CREATE INDEX idx_messages_status ON messages (status);
CREATE INDEX idx_messages_sender ON messages (sender_id, created_at);
CREATE INDEX idx_access_requests_expires_at ON access_requests (expires_at);
CREATE INDEX idx_access_requests_message ON access_requests (message_id);
CREATE INDEX idx_ip_log_created_at ON ip_log (created_at);
CREATE INDEX idx_audit_log_created_at ON audit_log (created_at);
CREATE INDEX idx_daily_stats_day ON daily_stats (day);
CREATE INDEX idx_subscriptions_user ON subscriptions (user_id, status);
