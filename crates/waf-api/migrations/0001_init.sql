-- Tổ chức: nền tảng → đại lý → khách hàng (khách hàng cũng có thể trực thuộc nền tảng).
CREATE TABLE plans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_org_id uuid,
    kind text NOT NULL CHECK (kind IN ('reseller', 'client')),
    name text NOT NULL,
    max_sites int NOT NULL CHECK (max_sites >= 0),
    max_clients int NOT NULL DEFAULT 0 CHECK (max_clients >= 0),
    max_rules int NOT NULL CHECK (max_rules >= 0),
    monthly_requests bigint NOT NULL CHECK (monthly_requests >= 0),
    retention_days int NOT NULL CHECK (retention_days BETWEEN 1 AND 365),
    features text[] NOT NULL DEFAULT '{}',
    price_vnd bigint NOT NULL DEFAULT 0 CHECK (price_vnd >= 0),
    active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE organizations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    parent_id uuid REFERENCES organizations(id) ON DELETE RESTRICT,
    kind text NOT NULL CHECK (kind IN ('platform', 'reseller', 'client')),
    name text NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    plan_id uuid REFERENCES plans(id) ON DELETE RESTRICT,
    allow_private_upstream boolean NOT NULL DEFAULT false,
    branding jsonb NOT NULL DEFAULT '{}',
    panel_domain text UNIQUE,
    external_ref text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'platform') = (parent_id IS NULL)),
    CHECK (kind = 'platform' OR plan_id IS NOT NULL)
);
CREATE UNIQUE INDEX one_platform ON organizations (kind) WHERE kind = 'platform';
CREATE INDEX ON organizations (parent_id);
ALTER TABLE plans ADD FOREIGN KEY (owner_org_id) REFERENCES organizations(id) ON DELETE CASCADE;

CREATE TABLE roles (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid REFERENCES organizations(id) ON DELETE CASCADE, -- NULL: vai trò hệ thống
    kind text NOT NULL CHECK (kind IN ('platform', 'reseller', 'client')),
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    permissions text[] NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (org_id, kind, name)
);

CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_id uuid NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    email text NOT NULL,
    name text NOT NULL,
    password_hash text,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    totp_secret text,
    totp_enabled boolean NOT NULL DEFAULT false,
    totp_last_step bigint NOT NULL DEFAULT 0,
    activation_hash text,
    activation_expires timestamptz,
    last_login_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ON users (lower(email));
CREATE INDEX ON users (org_id);

CREATE TABLE sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash text NOT NULL UNIQUE,
    ip text NOT NULL,
    user_agent text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX ON sessions (user_id);

CREATE TABLE api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL,
    prefix text NOT NULL,
    key_hash text NOT NULL UNIQUE,
    permissions text[] NOT NULL,
    expires_at timestamptz,
    last_used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON api_keys (user_id);

CREATE TABLE sites (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    upstreams jsonb NOT NULL,
    lb text NOT NULL DEFAULT 'round_robin',
    policy jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON sites (org_id);

CREATE TABLE site_domains (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    domain text NOT NULL,
    verified_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (site_id, domain)
);
-- Chỉ tên miền đã xác minh mới độc quyền, nên không thể giữ chỗ tên miền của người khác.
CREATE UNIQUE INDEX verified_domain ON site_domains (domain) WHERE verified_at IS NOT NULL;

CREATE TABLE certificates (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    domains text[] NOT NULL,
    source text NOT NULL CHECK (source IN ('upload', 'acme')),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('pending', 'active', 'failed')),
    error text,
    issuer text NOT NULL DEFAULT '',
    cert_pem text NOT NULL DEFAULT '',
    key_sealed text NOT NULL DEFAULT '',
    not_after timestamptz,
    attempts int NOT NULL DEFAULT 0,
    next_attempt_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON certificates (org_id);

CREATE TABLE acme_challenges (
    token text PRIMARY KEY,
    key_authorization text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id uuid REFERENCES sites(id) ON DELETE CASCADE, -- NULL: mọi website thuộc org và cấp dưới
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    priority int NOT NULL DEFAULT 100 CHECK (priority BETWEEN 1 AND 100000),
    action text NOT NULL CHECK (action IN ('allow', 'block', 'challenge', 'log')),
    conditions jsonb NOT NULL,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON rules (org_id);
CREATE INDEX ON rules (site_id);

CREATE TABLE ip_entries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id uuid REFERENCES sites(id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('allow', 'deny')),
    net cidr NOT NULL,
    note text NOT NULL DEFAULT '',
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (org_id, site_id, kind, net)
);
CREATE INDEX ON ip_entries (site_id);

CREATE TABLE rate_limits (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    path_prefix text NOT NULL DEFAULT '/',
    methods text[] NOT NULL DEFAULT '{}',
    requests int NOT NULL CHECK (requests BETWEEN 1 AND 1000000),
    window_secs int NOT NULL CHECK (window_secs BETWEEN 1 AND 3600),
    action text NOT NULL CHECK (action IN ('block', 'challenge', 'ban')),
    ban_secs int NOT NULL DEFAULT 600 CHECK (ban_secs BETWEEN 1 AND 2592000),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON rate_limits (site_id);

CREATE TABLE events (
    id uuid PRIMARY KEY,
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    ts timestamptz NOT NULL,
    client_ip inet NOT NULL,
    country text,
    method text NOT NULL,
    host text NOT NULL,
    uri text NOT NULL,
    user_agent text NOT NULL,
    action text NOT NULL,
    category text NOT NULL,
    rule_id text NOT NULL,
    confidence smallint NOT NULL,
    location text NOT NULL,
    evidence text NOT NULL
);
CREATE INDEX ON events (org_id, ts DESC, id DESC);
CREATE INDEX ON events (site_id, ts DESC, id DESC);
CREATE INDEX ON events (ts DESC, id DESC);

CREATE TABLE stats_minute (
    site_id uuid NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    minute timestamptz NOT NULL,
    requests bigint NOT NULL,
    blocked bigint NOT NULL,
    challenged bigint NOT NULL,
    status_2xx bigint NOT NULL,
    status_3xx bigint NOT NULL,
    status_4xx bigint NOT NULL,
    status_5xx bigint NOT NULL,
    bytes_out bigint NOT NULL,
    latency_ms_sum bigint NOT NULL,
    PRIMARY KEY (site_id, minute)
);
CREATE INDEX ON stats_minute (minute);

CREATE TABLE nodes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL UNIQUE,
    region text NOT NULL DEFAULT '',
    token_hash text NOT NULL UNIQUE,
    version text,
    config_version bigint,
    last_ip text,
    last_seen_at timestamptz,
    dropped_events bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Chống đếm trùng khi gateway gửi lại lô telemetry.
CREATE TABLE telemetry_batches (
    id uuid PRIMARY KEY,
    received_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE webhooks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name text NOT NULL,
    url text NOT NULL,
    secret_sealed text NOT NULL,
    topics text[] NOT NULL,
    spike_threshold int NOT NULL DEFAULT 100 CHECK (spike_threshold > 0),
    enabled boolean NOT NULL DEFAULT true,
    last_status text,
    last_sent_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON webhooks (org_id);

-- Mỗi cảnh báo chỉ gửi một lần cho mỗi khoá.
CREATE TABLE alert_log (
    webhook_id uuid NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    dedupe_key text NOT NULL,
    sent_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (webhook_id, dedupe_key)
);

CREATE TABLE audit_logs (
    id bigserial PRIMARY KEY,
    ts timestamptz NOT NULL DEFAULT now(),
    org_id uuid REFERENCES organizations(id) ON DELETE SET NULL,
    user_id uuid REFERENCES users(id) ON DELETE SET NULL,
    actor text NOT NULL,
    ip text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    detail jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX ON audit_logs (org_id, id DESC);

CREATE TABLE settings (key text PRIMARY KEY, value text NOT NULL);

-- Tăng phiên bản cấu hình trong cùng giao dịch với thay đổi; gateway dựa vào đó để đồng bộ.
CREATE TABLE config_state (id boolean PRIMARY KEY DEFAULT true CHECK (id), version bigint NOT NULL);
INSERT INTO config_state VALUES (true, 1);

CREATE FUNCTION bump_config() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE config_state SET version = version + 1;
    RETURN NULL;
END $$;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['organizations', 'plans', 'sites', 'site_domains', 'certificates', 'acme_challenges', 'rules', 'ip_entries', 'rate_limits'] LOOP
        EXECUTE format('CREATE TRIGGER bump AFTER INSERT OR UPDATE OR DELETE ON %I FOR EACH STATEMENT EXECUTE FUNCTION bump_config()', t);
    END LOOP;
END $$;
