-- Nguồn dữ liệu IP xấu, do nền tảng quản lý và dùng chung cho mọi website bật threat_intel.
CREATE TABLE threat_feeds (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    url text NOT NULL UNIQUE,
    enabled boolean NOT NULL DEFAULT true,
    refresh_hours int NOT NULL DEFAULT 12 CHECK (refresh_hours BETWEEN 1 AND 168),
    nets text[] NOT NULL DEFAULT '{}',
    fetched_at timestamptz,
    last_error text,
    -- Thời điểm thử gần nhất; cũng là cách nhiều bản control plane giành quyền tải.
    tried_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
-- Chỉ đẩy cấu hình mới khi dữ liệu thật sự đổi, không phải mỗi lần tải.
CREATE TRIGGER bump AFTER INSERT OR DELETE OR UPDATE OF nets, enabled ON threat_feeds
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config();

-- Kênh nhận cảnh báo ngoài webhook JSON.
ALTER TABLE webhooks
    ADD COLUMN kind text NOT NULL DEFAULT 'json' CHECK (kind IN ('json', 'slack', 'discord', 'telegram', 'email')),
    ADD COLUMN target text NOT NULL DEFAULT '';

-- Mức sử dụng theo tháng để tính cước; giữ lại cả khi website đã xoá.
CREATE TABLE usage_monthly (
    site_id uuid NOT NULL,
    month date NOT NULL,
    org_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    requests bigint NOT NULL,
    blocked bigint NOT NULL,
    challenged bigint NOT NULL,
    bytes_out bigint NOT NULL,
    PRIMARY KEY (site_id, month)
);
CREATE INDEX ON usage_monthly (org_id, month);
INSERT INTO usage_monthly
    SELECT m.site_id, date_trunc('month', m.minute AT TIME ZONE 'UTC')::date, s.org_id,
           sum(m.requests), sum(m.blocked), sum(m.challenged), sum(m.bytes_out)
    FROM stats_minute m JOIN sites s ON s.id = m.site_id GROUP BY 1, 2, 3;

CREATE INDEX ON events (client_ip, ts DESC);

UPDATE plans SET features = array_append(features, 'threat_intel')
    WHERE 'bot_protection' = ANY(features) AND NOT 'threat_intel' = ANY(features);
