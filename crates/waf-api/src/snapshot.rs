//! Dựng cấu hình cho gateway và báo khi có phiên bản mới.

use crate::state::App;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ipnet::IpNet;
use sqlx::types::Json;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::{watch, Mutex};
use uuid::Uuid;
use waf_types::{
    AcmeToken, CertBundle, Condition, GeoPolicy, IpEntry, LbAlgorithm, Policy, RateLimit, Rule,
    SiteConfig, Snapshot, Upstream,
};

type Cached = Option<(i64, Arc<Vec<u8>>)>;

pub struct Snapshots {
    version: watch::Sender<i64>,
    cache: Mutex<Cached>,
}

impl Default for Snapshots {
    fn default() -> Self {
        Self {
            version: watch::channel(0).0,
            cache: Default::default(),
        }
    }
}

/// Theo dõi phiên bản trong cơ sở dữ liệu; hoạt động đúng cả khi chạy nhiều bản control plane.
pub async fn watch_version(app: App) {
    loop {
        match sqlx::query_scalar::<_, i64>("SELECT version FROM config_state")
            .fetch_one(&app.db)
            .await
        {
            Ok(v) => {
                app.snapshots
                    .version
                    .send_if_modified(|c| std::mem::replace(c, v) != v);
            }
            Err(e) => tracing::warn!("đọc phiên bản cấu hình: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
pub fn set_version(app: &App, v: i64) {
    app.snapshots.version.send_replace(v);
}

impl App {
    /// Chờ tới khi phiên bản khác `have`, tối đa `wait`.
    pub async fn wait_version(&self, have: i64, wait: Duration) -> bool {
        let mut rx = self.snapshots.version.subscribe();
        let changed = rx.wait_for(|v| *v != 0 && *v != have);
        tokio::time::timeout(wait, changed)
            .await
            .is_ok_and(|r| r.is_ok())
    }

    pub async fn snapshot_json(&self) -> Result<Arc<Vec<u8>>> {
        let want = *self.snapshots.version.borrow();
        let mut c = self.snapshots.cache.lock().await;
        if let Some((v, j)) = c.as_ref() {
            if *v == want {
                return Ok(j.clone());
            }
        }
        let s = build(self).await?;
        let j = Arc::new(serde_json::to_vec(&s)?);
        *c = Some((s.version, j.clone()));
        Ok(j)
    }

    fn challenge_secret(&self) -> String {
        let mut m = Hmac::<sha2::Sha256>::new_from_slice(self.cfg.secret_key.as_bytes())
            .expect("HMAC nhận mọi độ dài khoá");
        m.update(b"challenge-secret/v1");
        hex::encode(m.finalize().into_bytes())
    }
}

#[derive(sqlx::FromRow)]
struct SiteRow {
    id: Uuid,
    org_id: Uuid,
    parent_id: Option<Uuid>,
    name: String,
    upstreams: Json<Vec<Upstream>>,
    lb: String,
    policy: Json<Policy>,
    domains: Vec<String>,
    suspended: bool,
    allow_private_upstream: bool,
    features: Vec<String>,
    unlimited: bool,
    brand: Option<String>,
}

#[derive(sqlx::FromRow)]
struct RuleRow {
    id: Uuid,
    org_id: Uuid,
    site_id: Option<Uuid>,
    tier: i32,
    name: String,
    action: String,
    conditions: Json<Vec<Condition>>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct IpRow {
    org_id: Uuid,
    site_id: Option<Uuid>,
    kind: String,
    net: String,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct LimitRow {
    id: Uuid,
    site_id: Uuid,
    name: String,
    path_prefix: String,
    methods: Vec<String>,
    requests: i32,
    window_secs: i32,
    action: String,
    ban_secs: i32,
}

/// Chuyển chuỗi trong DB sang enum serde dạng snake_case.
pub fn parse_enum<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    Ok(serde_json::from_value(serde_json::Value::String(s.into()))?)
}

/// Chứng chỉ `san` có bao phủ `domain` không (`domain` có thể là wildcard).
pub fn covers(san: &str, domain: &str) -> bool {
    san.eq_ignore_ascii_case(domain)
        || san.strip_prefix("*.").is_some_and(|p| {
            !domain.starts_with("*.")
                && domain
                    .split_once('.')
                    .is_some_and(|(_, d)| d.eq_ignore_ascii_case(p))
        })
}

const TIER: &str = "CASE o.kind WHEN 'platform' THEN 0 WHEN 'reseller' THEN 1 ELSE 2 END";

async fn build(app: &App) -> Result<Snapshot> {
    // REPEATABLE READ: phiên bản và dữ liệu thuộc cùng một thời điểm.
    let mut tx = app.db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&mut *tx)
        .await?;
    let sites: Vec<SiteRow> = sqlx::query_as(
        "SELECT s.id, s.org_id, o.parent_id, s.name, s.upstreams, s.lb, s.policy,
                array_agg(d.domain ORDER BY d.domain) AS domains,
                (o.status <> 'active' OR COALESCE(po.status, 'active') <> 'active') AS suspended,
                o.allow_private_upstream, COALESCE(p.features, '{}') AS features, o.kind = 'platform' AS unlimited,
                CASE WHEN po.kind = 'reseller' AND 'white_label' = ANY(pp.features) THEN po.branding->>'name' END AS brand
         FROM sites s
         JOIN organizations o ON o.id = s.org_id
         LEFT JOIN organizations po ON po.id = o.parent_id
         LEFT JOIN plans p ON p.id = o.plan_id
         LEFT JOIN plans pp ON pp.id = po.plan_id
         JOIN site_domains d ON d.site_id = s.id AND d.verified_at IS NOT NULL
         WHERE s.enabled
         GROUP BY s.id, o.id, po.id, p.id, pp.id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let rules: Vec<RuleRow> = sqlx::query_as(&format!(
        "SELECT r.id, r.org_id, r.site_id, {TIER} AS tier, r.name, r.action, r.conditions, r.expires_at
         FROM rules r JOIN organizations o ON o.id = r.org_id
         WHERE r.enabled AND (r.expires_at IS NULL OR r.expires_at > now()) ORDER BY tier, r.priority, r.created_at"
    ))
    .fetch_all(&mut *tx)
    .await?;
    let ips: Vec<IpRow> = sqlx::query_as(&format!(
        "SELECT i.org_id, i.site_id, i.kind, i.net::text AS net, i.expires_at
         FROM ip_entries i JOIN organizations o ON o.id = i.org_id
         WHERE i.expires_at IS NULL OR i.expires_at > now() ORDER BY {TIER}, i.kind, i.net"
    ))
    .fetch_all(&mut *tx)
    .await?;
    let limits: Vec<LimitRow> =
        sqlx::query_as("SELECT * FROM rate_limits WHERE enabled ORDER BY created_at")
            .fetch_all(&mut *tx)
            .await?;
    let certs: Vec<(Uuid, Vec<String>, String, String)> =
        sqlx::query_as("SELECT org_id, domains, cert_pem, key_sealed FROM certificates WHERE cert_pem <> '' ORDER BY not_after").fetch_all(&mut *tx).await?;
    let acme: Vec<(String, String)> =
        sqlx::query_as("SELECT token, key_authorization FROM acme_challenges")
            .fetch_all(&mut *tx)
            .await?;
    let feeds: Vec<Vec<String>> = sqlx::query_scalar("SELECT nets FROM threat_feeds WHERE enabled")
        .fetch_all(&mut *tx)
        .await?;
    let platform: Uuid = sqlx::query_scalar("SELECT id FROM organizations WHERE kind = 'platform'")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;

    let mut owned: HashMap<Uuid, Vec<String>> = HashMap::new();
    let mut out = Vec::with_capacity(sites.len());
    for s in sites {
        owned
            .entry(s.org_id)
            .or_default()
            .extend(s.domains.iter().cloned());
        let has = |f: &str| s.unlimited || s.features.iter().any(|x| x == f);
        // Quy tắc áp dụng: của chính site, hoặc cấp tổ chức của site / đại lý / nền tảng.
        let applies = |org: Uuid, site: Option<Uuid>| match site {
            Some(id) => id == s.id,
            None => org == s.org_id || Some(org) == s.parent_id || org == platform,
        };
        let mut policy = s.policy.0.clone();
        // Tính năng ngoài gói bị tắt ngay cả khi từng được cấu hình trước khi hạ gói.
        if !has("bot_protection") {
            policy.bot_challenge = false;
            policy.under_attack = false;
            policy.bots = Default::default();
        }
        policy.threat_intel &= has("threat_intel");
        if !has("geo_blocking") {
            policy.geo = GeoPolicy::default();
        }
        let mut rs = Vec::new();
        for (i, r) in rules
            .iter()
            .filter(|r| applies(r.org_id, r.site_id) && (r.tier < 2 || has("custom_rules")))
            .enumerate()
        {
            rs.push(Rule {
                id: r.id,
                name: r.name.clone(),
                // Thứ tự đã tính cả cấp tổ chức nên dùng chỉ số thay cho priority gốc.
                priority: i as i32,
                action: parse_enum(&r.action)?,
                conditions: r.conditions.0.clone(),
                expires_at: r.expires_at,
            });
        }
        let mut ip_entries = Vec::new();
        for i in ips.iter().filter(|i| applies(i.org_id, i.site_id)) {
            ip_entries.push(IpEntry {
                kind: parse_enum(&i.kind)?,
                net: i.net.parse::<IpNet>().context("cidr")?,
                expires_at: i.expires_at,
            });
        }
        let mut rate_limits = Vec::new();
        for l in limits
            .iter()
            .filter(|l| l.site_id == s.id && has("rate_limiting"))
        {
            rate_limits.push(RateLimit {
                id: l.id,
                name: l.name.clone(),
                path_prefix: l.path_prefix.clone(),
                methods: l.methods.clone(),
                requests: l.requests as u32,
                window_secs: l.window_secs as u32,
                action: parse_enum(&l.action)?,
                ban_secs: l.ban_secs as u32,
            });
        }
        out.push(SiteConfig {
            id: s.id,
            org_id: s.org_id,
            name: s.name,
            domains: s.domains,
            upstreams: s.upstreams.0,
            lb: parse_enum::<LbAlgorithm>(&s.lb)?,
            policy,
            suspended: s.suspended,
            allow_private_upstream: s.allow_private_upstream,
            rules: rs,
            ip_entries,
            rate_limits,
            brand: s
                .brand
                .filter(|b| !b.is_empty())
                .unwrap_or_else(|| "HiTechCloud WAF".into()),
        });
    }
    // Chỉ gắn chứng chỉ cho tên miền đã xác minh của chính tổ chức sở hữu chứng chỉ.
    let mut bundles = Vec::new();
    for (org, sans, cert_pem, sealed) in certs {
        let domains: Vec<String> = owned
            .get(&org)
            .into_iter()
            .flatten()
            .filter(|d| sans.iter().any(|s| covers(s, d)))
            .cloned()
            .collect();
        if domains.is_empty() {
            continue;
        }
        match app
            .tls_box
            .open(&sealed)
            .and_then(|k| Ok(String::from_utf8(k)?))
        {
            Ok(key_pem) => bundles.push(CertBundle {
                domains,
                cert_pem,
                key_pem,
            }),
            Err(e) => tracing::error!(?domains, "không giải mã được khoá riêng: {e}"),
        }
    }
    let threat = out.iter().any(|s| s.policy.threat_intel);
    Ok(Snapshot {
        version,
        challenge_secret: app.challenge_secret(),
        sites: out,
        certs: bundles,
        acme: acme
            .into_iter()
            .map(|(token, key_authorization)| AcmeToken {
                token,
                key_authorization,
            })
            .collect(),
        // Không gửi khi chưa website nào dùng để cấu hình gọn.
        threat_nets: if threat {
            feeds
                .iter()
                .flatten()
                .filter_map(|n| n.parse().ok())
                .collect()
        } else {
            Vec::new()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::covers;

    #[test]
    fn san_coverage() {
        assert!(covers("*.a.vn", "x.a.vn") && covers("*.a.vn", "*.a.vn") && covers("a.vn", "A.vn"));
        assert!(
            !covers("*.a.vn", "a.vn")
                && !covers("*.a.vn", "x.y.a.vn")
                && !covers("x.a.vn", "*.a.vn")
        );
    }
}
