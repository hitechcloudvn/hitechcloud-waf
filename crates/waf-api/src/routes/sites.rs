use super::{name, List, Page};
use crate::{auth::*, error::*, state::App};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{types::Json as Db, PgConnection};
use std::net::IpAddr;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use waf_types::{net::is_public_ip, BotAction, GeoMode, LbAlgorithm, Policy, Upstream};

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(get_one, update, remove))
        .routes(routes!(add_domain))
        .routes(routes!(remove_domain))
        .routes(routes!(verify_domain))
}

/// Chuẩn hoá tên miền, chuyển tên miền tiếng Việt sang punycode.
pub fn domain(s: &str) -> ApiResult<String> {
    let s = s.trim().trim_end_matches('.');
    let err = || {
        bad(format!(
            "Tên miền không hợp lệ: {}",
            s.chars().take(100).collect::<String>()
        ))
    };
    let Ok(url::Host::Domain(d)) = url::Host::parse(s) else {
        return Err(err());
    };
    let ok = d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(d)
    } else {
        Err(err())
    }
}

/// Như [`domain`] nhưng cho phép `*.` ở đầu.
pub fn site_domain(s: &str) -> ApiResult<String> {
    match s.trim().strip_prefix("*.") {
        Some(p) => Ok(format!("*.{}", domain(p)?)),
        None => domain(s),
    }
}

/// Giá trị TXT gắn với tổ chức: mỗi tổ chức có mã riêng cho cùng một tên miền.
fn txt_value(app: &App, org: Uuid, domain: &str) -> String {
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(app.cfg.secret_key.as_bytes())
        .expect("HMAC nhận mọi độ dài khoá");
    m.update(format!("domain-verify/v1/{org}/{domain}").as_bytes());
    format!(
        "hwaf-verify={}",
        &hex::encode(m.finalize().into_bytes())[..40]
    )
}

fn txt_name(domain: &str) -> String {
    format!("_hwaf-verify.{}", domain.trim_start_matches("*."))
}

#[derive(Serialize, ToSchema)]
struct Domain {
    id: Uuid,
    domain: String,
    verified_at: Option<DateTime<Utc>>,
    /// Bản ghi TXT cần tạo để xác minh quyền sở hữu.
    txt_name: String,
    txt_value: String,
}

#[derive(Serialize, ToSchema)]
struct Site {
    id: Uuid,
    org_id: Uuid,
    org_name: String,
    name: String,
    enabled: bool,
    upstreams: Vec<Upstream>,
    lb: LbAlgorithm,
    policy: Policy,
    domains: Vec<Domain>,
    /// Số request và số bị chặn trong 24 giờ qua.
    requests_24h: i64,
    blocked_24h: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

/// `(id, tên miền, thời điểm xác minh)`
type DomainTuple = (Uuid, String, Option<DateTime<Utc>>);

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    org_id: Uuid,
    org_name: String,
    name: String,
    enabled: bool,
    upstreams: Db<Vec<Upstream>>,
    lb: String,
    policy: Db<Policy>,
    domains: Db<Vec<DomainTuple>>,
    requests_24h: i64,
    blocked_24h: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

const SQL: &str = "SELECT s.id, s.org_id, o.name AS org_name, s.name, s.enabled, s.upstreams, s.lb, s.policy, s.created_at, s.updated_at,
    COALESCE((SELECT jsonb_agg(jsonb_build_array(d.id, d.domain, d.verified_at) ORDER BY d.created_at) FROM site_domains d WHERE d.site_id = s.id), '[]') AS domains,
    COALESCE(t.requests, 0)::bigint AS requests_24h, COALESCE(t.blocked, 0)::bigint AS blocked_24h
    FROM sites s JOIN organizations o ON o.id = s.org_id
    LEFT JOIN LATERAL (SELECT sum(requests) AS requests, sum(blocked) AS blocked FROM stats_minute m WHERE m.site_id = s.id AND m.minute > now() - interval '24 hours') t ON true";

impl Row {
    fn into_site(self, app: &App) -> Site {
        let org = self.org_id;
        Site {
            id: self.id,
            org_id: org,
            org_name: self.org_name,
            name: self.name,
            enabled: self.enabled,
            upstreams: self.upstreams.0,
            lb: crate::snapshot::parse_enum(&self.lb).unwrap_or_default(),
            policy: self.policy.0,
            domains: self
                .domains
                .0
                .into_iter()
                .map(|(id, d, verified_at)| Domain {
                    id,
                    txt_name: txt_name(&d),
                    txt_value: txt_value(app, org, &d),
                    domain: d,
                    verified_at,
                })
                .collect(),
            requests_24h: self.requests_24h,
            blocked_24h: self.blocked_24h,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Danh sách website trong phạm vi.
#[utoipa::path(get, path = "/sites", tag = "Website", params(List), responses((status = 200, body = Page<Site>)))]
async fn list(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Page<Site>>> {
    a.need("sites.read")?;
    let w = format!("WHERE {} AND ($3::uuid IS NULL OR o.id = $3 OR o.parent_id = $3) AND ($4::text IS NULL OR s.name ILIKE $4 OR EXISTS (SELECT 1 FROM site_domains d WHERE d.site_id = s.id AND d.domain ILIKE $4))", scope("$1", "$2"));
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "{SQL} {w} ORDER BY s.created_at DESC LIMIT $5 OFFSET $6"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(l.org_id)
    .bind(l.like())
    .bind(l.per_page())
    .bind(l.offset())
    .fetch_all(&app.db)
    .await?;
    let total = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM sites s JOIN organizations o ON o.id = s.org_id {w}"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(l.org_id)
    .bind(l.like())
    .fetch_one(&app.db)
    .await?;
    Ok(l.wrap(rows.into_iter().map(|r| r.into_site(&app)).collect(), total))
}

async fn load(app: &App, id: Uuid) -> ApiResult<Json<Site>> {
    let r: Row = sqlx::query_as(&format!("{SQL} WHERE s.id = $1"))
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    Ok(Json(r.into_site(app)))
}

/// Chi tiết website.
#[utoipa::path(get, path = "/sites/{id}", tag = "Website", params(("id" = Uuid, Path)), responses((status = 200, body = Site), (status = 404, body = Problem)))]
async fn get_one(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<Json<Site>> {
    a.need("sites.read")?;
    a.site(&app.db, id).await?;
    load(&app, id).await
}

fn check_upstreams(org: &OrgRef, us: &mut [Upstream]) -> ApiResult<()> {
    if us.is_empty() || us.len() > 20 {
        return Err(bad("Cần từ 1 đến 20 máy chủ gốc"));
    }
    for u in us {
        u.host = u.host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if u.port == 0 {
            return Err(bad("Cổng máy chủ gốc không hợp lệ"));
        }
        match u.host.parse::<IpAddr>() {
            Ok(ip) if !org.allow_private_upstream && !is_public_ip(ip) => {
                return Err(bad(format!("{ip} là địa chỉ nội bộ. Liên hệ nhà cung cấp nếu cần dùng máy chủ gốc trong mạng riêng")));
            }
            Ok(_) => {}
            // Tên một nhãn (localhost, tên dịch vụ Docker) chỉ có nghĩa trong mạng nội bộ.
            Err(_) if org.allow_private_upstream && !u.host.contains('.') => {
                if u.host.is_empty()
                    || !u
                        .host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return Err(bad("Địa chỉ máy chủ gốc không hợp lệ"));
                }
            }
            Err(_) => u.host = domain(&u.host)?,
        }
        if let Some(s) = u.sni.take().filter(|s| !s.trim().is_empty()) {
            u.sni = Some(domain(&s)?);
        }
    }
    Ok(())
}

fn check_policy(org: &OrgRef, p: &Policy) -> ApiResult<()> {
    p.validate().map_err(bad)?;
    let b = &p.bots;
    if p.under_attack
        || p.bot_challenge
        || b.verify_search_bots
        || b.ai_crawlers != BotAction::Allow
        || b.scrapers != BotAction::Allow
    {
        org.feature("bot_protection")?;
    }
    if p.geo.mode != GeoMode::Off {
        org.feature("geo_blocking")?;
    }
    if p.threat_intel {
        org.feature("threat_intel")?;
    }
    Ok(())
}

/// Khoá tổ chức (và đại lý cha) rồi kiểm tra hạn mức website.
async fn check_site_quota(tx: &mut PgConnection, org: &OrgRef) -> ApiResult<()> {
    for id in org.parent_id.into_iter().chain([org.id]) {
        sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let (n, max): (i64, Option<i32>) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM sites s JOIN organizations c ON c.id = s.org_id WHERE c.id = o.id OR c.parent_id = o.id), p.max_sites
             FROM organizations o LEFT JOIN plans p ON p.id = o.plan_id WHERE o.id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if let Some(m) = max.filter(|m| n >= *m as i64) {
            let who = if id == org.id {
                "của gói"
            } else {
                "của đại lý"
            };
            return Err(ApiError::Quota(format!(
                "Đã đạt giới hạn {m} website {who}"
            )));
        }
    }
    Ok(())
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewSite {
    /// Mặc định là tổ chức của bạn.
    org_id: Option<Uuid>,
    name: String,
    #[schema(example = json!(["shop.example.vn"]))]
    domains: Vec<String>,
    upstreams: Vec<Upstream>,
    #[serde(default)]
    lb: LbAlgorithm,
    #[serde(default)]
    policy: Policy,
}

async fn insert_domain(
    tx: &mut PgConnection,
    site: Uuid,
    d: &str,
    verified: bool,
) -> ApiResult<Uuid> {
    sqlx::query_scalar("INSERT INTO site_domains (site_id, domain, verified_at) VALUES ($1, $2, CASE WHEN $3 THEN now() END) RETURNING id").bind(site).bind(d).bind(verified).fetch_one(tx).await.map_err(|e| match e.into() {
        ApiError::Conflict(_) => ApiError::Conflict(format!("Tên miền {d} đã được thêm trước đó")),
        e => e,
    })
}

/// Tên miền con của tên miền mà chính tổ chức đã xác minh thì không cần xác minh lại.
async fn preverified(db: impl sqlx::PgExecutor<'_>, org: Uuid, d: &str) -> ApiResult<bool> {
    let base = d.trim_start_matches("*.");
    let parents: Vec<String> = base
        .match_indices('.')
        .map(|(i, _)| base[i + 1..].to_owned())
        .filter(|p| p.contains('.'))
        .chain([base.to_owned()])
        .collect();
    // Tên miền đang thuộc tổ chức khác thì vẫn phải xác minh để không chiếm nhầm.
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM site_domains d JOIN sites s ON s.id = d.site_id WHERE s.org_id = $1 AND d.verified_at IS NOT NULL AND ltrim(d.domain, '*.') = ANY($2))
            AND NOT EXISTS (SELECT 1 FROM site_domains WHERE domain = $3 AND verified_at IS NOT NULL)",
    )
    .bind(org)
    .bind(parents)
    .bind(d)
    .fetch_one(db)
    .await?)
}

/// Thêm website. Lưu lượng chỉ được phục vụ sau khi xác minh tên miền.
#[utoipa::path(post, path = "/sites", tag = "Website", request_body = NewSite, responses((status = 201, body = Site), (status = 402, body = Problem), (status = 422, body = Problem)))]
async fn create(
    State(app): State<App>,
    a: Actor,
    Body(mut b): Body<NewSite>,
) -> ApiResult<(StatusCode, Json<Site>)> {
    a.need("sites.write")?;
    let org = a.org(&app.db, b.org_id.unwrap_or(a.org_id)).await?;
    let nm = name(&b.name)?;
    if b.domains.is_empty() || b.domains.len() > 50 {
        return Err(bad("Cần từ 1 đến 50 tên miền"));
    }
    let mut domains = b
        .domains
        .iter()
        .map(|d| site_domain(d))
        .collect::<ApiResult<Vec<_>>>()?;
    domains.sort();
    domains.dedup();
    check_upstreams(&org, &mut b.upstreams)?;
    check_policy(&org, &b.policy)?;
    let mut tx = app.db.begin().await?;
    check_site_quota(&mut tx, &org).await?;
    let id: Uuid = sqlx::query_scalar("INSERT INTO sites (org_id, name, upstreams, lb, policy) VALUES ($1,$2,$3,$4,$5) RETURNING id")
        .bind(org.id).bind(&nm).bind(Db(&b.upstreams)).bind(lb_str(b.lb)).bind(Db(&b.policy))
        .fetch_one(&mut *tx)
        .await?;
    for d in &domains {
        let ok = preverified(&mut *tx, org.id, d).await?;
        insert_domain(&mut tx, id, d, ok).await?;
    }
    audit(
        &mut *tx,
        &a,
        org.id,
        "site.create",
        &nm,
        json!({ "id": id, "domains": domains, "upstreams": b.upstreams }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, load(&app, id).await?))
}

fn lb_str(l: LbAlgorithm) -> &'static str {
    match l {
        LbAlgorithm::RoundRobin => "round_robin",
        LbAlgorithm::IpHash => "ip_hash",
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct EditSite {
    name: Option<String>,
    enabled: Option<bool>,
    upstreams: Option<Vec<Upstream>>,
    lb: Option<LbAlgorithm>,
    /// Thay toàn bộ chính sách; trường bỏ trống nhận giá trị mặc định.
    policy: Option<Policy>,
}

/// Cập nhật website. Gateway áp dụng trong khoảng một giây.
#[utoipa::path(patch, path = "/sites/{id}", tag = "Website", params(("id" = Uuid, Path)), request_body = EditSite, responses((status = 200, body = Site), (status = 422, body = Problem)))]
async fn update(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(mut b): Body<EditSite>,
) -> ApiResult<Json<Site>> {
    a.need("sites.write")?;
    let org = a.site(&app.db, id).await?;
    if let Some(u) = &mut b.upstreams {
        check_upstreams(&org, u)?;
    }
    if let Some(p) = &b.policy {
        check_policy(&org, p)?;
    }
    let nm: String = sqlx::query_scalar(
        "UPDATE sites SET name = COALESCE($2, name), enabled = COALESCE($3, enabled), upstreams = COALESCE($4, upstreams), lb = COALESCE($5, lb), policy = COALESCE($6, policy), updated_at = now() WHERE id = $1 RETURNING name",
    )
    .bind(id).bind(b.name.as_deref().map(name).transpose()?).bind(b.enabled).bind(b.upstreams.as_ref().map(Db)).bind(b.lb.map(lb_str)).bind(b.policy.as_ref().map(Db))
    .fetch_one(&app.db)
    .await?;
    audit(
        &app.db,
        &a,
        org.id,
        "site.update",
        nm,
        json!({ "id": id, "enabled": b.enabled, "upstreams": b.upstreams, "policy": b.policy }),
    )
    .await?;
    load(&app, id).await
}

/// Xoá website cùng quy tắc, sự kiện và thống kê.
#[utoipa::path(delete, path = "/sites/{id}", tag = "Website", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    a.need("sites.write")?;
    let org = a.site(&app.db, id).await?;
    let nm: String = sqlx::query_scalar("DELETE FROM sites WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, org.id, "site.delete", nm, json!({ "id": id })).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
struct NewDomain {
    #[schema(example = "*.example.vn")]
    domain: String,
}

/// Thêm tên miền vào website.
#[utoipa::path(post, path = "/sites/{id}/domains", tag = "Website", params(("id" = Uuid, Path)), request_body = NewDomain, responses((status = 201, body = Site), (status = 409, body = Problem)))]
async fn add_domain(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<NewDomain>,
) -> ApiResult<(StatusCode, Json<Site>)> {
    a.need("sites.write")?;
    let org = a.site(&app.db, id).await?;
    let d = site_domain(&b.domain)?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM sites WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM site_domains WHERE site_id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if n >= 50 {
        return Err(bad("Mỗi website tối đa 50 tên miền"));
    }
    let ok = preverified(&mut *tx, org.id, &d).await?;
    insert_domain(&mut tx, id, &d, ok).await?;
    audit(
        &mut *tx,
        &a,
        org.id,
        "site.domain_add",
        &d,
        json!({ "site_id": id }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, load(&app, id).await?))
}

/// Gỡ tên miền.
#[utoipa::path(delete, path = "/sites/{id}/domains/{domain_id}", tag = "Website", params(("id" = Uuid, Path), ("domain_id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove_domain(
    State(app): State<App>,
    a: Actor,
    Path((id, did)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    a.need("sites.write")?;
    let org = a.site(&app.db, id).await?;
    let d: String = sqlx::query_scalar(
        "DELETE FROM site_domains WHERE id = $1 AND site_id = $2 RETURNING domain",
    )
    .bind(did)
    .bind(id)
    .fetch_one(&app.db)
    .await?;
    audit(
        &app.db,
        &a,
        org.id,
        "site.domain_remove",
        d,
        json!({ "site_id": id }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema, Default)]
#[serde(default, deny_unknown_fields)]
struct Verify {
    /// Bỏ qua kiểm tra DNS; cần quyền `domains.override`.
    force: bool,
}

/// Kiểm tra bản ghi TXT và kích hoạt tên miền.
#[utoipa::path(post, path = "/sites/{id}/domains/{domain_id}/verify", tag = "Website", params(("id" = Uuid, Path), ("domain_id" = Uuid, Path)), request_body = Verify, responses((status = 200, body = Site), (status = 409, body = Problem), (status = 422, body = Problem)))]
async fn verify_domain(
    State(app): State<App>,
    a: Actor,
    Path((id, did)): Path<(Uuid, Uuid)>,
    Body(b): Body<Verify>,
) -> ApiResult<Json<Site>> {
    a.need("sites.write")?;
    let org = a.site(&app.db, id).await?;
    let d: String =
        sqlx::query_scalar("SELECT domain FROM site_domains WHERE id = $1 AND site_id = $2")
            .bind(did)
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    if b.force {
        a.need("domains.override")?;
    } else {
        let (n, want) = (txt_name(&d), txt_value(&app, org.id, &d));
        let found = lookup_txt(&n)
            .await
            .map_err(|e| bad(format!("Không đọc được bản ghi TXT {n}: {e}")))?;
        if !found.contains(&want) {
            return Err(bad(format!(
                "Chưa thấy bản ghi TXT {n} có giá trị {want}. DNS có thể cần vài phút để cập nhật"
            )));
        }
    }
    let mut tx = app.db.begin().await?;
    // Chủ sở hữu DNS hiện tại thắng: người vừa xác minh lấy lại tên miền từ tổ chức cũ.
    let taken: Option<Uuid> = sqlx::query_scalar("UPDATE site_domains d SET verified_at = NULL FROM sites s WHERE s.id = d.site_id AND d.domain = $1 AND d.id <> $2 AND d.verified_at IS NOT NULL RETURNING s.org_id").bind(&d).bind(did).fetch_optional(&mut *tx).await?;
    if let Some(prev) = taken {
        // Không ghi danh tính người xác minh: họ thuộc tổ chức khác.
        sqlx::query("INSERT INTO audit_logs (org_id, actor, ip, action, target) VALUES ($1, 'hệ thống', '-', 'site.domain_transferred', $2)").bind(prev).bind(&d).execute(&mut *tx).await?;
    }
    sqlx::query("UPDATE site_domains SET verified_at = now() WHERE id = $1")
        .bind(did)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut *tx,
        &a,
        org.id,
        "site.domain_verify",
        &d,
        json!({ "site_id": id, "force": b.force }),
    )
    .await?;
    tx.commit().await?;
    load(&app, id).await
}

async fn lookup_txt(n: &str) -> anyhow::Result<Vec<String>> {
    let mut b = hickory_resolver::TokioResolver::builder_tokio()?;
    b.options_mut().cache_size = 0;
    let r = b.build().txt_lookup(format!("{n}.")).await;
    match r {
        Ok(l) => Ok(l
            .iter()
            .map(|t| {
                t.txt_data()
                    .iter()
                    .map(|p| String::from_utf8_lossy(p))
                    .collect::<String>()
            })
            .collect()),
        Err(e) if e.is_no_records_found() || e.is_nx_domain() => Ok(vec![]),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert_eq!(domain(" Shop.Example.VN. ").unwrap(), "shop.example.vn");
        assert_eq!(domain("tiếngviệt.vn").unwrap(), "xn--tingvit-5t4cyc.vn");
        assert_eq!(site_domain("*.a.vn").unwrap(), "*.a.vn");
        for x in [
            "",
            "localhost",
            "1.2.3.4",
            "a..vn",
            "-a.vn",
            "a b.vn",
            "a.vn/x",
            "*.*.vn",
            "a_b.vn",
            "http://a.vn",
        ] {
            assert!(site_domain(x).is_err(), "{x}");
        }
    }

    #[test]
    fn upstream_rejects_private() {
        let mk = |h: &str| {
            vec![Upstream {
                host: h.into(),
                port: 80,
                tls: false,
                tls_verify: true,
                sni: None,
            }]
        };
        let mut org = OrgRef {
            id: Uuid::nil(),
            parent_id: None,
            kind: "client".into(),
            allow_private_upstream: false,
            features: vec![],
            max_rules: None,
        };
        for h in [
            "127.0.0.1",
            "169.254.169.254",
            "[::1]",
            "localhost",
            "10.0.0.1",
        ] {
            assert!(check_upstreams(&org, &mut mk(h)).is_err(), "{h}");
        }
        assert!(check_upstreams(&org, &mut mk("1.1.1.1")).is_ok());
        org.allow_private_upstream = true;
        assert!(check_upstreams(&org, &mut mk("backend")).is_ok());
    }
}
