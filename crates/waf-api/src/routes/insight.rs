//! Tra cứu IP, xử lý báo nhầm, mẫu quy tắc và báo cáo mức sử dụng.

use super::rules::tag;
use crate::{auth::*, error::*, state::App};
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::types::Json as Db;
use std::net::IpAddr;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use waf_types::{
    Category, Condition, Exclusion, LimitAction, Policy, RuleAction, RuleField, RuleOp,
};

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(ip_report))
        .routes(routes!(make_exception))
        .routes(routes!(list_templates))
        .routes(routes!(apply_template))
        .routes(routes!(usage))
        .routes(routes!(export_usage))
}

/// Bộ ghi CSV cho Excel: có BOM và vô hiệu hoá ô trông như công thức.
pub struct Csv(String);

impl Csv {
    pub fn new(head: &[&str]) -> Self {
        let mut c = Self("\u{FEFF}".into());
        c.row(head);
        c
    }

    pub fn row(&mut self, cells: &[&str]) {
        for (i, c) in cells.iter().enumerate() {
            if i > 0 {
                self.0.push(',');
            }
            self.0.push('"');
            // Kẻ tấn công điều khiển được URI và User-Agent: `=HYPERLINK(...)` sẽ chạy khi mở bằng Excel.
            if c.starts_with(['=', '+', '-', '@', '\t', '\r']) {
                self.0.push('\'');
            }
            self.0.push_str(&c.replace('"', "\"\""));
            self.0.push('"');
        }
        self.0.push_str("\r\n");
    }

    pub fn response(self, file: &str) -> Response {
        (
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{file}\""),
                ),
            ],
            self.0,
        )
            .into_response()
    }
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct IpCount {
    key: String,
    count: i64,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct IpMatch {
    id: Uuid,
    /// `allow` hoặc `deny`.
    kind: String,
    net: String,
    org_name: String,
    site_name: Option<String>,
    note: String,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
struct IpReport {
    ip: String,
    country: Option<String>,
    /// Số sự kiện còn lưu trong phạm vi của bạn.
    events: i64,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    categories: Vec<IpCount>,
    sites: Vec<IpCount>,
    actions: Vec<IpCount>,
    /// Mục trong danh sách IP bao trùm địa chỉ này.
    entries: Vec<IpMatch>,
    /// Các nguồn dữ liệu IP xấu có địa chỉ này.
    threat_feeds: Vec<String>,
}

/// Số sự kiện, lần đầu, lần cuối, quốc gia.
type IpSummary = (
    i64,
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    Option<String>,
);

/// Hồ sơ một địa chỉ IP: lịch sử sự kiện, danh sách đang áp dụng và nguồn IP xấu.
#[utoipa::path(get, path = "/ips/{ip}", tag = "Sự kiện", params(("ip" = String, Path)), responses((status = 200, body = IpReport), (status = 422, body = Problem)))]
async fn ip_report(
    State(app): State<App>,
    a: Actor,
    Path(ip): Path<String>,
) -> ApiResult<Json<IpReport>> {
    a.need("events.read")?;
    let ip = ip
        .parse::<IpAddr>()
        .map_err(|_| bad("Địa chỉ IP không hợp lệ"))?
        .to_string();
    let w = format!("FROM events e JOIN organizations o ON o.id = e.org_id JOIN sites s ON s.id = e.site_id WHERE e.client_ip = $3::inet AND {}", scope("$1", "$2"));
    let (events, first_seen, last_seen, country): IpSummary = sqlx::query_as(&format!(
        "SELECT count(*), min(e.ts), max(e.ts), max(e.country) {w}"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(&ip)
    .fetch_one(&app.db)
    .await?;
    let mut top = Vec::new();
    for key in ["e.category", "s.name", "e.action"] {
        top.push(
            sqlx::query_as::<_, IpCount>(&format!(
                "SELECT {key} AS key, count(*) AS count {w} GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10"
            ))
            .bind(a.org_id)
            .bind(a.is_platform())
            .bind(&ip)
            .fetch_all(&app.db)
            .await?,
        );
    }
    let entries = if a.can("rules.read") {
        sqlx::query_as(&format!("SELECT i.id, i.kind, i.net::text AS net, o.name AS org_name, s.name AS site_name, i.note, i.expires_at FROM ip_entries i JOIN organizations o ON o.id = i.org_id LEFT JOIN sites s ON s.id = i.site_id
            WHERE i.net >>= $3::inet AND (i.expires_at IS NULL OR i.expires_at > now()) AND {} ORDER BY i.created_at DESC LIMIT 50", scope("$1", "$2")))
            .bind(a.org_id).bind(a.is_platform()).bind(&ip)
            .fetch_all(&app.db)
            .await?
    } else {
        Vec::new()
    };
    let threat_feeds = sqlx::query_scalar("SELECT name FROM threat_feeds WHERE enabled AND EXISTS (SELECT 1 FROM unnest(nets) n WHERE n::inet >>= $1::inet) ORDER BY name")
        .bind(&ip)
        .fetch_all(&app.db)
        .await?;
    let mut top = top.into_iter();
    let mut next = || top.next().unwrap_or_default();
    Ok(Json(IpReport {
        ip,
        country,
        events,
        first_seen,
        last_seen,
        categories: next(),
        sites: next(),
        actions: next(),
        entries,
        threat_feeds,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct ExceptionInput {
    /// Đường dẫn áp dụng; mặc định là đúng đường dẫn của sự kiện. Có thể dùng `*` ở cuối.
    path: Option<String>,
    /// Bỏ qua ở mọi vị trí trong request thay vì chỉ vị trí đã báo.
    #[serde(default)]
    any_location: bool,
    #[serde(default)]
    note: String,
}

/// Tạo ngoại lệ hẹp từ một sự kiện báo nhầm: cùng đường dẫn, cùng nhóm tấn công, cùng vị trí.
#[utoipa::path(post, path = "/events/{id}/exception", tag = "Sự kiện", params(("id" = Uuid, Path)), request_body = ExceptionInput, responses((status = 201, body = Exclusion), (status = 409, body = Problem), (status = 422, body = Problem)))]
async fn make_exception(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<ExceptionInput>,
) -> ApiResult<(StatusCode, Json<Exclusion>)> {
    a.need("rules.write")?;
    let (site, uri, category, location): (Uuid, String, String, String) =
        sqlx::query_as("SELECT site_id, uri, category, location FROM events WHERE id = $1")
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    let org = a.site(&app.db, site).await?;
    let category: Category = crate::snapshot::parse_enum(&category).map_err(|_| {
        bad("Sự kiện này không do engine phát hiện. Hãy sửa quy tắc, danh sách IP hoặc giới hạn đã tạo ra nó")
    })?;
    let e = Exclusion {
        path: match b
            .path
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
        {
            Some(p) => p,
            None => waf_engine::normalize_path(uri.split('?').next().unwrap_or("/")),
        },
        category: Some(category),
        location: (!b.any_location && !location.is_empty()).then_some(location),
        note: b.note.trim().to_owned(),
    };
    let mut tx = app.db.begin().await?;
    let Db(mut policy): Db<Policy> =
        sqlx::query_scalar("SELECT policy FROM sites WHERE id = $1 FOR UPDATE")
            .bind(site)
            .fetch_one(&mut *tx)
            .await?;
    if policy
        .exclusions
        .iter()
        .any(|x| (&x.path, x.category, &x.location) == (&e.path, e.category, &e.location))
    {
        return Err(ApiError::Conflict("Ngoại lệ này đã có".into()));
    }
    policy.exclusions.push(e.clone());
    policy.validate().map_err(bad)?;
    let name: String = sqlx::query_scalar(
        "UPDATE sites SET policy = $2, updated_at = now() WHERE id = $1 RETURNING name",
    )
    .bind(site)
    .bind(Db(&policy))
    .fetch_one(&mut *tx)
    .await?;
    audit(
        &mut *tx,
        &a,
        org.id,
        "site.exception",
        name,
        json!({ "event_id": id, "exclusion": e }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(e)))
}

type RuleSpec = (
    &'static str,
    RuleAction,
    &'static [(RuleField, RuleOp, &'static [&'static str])],
);
/// (tên, tiền tố đường dẫn, phương thức, số request, số giây)
type LimitSpec = (
    &'static str,
    &'static str,
    &'static [&'static str],
    i32,
    i32,
);

struct Template {
    key: &'static str,
    name: &'static str,
    about: &'static str,
    rules: &'static [RuleSpec],
    limits: &'static [LimitSpec],
}

const TEMPLATES: &[Template] = &[
    Template {
        key: "wordpress",
        name: "WordPress",
        about: "Chặn XML-RPC, tệp PHP trong thư mục tải lên và dò mật khẩu trang đăng nhập.",
        rules: &[
            (
                "WordPress: chặn xmlrpc.php",
                RuleAction::Block,
                &[(RuleField::Path, RuleOp::EndsWith, &["/xmlrpc.php"])],
            ),
            (
                "WordPress: chặn PHP trong thư mục tải lên",
                RuleAction::Block,
                &[(
                    RuleField::Path,
                    RuleOp::Regex,
                    &[r"(?i)/wp-content/(uploads|cache)/.*\.(php\d?|phtml|phar)($|/)"],
                )],
            ),
            (
                "WordPress: chặn dò tên người dùng",
                RuleAction::Block,
                &[(
                    RuleField::Query,
                    RuleOp::Regex,
                    &[r"(?i)(^|&)author=\d+"],
                )],
            ),
        ],
        limits: &[("WordPress: đăng nhập", "/wp-login.php", &["POST"], 10, 60)],
    },
    Template {
        key: "laravel",
        name: "Laravel",
        about: "Chặn công cụ gỡ lỗi lộ ra ngoài và giới hạn đăng nhập.",
        rules: &[
            (
                "Laravel: chặn công cụ gỡ lỗi",
                RuleAction::Block,
                &[(
                    RuleField::Path,
                    RuleOp::StartsWith,
                    &["/telescope", "/_debugbar", "/_ignition", "/horizon"],
                )],
            ),
            (
                "Laravel: chặn tệp nội bộ",
                RuleAction::Block,
                &[(
                    RuleField::Path,
                    RuleOp::StartsWith,
                    &["/storage/logs", "/storage/framework", "/artisan", "/bootstrap/cache"],
                )],
            ),
        ],
        limits: &[("Laravel: đăng nhập", "/login", &["POST"], 10, 60)],
    },
    Template {
        key: "api",
        name: "REST API",
        about: "Chỉ nhận phương thức HTTP thông dụng và giới hạn tần suất trên /api.",
        rules: &[(
            "API: chỉ nhận phương thức thông dụng",
            RuleAction::Block,
            &[(
                RuleField::Method,
                RuleOp::NotIn,
                &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            )],
        )],
        limits: &[("API: tần suất chung", "/api", &[], 600, 60)],
    },
    Template {
        key: "login",
        name: "Chống dò mật khẩu",
        about: "Giới hạn số lần gửi form ở các đường dẫn đăng nhập phổ biến.",
        rules: &[],
        limits: &[
            ("Đăng nhập /login", "/login", &["POST"], 10, 60),
            ("Đăng nhập /dang-nhap", "/dang-nhap", &["POST"], 10, 60),
            ("Đăng nhập /api/login", "/api/login", &["POST"], 10, 60),
            ("Đăng nhập /admin", "/admin/login", &["POST"], 10, 60),
        ],
    },
    Template {
        key: "hardening",
        name: "Chặn truy cập bất thường",
        about: "Chặn request không có User-Agent và tệp thực thi trong thư mục nội dung tĩnh. Kiểm tra trước nếu có hệ thống khác gọi vào website.",
        rules: &[
            (
                "Chặn request không có User-Agent",
                RuleAction::Block,
                &[(RuleField::UserAgent, RuleOp::NotExists, &[])],
            ),
            (
                "Chặn tệp thực thi trong thư mục tĩnh",
                RuleAction::Block,
                &[(
                    RuleField::Path,
                    RuleOp::Regex,
                    &[r"(?i)/(uploads?|files?|media|images?|assets|static)/.*\.(php\d?|phtml|phar|jspx?|aspx?|cgi)($|/)"],
                )],
            ),
        ],
        limits: &[],
    },
];

fn conditions(r: &RuleSpec) -> Vec<Condition> {
    r.2.iter()
        .map(|(field, op, values)| Condition {
            field: *field,
            name: None,
            op: *op,
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        })
        .collect()
}

#[derive(Serialize, ToSchema)]
struct TemplateOut {
    #[schema(example = "wordpress")]
    key: &'static str,
    name: &'static str,
    about: &'static str,
    rules: Vec<&'static str>,
    rate_limits: Vec<&'static str>,
}

/// Bộ quy tắc dựng sẵn.
#[utoipa::path(get, path = "/rule-templates", tag = "Quy tắc", responses((status = 200, body = Vec<TemplateOut>)))]
async fn list_templates(a: Actor) -> ApiResult<Json<Vec<TemplateOut>>> {
    a.need("rules.read")?;
    Ok(Json(
        TEMPLATES
            .iter()
            .map(|t| TemplateOut {
                key: t.key,
                name: t.name,
                about: t.about,
                rules: t.rules.iter().map(|r| r.0).collect(),
                rate_limits: t.limits.iter().map(|l| l.0).collect(),
            })
            .collect(),
    ))
}

#[derive(Serialize, ToSchema)]
struct Applied {
    rules: i64,
    rate_limits: i64,
    /// Mục bỏ qua vì website đã có mục cùng tên.
    skipped: i64,
}

/// Thêm bộ quy tắc dựng sẵn vào website. Gọi lại nhiều lần không tạo trùng.
#[utoipa::path(post, path = "/sites/{id}/templates/{key}", tag = "Quy tắc", params(("id" = Uuid, Path), ("key" = String, Path)), responses((status = 200, body = Applied), (status = 402, body = Problem), (status = 404, body = Problem)))]
async fn apply_template(
    State(app): State<App>,
    a: Actor,
    Path((id, key)): Path<(Uuid, String)>,
) -> ApiResult<Json<Applied>> {
    a.need("rules.write")?;
    let t = TEMPLATES
        .iter()
        .find(|t| t.key == key)
        .ok_or(ApiError::NotFound)?;
    let org = a.site(&app.db, id).await?;
    if !t.rules.is_empty() {
        org.feature("custom_rules")?;
    }
    if !t.limits.is_empty() {
        org.feature("rate_limiting")?;
    }
    let mut tx = app.db.begin().await?;
    for q in [
        (
            "SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE",
            org.id,
        ),
        ("SELECT 1 FROM sites WHERE id = $1 FOR UPDATE", id),
    ] {
        sqlx::query(q.0).bind(q.1).execute(&mut *tx).await?;
    }
    let mut out = Applied {
        rules: 0,
        rate_limits: 0,
        skipped: 0,
    };
    for r in t.rules {
        let n = sqlx::query("INSERT INTO rules (org_id, site_id, name, enabled, priority, action, conditions) SELECT $1, $2, $3, true, 100, $4, $5 WHERE NOT EXISTS (SELECT 1 FROM rules WHERE site_id = $2 AND name = $3)")
            .bind(org.id).bind(id).bind(r.0).bind(tag(&r.1)).bind(Db(conditions(r)))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        out.rules += n as i64;
        out.skipped += 1 - n as i64;
    }
    for l in t.limits {
        let n = sqlx::query("INSERT INTO rate_limits (site_id, name, path_prefix, methods, requests, window_secs, action) SELECT $1, $2, $3, $4, $5, $6, $7 WHERE NOT EXISTS (SELECT 1 FROM rate_limits WHERE site_id = $1 AND name = $2)")
            .bind(id).bind(l.0).bind(l.1).bind(l.2).bind(l.3).bind(l.4).bind(tag(&LimitAction::Block))
            .execute(&mut *tx)
            .await?
            .rows_affected();
        out.rate_limits += n as i64;
        out.skipped += 1 - n as i64;
    }
    // Kiểm tra hạn mức sau khi thêm; vượt thì giao dịch bị huỷ trọn vẹn.
    let (rules, limits): (i64, i64) = sqlx::query_as("SELECT (SELECT count(*) FROM rules WHERE org_id = $1), (SELECT count(*) FROM rate_limits WHERE site_id = $2)")
        .bind(org.id).bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(m) = org.max_rules.filter(|m| out.rules > 0 && rules > *m as i64) {
        return Err(ApiError::Quota(format!(
            "Bộ quy tắc này cần thêm {} quy tắc, vượt giới hạn {m} của gói",
            out.rules
        )));
    }
    if limits > 50 {
        return Err(bad("Mỗi website tối đa 50 giới hạn"));
    }
    audit(
        &mut *tx,
        &a,
        org.id,
        "site.template",
        t.name,
        json!({ "site_id": id, "rules": out.rules, "rate_limits": out.rate_limits }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(out))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct Month {
    /// `YYYY-MM` theo giờ UTC; mặc định là tháng này.
    month: Option<String>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct UsageRow {
    org_id: Uuid,
    org_name: String,
    /// `platform`, `reseller` hoặc `client`.
    org_kind: String,
    /// Đại lý quản lý khách hàng này.
    parent_name: Option<String>,
    plan_name: Option<String>,
    price_vnd: Option<i64>,
    sites: i64,
    requests: i64,
    blocked: i64,
    challenged: i64,
    bytes_out: i64,
    /// Hạn mức request mỗi tháng của gói; 0 hoặc trống là không giới hạn.
    monthly_requests: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct UsageReport {
    #[schema(example = "2026-12")]
    month: String,
    data: Vec<UsageRow>,
}

async fn usage_rows(app: &App, a: &Actor, m: Month) -> ApiResult<UsageReport> {
    // Đại lý và nền tảng cần quyền xem tổ chức; khách hàng xem số liệu của chính mình.
    a.need(if a.kind == crate::perm::CLIENT {
        "events.read"
    } else {
        "orgs.read"
    })?;
    let first = match m.month.as_deref().filter(|m| !m.is_empty()) {
        Some(m) => NaiveDate::parse_from_str(&format!("{m}-01"), "%Y-%m-%d")
            .map_err(|_| bad("month cần có dạng YYYY-MM"))?,
        None => {
            let d = Utc::now().date_naive();
            d.with_day(1).unwrap_or(d)
        }
    };
    let data = sqlx::query_as(&format!(
        "SELECT o.id AS org_id, o.name AS org_name, o.kind AS org_kind, po.name AS parent_name, p.name AS plan_name, p.price_vnd::bigint AS price_vnd, p.monthly_requests,
            (SELECT count(*) FROM sites s WHERE s.org_id = o.id) AS sites,
            COALESCE(sum(u.requests), 0)::bigint AS requests, COALESCE(sum(u.blocked), 0)::bigint AS blocked,
            COALESCE(sum(u.challenged), 0)::bigint AS challenged, COALESCE(sum(u.bytes_out), 0)::bigint AS bytes_out
         FROM organizations o LEFT JOIN organizations po ON po.id = o.parent_id LEFT JOIN plans p ON p.id = o.plan_id
         LEFT JOIN usage_monthly u ON u.org_id = o.id AND u.month = $3
         WHERE {} AND (o.kind = 'client' OR o.id = $1 OR u.org_id IS NOT NULL)
         GROUP BY o.id, po.id, p.id ORDER BY po.name NULLS FIRST, requests DESC, o.name",
        scope("$1", "$2")
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(first)
    .fetch_all(&app.db)
    .await?;
    Ok(UsageReport {
        month: first.format("%Y-%m").to_string(),
        data,
    })
}

/// Mức sử dụng theo tháng của từng tổ chức trong phạm vi, dùng để tính cước.
#[utoipa::path(get, path = "/reports/usage", tag = "Báo cáo", params(Month), responses((status = 200, body = UsageReport), (status = 422, body = Problem)))]
async fn usage(
    State(app): State<App>,
    a: Actor,
    Query(m): Query<Month>,
) -> ApiResult<Json<UsageReport>> {
    Ok(Json(usage_rows(&app, &a, m).await?))
}

/// Báo cáo mức sử dụng dạng CSV.
#[utoipa::path(get, path = "/reports/usage/export", tag = "Báo cáo", params(Month), responses((status = 200, body = String, content_type = "text/csv"), (status = 422, body = Problem)))]
async fn export_usage(
    State(app): State<App>,
    a: Actor,
    Query(m): Query<Month>,
) -> ApiResult<Response> {
    let r = usage_rows(&app, &a, m).await?;
    let mut c = Csv::new(&[
        "thang",
        "to_chuc",
        "loai",
        "dai_ly",
        "goi",
        "gia_vnd",
        "website",
        "request",
        "bi_chan",
        "bi_thu_thach",
        "byte_da_truyen",
        "han_muc_request",
    ]);
    let n = |v: Option<i64>| v.map(|v| v.to_string()).unwrap_or_default();
    for x in &r.data {
        c.row(&[
            &r.month,
            &x.org_name,
            &x.org_kind,
            x.parent_name.as_deref().unwrap_or(""),
            x.plan_name.as_deref().unwrap_or(""),
            &n(x.price_vnd),
            &x.sites.to_string(),
            &x.requests.to_string(),
            &x.blocked.to_string(),
            &x.challenged.to_string(),
            &x.bytes_out.to_string(),
            &n(x.monthly_requests),
        ]);
    }
    Ok(c.response(&format!("muc-su-dung-{}.csv", r.month)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_compile() {
        for r in TEMPLATES.iter().flat_map(|t| t.rules) {
            waf_engine::rules::CompiledRule::compile(waf_types::Rule {
                id: Uuid::nil(),
                name: r.0.into(),
                priority: 1,
                action: r.1,
                conditions: conditions(r),
                expires_at: None,
            })
            .unwrap_or_else(|e| panic!("{}: {e}", r.0));
        }
    }

    #[test]
    fn csv_neutralises_formulas() {
        let mut c = Csv::new(&["a", "b"]);
        c.row(&["=HYPERLINK(\"http://x\")", "bình, thường"]);
        assert_eq!(
            c.0,
            "\u{FEFF}\"a\",\"b\"\r\n\"'=HYPERLINK(\"\"http://x\"\")\",\"bình, thường\"\r\n"
        );
    }
}
