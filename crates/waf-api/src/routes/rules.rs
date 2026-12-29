//! Quy tắc tuỳ chỉnh, danh sách IP, giới hạn tần suất.

use super::{name, List, Page};
use crate::{auth::*, error::*, state::App};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::types::Json as Db;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use waf_types::{Condition, IpListKind, LimitAction, RuleAction};

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(update, remove))
        .routes(routes!(list_ips, add_ips))
        .routes(routes!(remove_ip))
        .routes(routes!(list_limits, create_limit))
        .routes(routes!(update_limit, remove_limit))
}

/// Tên snake_case của enum như lưu trong DB.
pub fn tag<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Xác định tổ chức sở hữu quy tắc: theo website nếu có, ngược lại theo `org_id`.
async fn owner(app: &App, a: &Actor, org: Option<Uuid>, site: Option<Uuid>) -> ApiResult<OrgRef> {
    match site {
        Some(s) => a.site(&app.db, s).await,
        None => a.org(&app.db, org.unwrap_or(a.org_id)).await,
    }
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Rule {
    id: Uuid,
    org_id: Uuid,
    org_name: String,
    org_kind: String,
    /// `null`: áp dụng cho mọi website của tổ chức và cấp dưới.
    site_id: Option<Uuid>,
    site_name: Option<String>,
    name: String,
    enabled: bool,
    priority: i32,
    #[schema(value_type = RuleAction)]
    action: String,
    #[schema(value_type = Vec<Condition>)]
    conditions: Db<Vec<Condition>>,
    expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

const RULE_SQL: &str = "SELECT r.*, o.name AS org_name, o.kind AS org_kind, s.name AS site_name FROM rules r JOIN organizations o ON o.id = r.org_id LEFT JOIN sites s ON s.id = r.site_id";

/// Danh sách quy tắc. Quy tắc nền tảng chạy trước, rồi đại lý, rồi khách hàng; trong mỗi cấp theo `priority`.
#[utoipa::path(get, path = "/rules", tag = "Quy tắc", params(List), responses((status = 200, body = Page<Rule>)))]
async fn list(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Page<Rule>>> {
    a.need("rules.read")?;
    let w = format!("WHERE {} AND ($3::uuid IS NULL OR o.id = $3) AND ($4::uuid IS NULL OR r.site_id = $4) AND ($5::text IS NULL OR r.name ILIKE $5)", scope("$1", "$2"));
    let rows = sqlx::query_as(&format!("{RULE_SQL} {w} ORDER BY CASE o.kind WHEN 'platform' THEN 0 WHEN 'reseller' THEN 1 ELSE 2 END, o.name, r.priority, r.created_at LIMIT $6 OFFSET $7"))
        .bind(a.org_id).bind(a.is_platform()).bind(l.org_id).bind(l.site_id).bind(l.like()).bind(l.per_page()).bind(l.offset())
        .fetch_all(&app.db)
        .await?;
    let total = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM rules r JOIN organizations o ON o.id = r.org_id {w}"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(l.org_id)
    .bind(l.site_id)
    .bind(l.like())
    .fetch_one(&app.db)
    .await?;
    Ok(l.wrap(rows, total))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewRule {
    org_id: Option<Uuid>,
    site_id: Option<Uuid>,
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    /// Số nhỏ chạy trước, 1-100000.
    #[serde(default = "hundred")]
    priority: i32,
    action: RuleAction,
    /// Mọi điều kiện phải cùng khớp.
    conditions: Vec<Condition>,
    expires_at: Option<DateTime<Utc>>,
}

fn yes() -> bool {
    true
}
fn hundred() -> i32 {
    100
}

/// Biên dịch thử bằng chính engine để lỗi hiện ngay khi lưu.
fn check_rule(nm: &str, action: RuleAction, conditions: &[Condition]) -> ApiResult<()> {
    waf_engine::rules::CompiledRule::compile(waf_types::Rule {
        id: Uuid::nil(),
        name: nm.into(),
        priority: 1,
        action,
        conditions: conditions.to_vec(),
        expires_at: None,
    })
    .map(|_| ())
    .map_err(bad)
}

/// Tạo quy tắc.
#[utoipa::path(post, path = "/rules", tag = "Quy tắc", request_body = NewRule, responses((status = 201, body = Rule), (status = 402, body = Problem), (status = 422, body = Problem)))]
async fn create(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<NewRule>,
) -> ApiResult<(StatusCode, Json<Rule>)> {
    a.need("rules.write")?;
    let org = owner(&app, &a, b.org_id, b.site_id).await?;
    org.feature("custom_rules")?;
    let nm = name(&b.name)?;
    check_rule(&nm, b.action, &b.conditions)?;
    if b.action == RuleAction::Challenge {
        org.feature("bot_protection")?;
    }
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org.id)
        .execute(&mut *tx)
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM rules WHERE org_id = $1")
        .bind(org.id)
        .fetch_one(&mut *tx)
        .await?;
    if let Some(m) = org.max_rules.filter(|m| n >= *m as i64) {
        return Err(ApiError::Quota(format!(
            "Đã đạt giới hạn {m} quy tắc của gói"
        )));
    }
    let id: Uuid = sqlx::query_scalar("INSERT INTO rules (org_id, site_id, name, enabled, priority, action, conditions, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id")
        .bind(org.id).bind(b.site_id).bind(&nm).bind(b.enabled).bind(b.priority).bind(tag(&b.action)).bind(Db(&b.conditions)).bind(b.expires_at)
        .fetch_one(&mut *tx)
        .await?;
    audit(
        &mut *tx,
        &a,
        org.id,
        "rule.create",
        &nm,
        json!({ "id": id, "site_id": b.site_id, "action": b.action, "conditions": b.conditions }),
    )
    .await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(
            sqlx::query_as(&format!("{RULE_SQL} WHERE r.id = $1"))
                .bind(id)
                .fetch_one(&app.db)
                .await?,
        ),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct EditRule {
    name: Option<String>,
    enabled: Option<bool>,
    priority: Option<i32>,
    action: Option<RuleAction>,
    conditions: Option<Vec<Condition>>,
    /// Bỏ trống để giữ nguyên.
    expires_at: Option<DateTime<Utc>>,
}

async fn org_of(app: &App, a: &Actor, table: &str, id: Uuid) -> ApiResult<OrgRef> {
    let org: Uuid = sqlx::query_scalar(&format!("SELECT org_id FROM {table} WHERE id = $1"))
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    a.org(&app.db, org).await
}

/// Cập nhật quy tắc.
#[utoipa::path(patch, path = "/rules/{id}", tag = "Quy tắc", params(("id" = Uuid, Path)), request_body = EditRule, responses((status = 200, body = Rule), (status = 422, body = Problem)))]
async fn update(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<EditRule>,
) -> ApiResult<Json<Rule>> {
    a.need("rules.write")?;
    let org = org_of(&app, &a, "rules", id).await?;
    if let Some(c) = &b.conditions {
        check_rule("x", RuleAction::Block, c)?;
    }
    if b.action == Some(RuleAction::Challenge) {
        org.feature("bot_protection")?;
    }
    let nm: String = sqlx::query_scalar("UPDATE rules SET name = COALESCE($2, name), enabled = COALESCE($3, enabled), priority = COALESCE($4, priority), action = COALESCE($5, action), conditions = COALESCE($6, conditions), expires_at = COALESCE($7, expires_at) WHERE id = $1 RETURNING name")
        .bind(id).bind(b.name.as_deref().map(name).transpose()?).bind(b.enabled).bind(b.priority).bind(b.action.as_ref().map(tag)).bind(b.conditions.as_ref().map(Db)).bind(b.expires_at)
        .fetch_one(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        org.id,
        "rule.update",
        nm,
        json!({ "id": id, "enabled": b.enabled, "action": b.action, "conditions": b.conditions }),
    )
    .await?;
    Ok(Json(
        sqlx::query_as(&format!("{RULE_SQL} WHERE r.id = $1"))
            .bind(id)
            .fetch_one(&app.db)
            .await?,
    ))
}

/// Xoá quy tắc.
#[utoipa::path(delete, path = "/rules/{id}", tag = "Quy tắc", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    a.need("rules.write")?;
    let org = org_of(&app, &a, "rules", id).await?;
    let nm: String = sqlx::query_scalar("DELETE FROM rules WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, org.id, "rule.delete", nm, json!({ "id": id })).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct IpEntry {
    id: Uuid,
    org_id: Uuid,
    org_name: String,
    site_id: Option<Uuid>,
    site_name: Option<String>,
    #[schema(value_type = IpListKind)]
    kind: String,
    #[schema(example = "203.0.113.0/24")]
    net: String,
    note: String,
    expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

/// Danh sách IP cho phép và chặn. `q` tìm theo ghi chú hoặc IP nằm trong dải.
#[utoipa::path(get, path = "/ip-entries", tag = "Quy tắc", params(List), responses((status = 200, body = Page<IpEntry>)))]
async fn list_ips(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Page<IpEntry>>> {
    a.need("rules.read")?;
    let ip =
        l.q.as_deref()
            .and_then(|q| q.trim().parse::<std::net::IpAddr>().ok())
            .map(|i| i.to_string());
    let like = if ip.is_some() { None } else { l.like() };
    let w = format!("WHERE {} AND ($3::uuid IS NULL OR o.id = $3) AND ($4::uuid IS NULL OR i.site_id = $4) AND ($5::text IS NULL OR i.note ILIKE $5 OR i.net::text ILIKE $5) AND ($6::text IS NULL OR i.net >>= $6::inet)", scope("$1", "$2"));
    let rows = sqlx::query_as(&format!("SELECT i.id, i.org_id, o.name AS org_name, i.site_id, s.name AS site_name, i.kind, i.net::text AS net, i.note, i.expires_at, i.created_at FROM ip_entries i JOIN organizations o ON o.id = i.org_id LEFT JOIN sites s ON s.id = i.site_id {w} ORDER BY i.created_at DESC, i.net LIMIT $7 OFFSET $8"))
        .bind(a.org_id).bind(a.is_platform()).bind(l.org_id).bind(l.site_id).bind(&like).bind(&ip).bind(l.per_page()).bind(l.offset())
        .fetch_all(&app.db)
        .await?;
    let total = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM ip_entries i JOIN organizations o ON o.id = i.org_id {w}"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(l.org_id)
    .bind(l.site_id)
    .bind(&like)
    .bind(&ip)
    .fetch_one(&app.db)
    .await?;
    Ok(l.wrap(rows, total))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewIps {
    org_id: Option<Uuid>,
    site_id: Option<Uuid>,
    kind: IpListKind,
    /// IP hoặc CIDR, tối đa 1000 mỗi lần.
    #[schema(example = json!(["203.0.113.7", "2001:db8::/48"]))]
    nets: Vec<String>,
    #[serde(default)]
    note: String,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
struct Added {
    /// Số mục mới hoặc được cập nhật ghi chú/thời hạn.
    saved: u64,
}

const MAX_IPS: i64 = 10_000;

/// Thêm nhiều IP cùng lúc; mục trùng được cập nhật ghi chú và thời hạn.
#[utoipa::path(post, path = "/ip-entries", tag = "Quy tắc", request_body = NewIps, responses((status = 201, body = Added), (status = 422, body = Problem)))]
async fn add_ips(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<NewIps>,
) -> ApiResult<(StatusCode, Json<Added>)> {
    a.need("rules.write")?;
    let org = owner(&app, &a, b.org_id, b.site_id).await?;
    if b.nets.is_empty() || b.nets.len() > 1000 {
        return Err(bad("Mỗi lần thêm từ 1 đến 1000 IP"));
    }
    let mut nets = b
        .nets
        .iter()
        .map(|n| waf_engine::rules::parse_net(n))
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad)?;
    if b.kind == IpListKind::Deny && nets.iter().any(|n| n.prefix_len() == 0) {
        return Err(bad("Không thể chặn toàn bộ Internet"));
    }
    nets.sort();
    nets.dedup();
    let nets: Vec<String> = nets.iter().map(|n| n.to_string()).collect();
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org.id)
        .execute(&mut *tx)
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ip_entries WHERE org_id = $1")
        .bind(org.id)
        .fetch_one(&mut *tx)
        .await?;
    if n + nets.len() as i64 > MAX_IPS {
        return Err(ApiError::Quota(format!(
            "Mỗi tổ chức tối đa {MAX_IPS} mục IP"
        )));
    }
    let saved = sqlx::query("INSERT INTO ip_entries (org_id, site_id, kind, net, note, expires_at) SELECT $1, $2, $3, x::cidr, $5, $6 FROM unnest($4::text[]) x ON CONFLICT (org_id, site_id, kind, net) DO UPDATE SET note = EXCLUDED.note, expires_at = EXCLUDED.expires_at")
        .bind(org.id).bind(b.site_id).bind(tag(&b.kind)).bind(&nets).bind(b.note.chars().take(300).collect::<String>()).bind(b.expires_at)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    audit(&mut *tx, &a, org.id, "ip.add", format!("{} mục", nets.len()), json!({ "kind": b.kind, "site_id": b.site_id, "nets": nets.iter().take(20).collect::<Vec<_>>() })).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(Added { saved })))
}

/// Xoá một mục IP.
#[utoipa::path(delete, path = "/ip-entries/{id}", tag = "Quy tắc", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove_ip(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need("rules.write")?;
    let org = org_of(&app, &a, "ip_entries", id).await?;
    let n: String = sqlx::query_scalar("DELETE FROM ip_entries WHERE id = $1 RETURNING net::text")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, org.id, "ip.delete", n, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Limit {
    id: Uuid,
    site_id: Uuid,
    name: String,
    enabled: bool,
    path_prefix: String,
    methods: Vec<String>,
    requests: i32,
    window_secs: i32,
    #[schema(value_type = LimitAction)]
    action: String,
    ban_secs: i32,
    created_at: DateTime<Utc>,
}

/// Giới hạn tần suất của website, tính theo IP trên từng gateway.
#[utoipa::path(get, path = "/sites/{id}/rate-limits", tag = "Quy tắc", params(("id" = Uuid, Path)), responses((status = 200, body = Vec<Limit>)))]
async fn list_limits(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<Limit>>> {
    a.need("rules.read")?;
    a.site(&app.db, id).await?;
    Ok(Json(
        sqlx::query_as("SELECT * FROM rate_limits WHERE site_id = $1 ORDER BY created_at")
            .bind(id)
            .fetch_all(&app.db)
            .await?,
    ))
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct LimitInput {
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "slash")]
    path_prefix: String,
    /// Bỏ trống để áp dụng mọi phương thức.
    #[serde(default)]
    methods: Vec<String>,
    requests: i32,
    /// 1-3600 giây.
    window_secs: i32,
    action: LimitAction,
    /// Thời gian cấm khi `action` là `ban`.
    #[serde(default = "ban")]
    ban_secs: i32,
}

fn slash() -> String {
    "/".into()
}
fn ban() -> i32 {
    600
}

fn check_limit(org: &OrgRef, b: &mut LimitInput) -> ApiResult<()> {
    org.feature("rate_limiting")?;
    if b.action == LimitAction::Challenge {
        org.feature("bot_protection")?;
    }
    if !b.path_prefix.starts_with('/') || b.path_prefix.len() > 500 {
        return Err(bad("Đường dẫn cần bắt đầu bằng /"));
    }
    b.methods
        .iter_mut()
        .for_each(|m| *m = m.trim().to_ascii_uppercase());
    if b.methods.iter().any(|m| {
        !matches!(
            m.as_str(),
            "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
        )
    }) {
        return Err(bad("Phương thức HTTP không hợp lệ"));
    }
    b.name = name(&b.name)?;
    Ok(())
}

/// Thêm giới hạn tần suất.
#[utoipa::path(post, path = "/sites/{id}/rate-limits", tag = "Quy tắc", params(("id" = Uuid, Path)), request_body = LimitInput, responses((status = 201, body = Limit), (status = 422, body = Problem)))]
async fn create_limit(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(mut b): Body<LimitInput>,
) -> ApiResult<(StatusCode, Json<Limit>)> {
    a.need("rules.write")?;
    let org = a.site(&app.db, id).await?;
    check_limit(&org, &mut b)?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM sites WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM rate_limits WHERE site_id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if n >= 50 {
        return Err(bad("Mỗi website tối đa 50 giới hạn"));
    }
    let r = sqlx::query_as("INSERT INTO rate_limits (site_id, name, enabled, path_prefix, methods, requests, window_secs, action, ban_secs) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *")
        .bind(id).bind(&b.name).bind(b.enabled).bind(&b.path_prefix).bind(&b.methods).bind(b.requests).bind(b.window_secs).bind(tag(&b.action)).bind(b.ban_secs)
        .fetch_one(&mut *tx)
        .await?;
    audit(&mut *tx, &a, org.id, "ratelimit.create", &b.name, json!(b)).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(r)))
}

/// Thay toàn bộ thông số giới hạn.
#[utoipa::path(put, path = "/sites/{id}/rate-limits/{limit_id}", tag = "Quy tắc", params(("id" = Uuid, Path), ("limit_id" = Uuid, Path)), request_body = LimitInput, responses((status = 200, body = Limit), (status = 404, body = Problem)))]
async fn update_limit(
    State(app): State<App>,
    a: Actor,
    Path((id, lid)): Path<(Uuid, Uuid)>,
    Body(mut b): Body<LimitInput>,
) -> ApiResult<Json<Limit>> {
    a.need("rules.write")?;
    let org = a.site(&app.db, id).await?;
    check_limit(&org, &mut b)?;
    let r = sqlx::query_as("UPDATE rate_limits SET name=$3, enabled=$4, path_prefix=$5, methods=$6, requests=$7, window_secs=$8, action=$9, ban_secs=$10 WHERE id=$2 AND site_id=$1 RETURNING *")
        .bind(id).bind(lid).bind(&b.name).bind(b.enabled).bind(&b.path_prefix).bind(&b.methods).bind(b.requests).bind(b.window_secs).bind(tag(&b.action)).bind(b.ban_secs)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, org.id, "ratelimit.update", &b.name, json!(b)).await?;
    Ok(Json(r))
}

/// Xoá giới hạn tần suất.
#[utoipa::path(delete, path = "/sites/{id}/rate-limits/{limit_id}", tag = "Quy tắc", params(("id" = Uuid, Path), ("limit_id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove_limit(
    State(app): State<App>,
    a: Actor,
    Path((id, lid)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    a.need("rules.write")?;
    let org = a.site(&app.db, id).await?;
    let nm: String =
        sqlx::query_scalar("DELETE FROM rate_limits WHERE id = $1 AND site_id = $2 RETURNING name")
            .bind(lid)
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    audit(&app.db, &a, org.id, "ratelimit.delete", nm, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}
