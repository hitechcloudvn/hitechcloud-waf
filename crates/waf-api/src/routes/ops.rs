//! Gateway, nhật ký hoạt động, webhook và công cụ kiểm tra request.

use super::{name, List, Page};
use crate::{auth::*, error::*, perm::PLATFORM, state::App};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;
use waf_types::Policy;

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(list_nodes, create_node))
        .routes(routes!(remove_node))
        .routes(routes!(audit_log))
        .routes(routes!(list_hooks, create_hook))
        .routes(routes!(update_hook, remove_hook))
        .routes(routes!(test_hook))
        .routes(routes!(inspect))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Node {
    id: Uuid,
    name: String,
    region: String,
    version: Option<String>,
    config_version: Option<i64>,
    /// Phiên bản cấu hình mới nhất trên control plane.
    latest_version: i64,
    last_ip: Option<String>,
    last_seen_at: Option<DateTime<Utc>>,
    online: bool,
    dropped_events: i64,
    created_at: DateTime<Utc>,
}

const NODE_SQL: &str = "SELECT n.id, n.name, n.region, n.version, n.config_version, c.version AS latest_version, n.last_ip, n.last_seen_at, COALESCE(n.last_seen_at > now() - interval '90 seconds', false) AS online, n.dropped_events, n.created_at FROM nodes n, config_state c";

/// Danh sách gateway.
#[utoipa::path(get, path = "/nodes", tag = "Vận hành", responses((status = 200, body = Vec<Node>)))]
async fn list_nodes(State(app): State<App>, a: Actor) -> ApiResult<Json<Vec<Node>>> {
    a.need("nodes.read")?;
    Ok(Json(
        sqlx::query_as(&format!("{NODE_SQL} ORDER BY n.name"))
            .fetch_all(&app.db)
            .await?,
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewNode {
    name: String,
    #[serde(default)]
    region: String,
}

#[derive(Serialize, ToSchema)]
struct NewNodeResult {
    #[serde(flatten)]
    node: Node,
    /// Token cho biến `WAF_NODE_TOKEN`, chỉ hiển thị một lần.
    token: String,
}

/// Đăng ký gateway mới.
#[utoipa::path(post, path = "/nodes", tag = "Vận hành", request_body = NewNode, responses((status = 201, body = NewNodeResult), (status = 409, body = Problem)))]
async fn create_node(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<NewNode>,
) -> ApiResult<(StatusCode, Json<NewNodeResult>)> {
    a.need("nodes.write")?;
    let token = random_token("hwafn_");
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO nodes (name, region, token_hash) VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(name(&b.name)?)
    .bind(b.region.trim())
    .bind(hash_token(&token))
    .fetch_one(&app.db)
    .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "node.create",
        &b.name,
        json!({ "id": id }),
    )
    .await?;
    let node = sqlx::query_as(&format!("{NODE_SQL} WHERE n.id = $1"))
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    Ok((StatusCode::CREATED, Json(NewNodeResult { node, token })))
}

/// Gỡ gateway và thu hồi token. Gateway vẫn chạy với cấu hình cuối cho tới khi bị tắt.
#[utoipa::path(delete, path = "/nodes/{id}", tag = "Vận hành", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove_node(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need("nodes.write")?;
    let n: String = sqlx::query_scalar("DELETE FROM nodes WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, a.org_id, "node.delete", n, json!({ "id": id })).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Audit {
    id: i64,
    ts: DateTime<Utc>,
    org_name: Option<String>,
    actor: String,
    ip: String,
    #[schema(example = "site.update")]
    action: String,
    target: String,
    #[schema(value_type = Object)]
    detail: serde_json::Value,
}

/// Nhật ký thao tác của người dùng.
#[utoipa::path(get, path = "/audit-logs", tag = "Vận hành", params(List), responses((status = 200, body = Page<Audit>)))]
async fn audit_log(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Page<Audit>>> {
    a.need("audit.read")?;
    let w = format!("WHERE {} AND ($3::uuid IS NULL OR o.id = $3) AND ($4::text IS NULL OR g.actor ILIKE $4 OR g.action ILIKE $4 OR g.target ILIKE $4)", scope("$1", "$2"));
    let rows = sqlx::query_as(&format!("SELECT g.id, g.ts, o.name AS org_name, g.actor, g.ip, g.action, g.target, g.detail FROM audit_logs g LEFT JOIN organizations o ON o.id = g.org_id {w} ORDER BY g.id DESC LIMIT $5 OFFSET $6"))
        .bind(a.org_id).bind(a.is_platform()).bind(l.org_id).bind(l.like()).bind(l.per_page()).bind(l.offset())
        .fetch_all(&app.db)
        .await?;
    let total = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM audit_logs g LEFT JOIN organizations o ON o.id = g.org_id {w}"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(l.org_id)
    .bind(l.like())
    .fetch_one(&app.db)
    .await?;
    Ok(l.wrap(rows, total))
}

pub const TOPICS: &[&str] = &[
    "attack_spike",
    "origin_errors",
    "certificate_expiring",
    "quota_reached",
    "node_offline",
];

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Hook {
    id: Uuid,
    org_id: Uuid,
    name: String,
    /// `json`, `slack`, `discord`, `telegram`, `email`.
    kind: String,
    url: String,
    /// Mã cuộc trò chuyện (Telegram) hoặc địa chỉ email nhận.
    target: String,
    /// `attack_spike`, `origin_errors`, `certificate_expiring`, `quota_reached`, `node_offline` (chỉ nền tảng).
    topics: Vec<String>,
    /// Số request bị chặn trong 5 phút trên một website để báo `attack_spike`.
    spike_threshold: i32,
    enabled: bool,
    last_status: Option<String>,
    last_sent_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

const HOOK_COLS: &str = "id, org_id, name, kind, url, target, topics, spike_threshold, enabled, last_status, last_sent_at, created_at";

/// Webhook cảnh báo của tổ chức.
#[utoipa::path(get, path = "/webhooks", tag = "Vận hành", responses((status = 200, body = Vec<Hook>)))]
async fn list_hooks(State(app): State<App>, a: Actor) -> ApiResult<Json<Vec<Hook>>> {
    a.need("webhooks.write")?;
    Ok(Json(
        sqlx::query_as(&format!(
            "SELECT {HOOK_COLS} FROM webhooks WHERE org_id = $1 ORDER BY created_at"
        ))
        .bind(a.org_id)
        .fetch_all(&app.db)
        .await?,
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct HookInput {
    name: String,
    /// `json` (có chữ ký), `slack`, `discord`, `telegram` hoặc `email`.
    #[serde(default = "json_kind")]
    kind: String,
    /// Địa chỉ nhận. Telegram: `https://api.telegram.org/bot<token>/sendMessage`. Bỏ trống với `email`.
    #[schema(example = "https://hooks.example.vn/waf")]
    #[serde(default)]
    url: String,
    /// `chat_id` của Telegram, hoặc email của một người dùng trong tổ chức.
    #[serde(default)]
    target: String,
    topics: Vec<String>,
    #[serde(default = "hundred")]
    spike_threshold: i32,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}
fn hundred() -> i32 {
    100
}
fn json_kind() -> String {
    "json".into()
}

#[derive(Serialize, ToSchema)]
struct NewHookResult {
    #[serde(flatten)]
    hook: Hook,
    /// Khoá kiểm tra chữ ký `X-HWAF-Signature`, chỉ hiển thị một lần.
    secret: String,
}

async fn check_hook(app: &App, a: &Actor, b: &mut HookInput) -> ApiResult<()> {
    a.org(&app.db, a.org_id).await?.feature("webhooks")?;
    b.target = b.target.trim().to_owned();
    if b.kind == "email" {
        b.url.clear();
        if app.smtp.is_none() {
            return Err(bad("Hệ thống chưa cấu hình máy chủ thư (WAF_SMTP_URL)"));
        }
        if !crate::webhook::is_member(app, a.org_id, &b.target).await? {
            return Err(bad(
                "Email nhận cần là người dùng đang hoạt động trong tổ chức của bạn",
            ));
        }
    } else {
        let u = crate::webhook::check_url(app, &b.url).map_err(bad)?;
        match b.kind.as_str() {
            "json" | "slack" | "discord" => b.target.clear(),
            "telegram" => {
                let t = &b.target;
                let num = t.strip_prefix('-').unwrap_or(t);
                let ok = !num.is_empty() && num.bytes().all(|c| c.is_ascii_digit())
                    || t.len() > 1 && t.starts_with('@');
                if !ok || t.len() > 64 {
                    return Err(bad("Telegram cần chat_id là số hoặc @ten_kenh"));
                }
                if !u.path().ends_with("/sendMessage") {
                    return Err(bad("Địa chỉ Telegram cần có dạng https://api.telegram.org/bot<token>/sendMessage"));
                }
            }
            _ => return Err(bad("kind cần là json, slack, discord, telegram hoặc email")),
        }
    }
    if b.topics.is_empty() || b.topics.iter().any(|t| !TOPICS.contains(&t.as_str())) {
        return Err(bad("Chọn ít nhất một loại cảnh báo hợp lệ"));
    }
    if a.kind != PLATFORM && b.topics.iter().any(|t| t == "node_offline") {
        return Err(bad("node_offline chỉ dành cho nền tảng"));
    }
    Ok(())
}

/// Tạo webhook.
#[utoipa::path(post, path = "/webhooks", tag = "Vận hành", request_body = HookInput, responses((status = 201, body = NewHookResult), (status = 422, body = Problem)))]
async fn create_hook(
    State(app): State<App>,
    a: Actor,
    Body(mut b): Body<HookInput>,
) -> ApiResult<(StatusCode, Json<NewHookResult>)> {
    a.need("webhooks.write")?;
    check_hook(&app, &a, &mut b).await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM webhooks WHERE org_id = $1")
        .bind(a.org_id)
        .fetch_one(&app.db)
        .await?;
    if n >= 20 {
        return Err(bad("Mỗi tổ chức tối đa 20 webhook"));
    }
    let secret = random_token("whsec_");
    let hook: Hook = sqlx::query_as(&format!("INSERT INTO webhooks (org_id, name, url, secret_sealed, topics, spike_threshold, enabled, kind, target) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING {HOOK_COLS}"))
        .bind(a.org_id).bind(name(&b.name)?).bind(&b.url).bind(app.hook_box.seal(secret.as_bytes())?).bind(&b.topics).bind(b.spike_threshold).bind(b.enabled).bind(&b.kind).bind(&b.target)
        .fetch_one(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "webhook.create",
        &hook.name,
        json!({ "kind": hook.kind, "enabled": hook.enabled }),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(NewHookResult { hook, secret })))
}

/// Cập nhật webhook, giữ nguyên khoá ký.
#[utoipa::path(put, path = "/webhooks/{id}", tag = "Vận hành", params(("id" = Uuid, Path)), request_body = HookInput, responses((status = 200, body = Hook), (status = 404, body = Problem)))]
async fn update_hook(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(mut b): Body<HookInput>,
) -> ApiResult<Json<Hook>> {
    a.need("webhooks.write")?;
    check_hook(&app, &a, &mut b).await?;
    let h: Hook = sqlx::query_as(&format!("UPDATE webhooks SET name=$3, url=$4, topics=$5, spike_threshold=$6, enabled=$7, kind=$8, target=$9 WHERE id=$1 AND org_id=$2 RETURNING {HOOK_COLS}"))
        .bind(id).bind(a.org_id).bind(name(&b.name)?).bind(&b.url).bind(&b.topics).bind(b.spike_threshold).bind(b.enabled).bind(&b.kind).bind(&b.target)
        .fetch_one(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "webhook.update",
        &h.name,
        json!({ "kind": h.kind, "enabled": h.enabled }),
    )
    .await?;
    Ok(Json(h))
}

/// Xoá webhook.
#[utoipa::path(delete, path = "/webhooks/{id}", tag = "Vận hành", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove_hook(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need("webhooks.write")?;
    let n: String =
        sqlx::query_scalar("DELETE FROM webhooks WHERE id = $1 AND org_id = $2 RETURNING name")
            .bind(id)
            .bind(a.org_id)
            .fetch_one(&app.db)
            .await?;
    audit(&app.db, &a, a.org_id, "webhook.delete", n, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
struct TestResult {
    ok: bool,
    detail: String,
}

/// Gửi một cảnh báo thử và trả về kết quả.
#[utoipa::path(post, path = "/webhooks/{id}/test", tag = "Vận hành", params(("id" = Uuid, Path)), responses((status = 200, body = TestResult)))]
async fn test_hook(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TestResult>> {
    a.need("webhooks.write")?;
    let _: Uuid = sqlx::query_scalar("SELECT id FROM webhooks WHERE id = $1 AND org_id = $2")
        .bind(id)
        .bind(a.org_id)
        .fetch_one(&app.db)
        .await?;
    let r = crate::webhook::deliver(
        &app,
        id,
        "test",
        json!({ "message": "Cảnh báo thử từ HiTechCloud WAF" }),
        1,
    )
    .await;
    Ok(Json(match r {
        Ok(()) => TestResult {
            ok: true,
            detail: "Đã gửi thành công".into(),
        },
        Err(e) => TestResult {
            ok: false,
            detail: format!("{e:#}"),
        },
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct InspectInput {
    #[serde(default = "get_method")]
    method: String,
    /// Đường dẫn kèm query string.
    #[schema(example = "/san-pham?id=1' or 1=1--")]
    uri: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
    /// Dùng chính sách của website này; bỏ trống dùng chính sách mặc định.
    site_id: Option<Uuid>,
}

fn get_method() -> String {
    "GET".into()
}

#[derive(Serialize, ToSchema)]
struct FindingOut {
    category: String,
    rule_id: String,
    message: String,
    /// 0-100.
    confidence: u8,
    location: String,
    evidence: String,
}

#[derive(Serialize, ToSchema)]
struct InspectOutput {
    attack: bool,
    findings: Vec<FindingOut>,
    elapsed_us: u64,
}

/// Chạy thử engine trên một request mà không gửi đi đâu. Hữu ích khi kiểm tra báo nhầm.
#[utoipa::path(post, path = "/tools/inspect", tag = "Vận hành", request_body = InspectInput, responses((status = 200, body = InspectOutput)))]
async fn inspect(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<InspectInput>,
) -> ApiResult<Json<InspectOutput>> {
    a.need("rules.read")?;
    let policy: Policy = match b.site_id {
        Some(s) => {
            a.site(&app.db, s).await?;
            sqlx::query_scalar::<_, sqlx::types::Json<Policy>>(
                "SELECT policy FROM sites WHERE id = $1",
            )
            .bind(s)
            .fetch_one(&app.db)
            .await?
            .0
        }
        None => Policy::default(),
    };
    let out = tokio::task::spawn_blocking(move || {
        let headers: Vec<(String, String)> = b.headers.into_iter().collect();
        let (path, query) = b.uri.split_once('?').unwrap_or((&b.uri, ""));
        let t = std::time::Instant::now();
        let v = waf_engine::inspect(
            &waf_engine::Request {
                method: &b.method,
                path,
                query,
                headers: &headers,
                body: b.body.as_bytes(),
            },
            &policy,
        );
        InspectOutput {
            attack: v.is_attack(),
            elapsed_us: t.elapsed().as_micros() as u64,
            findings: v
                .findings
                .into_iter()
                .map(|f| FindingOut {
                    category: f.category.as_str().into(),
                    rule_id: f.rule_id.into(),
                    message: f.message.into(),
                    confidence: f.confidence,
                    location: f.location,
                    evidence: f.evidence,
                })
                .collect(),
        }
    })
    .await
    .map_err(anyhow::Error::from)?;
    Ok(Json(out))
}
