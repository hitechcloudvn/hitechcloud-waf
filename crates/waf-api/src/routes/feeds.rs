//! Nguồn dữ liệu IP xấu của nền tảng.

use super::name;
use crate::{auth::*, error::*, feeds, state::App};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(update, remove))
        .routes(routes!(refresh))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct ThreatFeed {
    id: Uuid,
    name: String,
    url: String,
    enabled: bool,
    refresh_hours: i32,
    /// Số dải IP đang dùng.
    entries: i32,
    /// Lần tải thành công gần nhất.
    fetched_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
}

const COLS: &str = "id, name, url, enabled, refresh_hours, cardinality(nets) AS entries, fetched_at, last_error, created_at";

/// Danh sách nguồn IP xấu.
#[utoipa::path(get, path = "/threat-feeds", tag = "Vận hành", responses((status = 200, body = Vec<ThreatFeed>)))]
async fn list(State(app): State<App>, a: Actor) -> ApiResult<Json<Vec<ThreatFeed>>> {
    a.need("nodes.read")?;
    Ok(Json(
        sqlx::query_as(&format!("SELECT {COLS} FROM threat_feeds ORDER BY name"))
            .fetch_all(&app.db)
            .await?,
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct FeedInput {
    name: String,
    /// Tệp văn bản mỗi dòng một IP/CIDR, hoặc JSON mỗi dòng có trường `cidr` như Spamhaus DROP.
    #[schema(example = "https://www.spamhaus.org/drop/drop_v4.json")]
    url: String,
    #[serde(default = "yes")]
    enabled: bool,
    /// 1-168 giờ.
    #[serde(default = "twelve")]
    refresh_hours: i32,
}

fn yes() -> bool {
    true
}
fn twelve() -> i32 {
    12
}

/// Thêm nguồn IP xấu và tải ngay trong nền.
#[utoipa::path(post, path = "/threat-feeds", tag = "Vận hành", request_body = FeedInput, responses((status = 201, body = ThreatFeed), (status = 409, body = Problem), (status = 422, body = Problem)))]
async fn create(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<FeedInput>,
) -> ApiResult<(StatusCode, Json<ThreatFeed>)> {
    a.need("nodes.write")?;
    crate::webhook::check_url(&app, &b.url).map_err(bad)?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM threat_feeds")
        .fetch_one(&app.db)
        .await?;
    if n >= 20 {
        return Err(bad("Tối đa 20 nguồn"));
    }
    let f: ThreatFeed = sqlx::query_as(&format!("INSERT INTO threat_feeds (name, url, enabled, refresh_hours) VALUES ($1,$2,$3,$4) RETURNING {COLS}"))
        .bind(name(&b.name)?).bind(&b.url).bind(b.enabled).bind(b.refresh_hours)
        .fetch_one(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "feed.create",
        &f.name,
        json!({ "url": f.url }),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(f)))
}

/// Cập nhật nguồn. Đổi URL sẽ xoá dữ liệu cũ và tải lại.
#[utoipa::path(put, path = "/threat-feeds/{id}", tag = "Vận hành", params(("id" = Uuid, Path)), request_body = FeedInput, responses((status = 200, body = ThreatFeed), (status = 404, body = Problem)))]
async fn update(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<FeedInput>,
) -> ApiResult<Json<ThreatFeed>> {
    a.need("nodes.write")?;
    crate::webhook::check_url(&app, &b.url).map_err(bad)?;
    let f: ThreatFeed = sqlx::query_as(&format!(
        "UPDATE threat_feeds SET name = $2, enabled = $4, refresh_hours = $5,
            nets = CASE WHEN url = $3 THEN nets ELSE '{{}}' END, tried_at = CASE WHEN url = $3 THEN tried_at END,
            fetched_at = CASE WHEN url = $3 THEN fetched_at END, url = $3 WHERE id = $1 RETURNING {COLS}"
    ))
    .bind(id).bind(name(&b.name)?).bind(&b.url).bind(b.enabled).bind(b.refresh_hours)
    .fetch_one(&app.db)
    .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "feed.update",
        &f.name,
        json!({ "url": f.url, "enabled": f.enabled }),
    )
    .await?;
    Ok(Json(f))
}

/// Xoá nguồn; các IP của nguồn này ngừng bị chặn.
#[utoipa::path(delete, path = "/threat-feeds/{id}", tag = "Vận hành", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    a.need("nodes.write")?;
    let n: String = sqlx::query_scalar("DELETE FROM threat_feeds WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, a.org_id, "feed.delete", n, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Tải lại ngay và chờ kết quả. Lỗi tải nằm ở `last_error`, dữ liệu cũ vẫn được giữ.
#[utoipa::path(post, path = "/threat-feeds/{id}/refresh", tag = "Vận hành", params(("id" = Uuid, Path)), responses((status = 200, body = ThreatFeed), (status = 404, body = Problem)))]
async fn refresh(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ThreatFeed>> {
    a.need("nodes.write")?;
    feeds::refresh(&app, id).await?;
    Ok(Json(
        sqlx::query_as(&format!("SELECT {COLS} FROM threat_feeds WHERE id = $1"))
            .bind(id)
            .fetch_one(&app.db)
            .await?,
    ))
}
