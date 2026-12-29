use crate::{auth::*, error::*, state::App};
use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(export))
        .routes(routes!(get_one))
        .routes(routes!(overview))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub struct Event {
    id: Uuid,
    org_id: Uuid,
    site_id: Uuid,
    site_name: String,
    ts: DateTime<Utc>,
    client_ip: String,
    country: Option<String>,
    method: String,
    host: String,
    uri: String,
    user_agent: String,
    /// `blocked`, `logged`, `challenged`, `rate_limited`, `banned`.
    action: String,
    category: String,
    rule_id: String,
    confidence: i16,
    location: String,
    evidence: String,
}

const SQL: &str = "SELECT e.id, e.org_id, e.site_id, s.name AS site_name, e.ts, host(e.client_ip) AS client_ip, e.country, e.method, e.host, e.uri, e.user_agent, e.action, e.category, e.rule_id, e.confidence, e.location, e.evidence
    FROM events e JOIN sites s ON s.id = e.site_id JOIN organizations o ON o.id = e.org_id";

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct Filter {
    org_id: Option<Uuid>,
    site_id: Option<Uuid>,
    action: Option<String>,
    category: Option<String>,
    /// IP hoặc CIDR.
    ip: Option<String>,
    /// Tìm trong URI, hoặc nhập mã sự kiện để tìm chính xác.
    q: Option<String>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    /// Giá trị `next_cursor` của trang trước.
    cursor: Option<String>,
    /// Tối đa 200.
    limit: Option<i64>,
}

#[derive(Serialize, ToSchema)]
struct EventPage {
    data: Vec<Event>,
    next_cursor: Option<String>,
}

fn parse_cursor(c: &str) -> Option<(DateTime<Utc>, Uuid)> {
    let (t, id) = c.split_once('_')?;
    Some((
        DateTime::from_timestamp_micros(t.parse().ok()?)?,
        id.parse().ok()?,
    ))
}

async fn query(app: &App, a: &Actor, f: Filter, limit: i64) -> ApiResult<Vec<Event>> {
    let cur = f
        .cursor
        .as_deref()
        .map(|c| parse_cursor(c).ok_or_else(|| bad("cursor không hợp lệ")))
        .transpose()?;
    let ip =
        f.ip.as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                waf_engine::rules::parse_net(s)
                    .map(|n| n.to_string())
                    .map_err(bad)
            })
            .transpose()?;
    let q = f.q.as_deref().map(str::trim).filter(|q| !q.is_empty());
    let id = q.and_then(|q| q.parse::<Uuid>().ok());
    let like = q.filter(|_| id.is_none()).map(|q| {
        format!(
            "%{}%",
            q.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    });
    Ok(sqlx::query_as(&format!(
        "{SQL} WHERE {} AND ($3::uuid IS NULL OR o.id = $3 OR o.parent_id = $3) AND ($4::uuid IS NULL OR e.site_id = $4)
         AND ($5::text IS NULL OR e.action = $5) AND ($6::text IS NULL OR e.category = $6) AND ($7::text IS NULL OR e.client_ip <<= $7::inet)
         AND ($8::text IS NULL OR e.uri ILIKE $8) AND ($9::uuid IS NULL OR e.id = $9) AND ($10::timestamptz IS NULL OR e.ts >= $10) AND ($11::timestamptz IS NULL OR e.ts < $11)
         AND ($12::timestamptz IS NULL OR (e.ts, e.id) < ($12, $13)) ORDER BY e.ts DESC, e.id DESC LIMIT $14",
        scope("$1", "$2")
    ))
    .bind(a.org_id).bind(a.is_platform()).bind(f.org_id).bind(f.site_id).bind(f.action.filter(|s| !s.is_empty())).bind(f.category.filter(|s| !s.is_empty())).bind(ip).bind(like).bind(id).bind(f.from).bind(f.to)
    .bind(cur.map(|c| c.0)).bind(cur.map(|c| c.1)).bind(limit)
    .fetch_all(&app.db)
    .await?)
}

const EXPORT_MAX: i64 = 50_000;

/// Xuất sự kiện khớp bộ lọc ra CSV, mới nhất trước, tối đa 50.000 dòng.
#[utoipa::path(get, path = "/events/export", tag = "Sự kiện", params(Filter), responses((status = 200, body = String, content_type = "text/csv"), (status = 422, body = Problem)))]
async fn export(
    State(app): State<App>,
    a: Actor,
    Query(f): Query<Filter>,
) -> ApiResult<axum::response::Response> {
    a.need("events.read")?;
    let limit = f.limit.unwrap_or(EXPORT_MAX).clamp(1, EXPORT_MAX);
    let rows = query(&app, &a, f, limit).await?;
    let mut c = super::insight::Csv::new(&[
        "id",
        "thoi_diem",
        "website",
        "ip",
        "quoc_gia",
        "phuong_thuc",
        "host",
        "uri",
        "user_agent",
        "xu_ly",
        "loai",
        "quy_tac",
        "do_tin_cay",
        "vi_tri",
        "doan_khop",
    ]);
    for e in rows {
        c.row(&[
            &e.id.to_string(),
            &e.ts.to_rfc3339(),
            &e.site_name,
            &e.client_ip,
            e.country.as_deref().unwrap_or(""),
            &e.method,
            &e.host,
            &e.uri,
            &e.user_agent,
            &e.action,
            &e.category,
            &e.rule_id,
            &e.confidence.to_string(),
            &e.location,
            &e.evidence,
        ]);
    }
    Ok(c.response("su-kien.csv"))
}

/// Sự kiện an ninh, mới nhất trước.
#[utoipa::path(get, path = "/events", tag = "Sự kiện", params(Filter), responses((status = 200, body = EventPage), (status = 422, body = Problem)))]
async fn list(
    State(app): State<App>,
    a: Actor,
    Query(f): Query<Filter>,
) -> ApiResult<Json<EventPage>> {
    a.need("events.read")?;
    let limit = f.limit.unwrap_or(50).clamp(1, 200);
    let mut data = query(&app, &a, f, limit + 1).await?;
    let more = data.len() as i64 > limit;
    data.truncate(limit as usize);
    let next_cursor = data
        .last()
        .filter(|_| more)
        .map(|e| format!("{}_{}", e.ts.timestamp_micros(), e.id));
    Ok(Json(EventPage { data, next_cursor }))
}

/// Chi tiết một sự kiện.
#[utoipa::path(get, path = "/events/{id}", tag = "Sự kiện", params(("id" = Uuid, Path)), responses((status = 200, body = Event), (status = 404, body = Problem)))]
async fn get_one(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<Json<Event>> {
    a.need("events.read")?;
    Ok(Json(
        sqlx::query_as(&format!("{SQL} WHERE e.id = $3 AND {}", scope("$1", "$2")))
            .bind(a.org_id)
            .bind(a.is_platform())
            .bind(id)
            .fetch_one(&app.db)
            .await?,
    ))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct Range {
    /// `1h`, `24h` (mặc định), `7d` hoặc `30d`.
    range: Option<String>,
    org_id: Option<Uuid>,
    site_id: Option<Uuid>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow, Default)]
struct Totals {
    requests: i64,
    blocked: i64,
    challenged: i64,
    status_4xx: i64,
    status_5xx: i64,
    bytes_out: i64,
    avg_latency_ms: f64,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Point {
    ts: DateTime<Utc>,
    requests: i64,
    blocked: i64,
    challenged: i64,
    status_5xx: i64,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Count {
    key: String,
    /// Tên hiển thị, nếu khác `key`.
    label: Option<String>,
    count: i64,
}

#[derive(Serialize, ToSchema)]
struct Overview {
    totals: Totals,
    /// Cùng độ dài, ngay trước khoảng đang xem.
    previous: Totals,
    bucket_secs: i64,
    series: Vec<Point>,
    categories: Vec<Count>,
    countries: Vec<Count>,
    ips: Vec<Count>,
    sites: Vec<Count>,
}

/// Số liệu tổng quan theo thời gian.
#[utoipa::path(get, path = "/stats/overview", tag = "Sự kiện", params(Range), responses((status = 200, body = Overview)))]
async fn overview(
    State(app): State<App>,
    a: Actor,
    Query(r): Query<Range>,
) -> ApiResult<Json<Overview>> {
    a.need("events.read")?;
    let (span, bucket) = match r.range.as_deref().unwrap_or("24h") {
        "1h" => (3600i64, 60i64),
        "24h" => (86400, 1800),
        "7d" => (7 * 86400, 4 * 3600),
        "30d" => (30 * 86400, 86400),
        _ => return Err(bad("range cần là 1h, 24h, 7d hoặc 30d")),
    };
    // Căn theo bucket để cột cuối là khoảng đang diễn ra.
    let now = Utc::now().timestamp();
    let to = (now / bucket + 1) * bucket;
    let t = |s: i64| DateTime::from_timestamp(s, 0).unwrap_or_default();
    let (from, to, prev) = (t(to - span), t(to), t(to - 2 * span));
    let allowed: Vec<Uuid> = sqlx::query_scalar(&format!("SELECT s.id FROM sites s JOIN organizations o ON o.id = s.org_id WHERE {} AND ($3::uuid IS NULL OR o.id = $3 OR o.parent_id = $3) AND ($4::uuid IS NULL OR s.id = $4)", scope("$1", "$2")))
        .bind(a.org_id).bind(a.is_platform()).bind(r.org_id).bind(r.site_id)
        .fetch_all(&app.db)
        .await?;
    const TOTALS: &str = "SELECT COALESCE(sum(requests),0)::bigint AS requests, COALESCE(sum(blocked),0)::bigint AS blocked, COALESCE(sum(challenged),0)::bigint AS challenged, COALESCE(sum(status_4xx),0)::bigint AS status_4xx, COALESCE(sum(status_5xx),0)::bigint AS status_5xx, COALESCE(sum(bytes_out),0)::bigint AS bytes_out,
        COALESCE(sum(latency_ms_sum)::float8 / NULLIF(sum(requests),0), 0)::float8 AS avg_latency_ms FROM stats_minute WHERE site_id = ANY($1) AND minute >= $2 AND minute < $3";
    let totals = sqlx::query_as(TOTALS)
        .bind(&allowed)
        .bind(from)
        .bind(to)
        .fetch_one(&app.db);
    let previous = sqlx::query_as(TOTALS)
        .bind(&allowed)
        .bind(prev)
        .bind(from)
        .fetch_one(&app.db);
    let series = sqlx::query_as(
        "SELECT g.ts, COALESCE(sum(m.requests),0)::bigint AS requests, COALESCE(sum(m.blocked),0)::bigint AS blocked, COALESCE(sum(m.challenged),0)::bigint AS challenged, COALESCE(sum(m.status_5xx),0)::bigint AS status_5xx
         FROM generate_series($2::timestamptz, $3::timestamptz - make_interval(secs => $4), make_interval(secs => $4)) g(ts)
         LEFT JOIN stats_minute m ON m.site_id = ANY($1) AND m.minute >= g.ts AND m.minute < g.ts + make_interval(secs => $4) GROUP BY g.ts ORDER BY g.ts",
    )
    .bind(&allowed).bind(from).bind(to).bind(bucket as f64)
    .fetch_all(&app.db);
    let top = |key: &str, label: &str, extra: &str| {
        format!("SELECT {key} AS key, {label} AS label, count(*) AS count FROM events e JOIN sites s ON s.id = e.site_id WHERE e.site_id = ANY($1) AND e.ts >= $2 AND e.ts < $3 {extra} GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 8")
    };
    let (qc, qn, qi, qs) = (
        top("e.category", "NULL::text", ""),
        top("e.country", "NULL::text", "AND e.country IS NOT NULL"),
        top("host(e.client_ip)", "e.country", ""),
        top("e.site_id::text", "s.name", ""),
    );
    let cats = sqlx::query_as(&qc)
        .bind(&allowed)
        .bind(from)
        .bind(to)
        .fetch_all(&app.db);
    let countries = sqlx::query_as(&qn)
        .bind(&allowed)
        .bind(from)
        .bind(to)
        .fetch_all(&app.db);
    let ips = sqlx::query_as(&qi)
        .bind(&allowed)
        .bind(from)
        .bind(to)
        .fetch_all(&app.db);
    let sites = sqlx::query_as(&qs)
        .bind(&allowed)
        .bind(from)
        .bind(to)
        .fetch_all(&app.db);
    let (totals, previous, series, categories, countries, ips, sites) =
        tokio::try_join!(totals, previous, series, cats, countries, ips, sites)?;
    Ok(Json(Overview {
        totals,
        previous,
        bucket_secs: bucket,
        series,
        categories,
        countries,
        ips,
        sites,
    }))
}
