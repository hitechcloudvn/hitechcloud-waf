//! API nội bộ dành cho gateway, xác thực bằng token của node.

use crate::{
    auth::{client_ip, hash_token},
    error::{ApiError, ApiResult},
    state::App,
};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::{net::SocketAddr, time::Duration};
use uuid::Uuid;
use waf_types::TelemetryBatch;

pub fn router() -> Router<App> {
    Router::new()
        .route("/internal/v1/snapshot", get(snapshot))
        .route(
            "/internal/v1/telemetry",
            post(telemetry).layer(DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
}

async fn node(app: &App, h: &HeaderMap, peer: SocketAddr) -> ApiResult<Uuid> {
    let t = h
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(ApiError::Unauthorized(
            "node_token_invalid",
            "Thiếu token node",
        ))?;
    sqlx::query_scalar(
        "UPDATE nodes SET last_seen_at = now(), last_ip = $2 WHERE token_hash = $1 RETURNING id",
    )
    .bind(hash_token(t.trim()))
    .bind(client_ip(app, h, Some(peer)))
    .fetch_optional(&app.db)
    .await?
    .ok_or(ApiError::Unauthorized(
        "node_token_invalid",
        "Token node không hợp lệ hoặc đã bị thu hồi",
    ))
}

#[derive(Deserialize)]
struct Poll {
    version: i64,
    #[serde(default)]
    wait: u64,
}

async fn snapshot(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Query(q): Query<Poll>,
) -> ApiResult<Response> {
    node(&app, &h, peer).await?;
    if !app
        .wait_version(q.version, Duration::from_secs(q.wait.min(30)))
        .await
    {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let j = app.snapshot_json().await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        j.as_ref().clone(),
    )
        .into_response())
}

async fn telemetry(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Json(b): Json<TelemetryBatch>,
) -> ApiResult<StatusCode> {
    let node = node(&app, &h, peer).await?;
    let mut tx = app.db.begin().await?;
    let fresh =
        sqlx::query("INSERT INTO telemetry_batches (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(b.batch_id)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 1;
    if !fresh {
        return Ok(StatusCode::NO_CONTENT);
    }
    sqlx::query("UPDATE nodes SET version = $2, config_version = $3, dropped_events = dropped_events + $4 WHERE id = $1")
        .bind(node)
        .bind(&b.gateway_version)
        .bind(b.config_version)
        .bind(b.dropped_events as i64)
        .execute(&mut *tx)
        .await?;
    // JOIN sites: bỏ qua dữ liệu của website vừa bị xoá, đồng thời lấy org hiện tại.
    if !b.events.is_empty() {
        sqlx::query(
            "INSERT INTO events (id, org_id, site_id, ts, client_ip, country, method, host, uri, user_agent, action, category, rule_id, confidence, location, evidence)
             SELECT x.id, s.org_id, x.site_id, x.ts, x.client_ip, x.country, x.method, x.host, x.uri, x.user_agent, x.action, x.category, x.rule_id, x.confidence, x.location, x.evidence
             FROM jsonb_to_recordset($1) AS x(id uuid, site_id uuid, ts timestamptz, client_ip inet, country text, method text, host text, uri text, user_agent text, action text, category text, rule_id text, confidence smallint, location text, evidence text)
             JOIN sites s ON s.id = x.site_id ON CONFLICT (id) DO NOTHING",
        )
        .bind(serde_json::to_value(&b.events).map_err(anyhow::Error::from)?)
        .execute(&mut *tx)
        .await?;
    }
    if !b.stats.is_empty() {
        sqlx::query(
            "INSERT INTO stats_minute AS t
             SELECT x.site_id, x.minute, sum(x.requests), sum(x.blocked), sum(x.challenged), sum(x.status_2xx), sum(x.status_3xx), sum(x.status_4xx), sum(x.status_5xx), sum(x.bytes_out), sum(x.latency_ms_sum)
             FROM jsonb_to_recordset($1) AS x(site_id uuid, minute timestamptz, requests bigint, blocked bigint, challenged bigint, status_2xx bigint, status_3xx bigint, status_4xx bigint, status_5xx bigint, bytes_out bigint, latency_ms_sum bigint)
             JOIN sites s ON s.id = x.site_id GROUP BY x.site_id, x.minute ORDER BY x.site_id, x.minute
             ON CONFLICT (site_id, minute) DO UPDATE SET
               requests = t.requests + EXCLUDED.requests, blocked = t.blocked + EXCLUDED.blocked, challenged = t.challenged + EXCLUDED.challenged,
               status_2xx = t.status_2xx + EXCLUDED.status_2xx, status_3xx = t.status_3xx + EXCLUDED.status_3xx,
               status_4xx = t.status_4xx + EXCLUDED.status_4xx, status_5xx = t.status_5xx + EXCLUDED.status_5xx,
               bytes_out = t.bytes_out + EXCLUDED.bytes_out, latency_ms_sum = t.latency_ms_sum + EXCLUDED.latency_ms_sum",
        )
        .bind(serde_json::to_value(&b.stats).map_err(anyhow::Error::from)?)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO usage_monthly AS t
             SELECT x.site_id, date_trunc('month', x.minute AT TIME ZONE 'UTC')::date AS month, s.org_id, sum(x.requests), sum(x.blocked), sum(x.challenged), sum(x.bytes_out)
             FROM jsonb_to_recordset($1) AS x(site_id uuid, minute timestamptz, requests bigint, blocked bigint, challenged bigint, bytes_out bigint)
             JOIN sites s ON s.id = x.site_id GROUP BY 1, 2, 3 ORDER BY 1, 2
             ON CONFLICT (site_id, month) DO UPDATE SET
               requests = t.requests + EXCLUDED.requests, blocked = t.blocked + EXCLUDED.blocked,
               challenged = t.challenged + EXCLUDED.challenged, bytes_out = t.bytes_out + EXCLUDED.bytes_out",
        )
        .bind(serde_json::to_value(&b.stats).map_err(anyhow::Error::from)?)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
