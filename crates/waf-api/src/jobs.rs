//! Tác vụ nền: dọn dữ liệu hết hạn và gửi cảnh báo.

use crate::{state::App, webhook};
use anyhow::Result;
use serde_json::{json, Value};
use std::time::Duration;
use uuid::Uuid;

pub async fn cleanup(app: App) {
    loop {
        if let Err(e) = clean(&app).await {
            tracing::error!("dọn dữ liệu: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(600)).await;
    }
}

pub async fn clean(app: &App) -> Result<()> {
    // Xoá từng lô để không khoá bảng lâu.
    loop {
        let n = sqlx::query(
            "DELETE FROM events WHERE id IN (
               SELECT e.id FROM organizations o LEFT JOIN plans p ON p.id = o.plan_id
               CROSS JOIN LATERAL (SELECT id FROM events WHERE org_id = o.id AND ts < now() - make_interval(days => COALESCE(p.retention_days, 90)) LIMIT 5000) e LIMIT 5000)",
        )
        .execute(&app.db)
        .await?
        .rows_affected();
        if n < 5000 {
            break;
        }
    }
    for q in [
        "DELETE FROM stats_minute WHERE minute < now() - interval '100 days'",
        "DELETE FROM telemetry_batches WHERE received_at < now() - interval '1 day'",
        "DELETE FROM sessions WHERE expires_at < now()",
        "DELETE FROM alert_log WHERE sent_at < now() - interval '60 days'",
        "DELETE FROM ip_entries WHERE expires_at < now() - interval '7 days'",
        "DELETE FROM audit_logs WHERE ts < now() - interval '400 days'",
    ] {
        sqlx::query(q).execute(&app.db).await?;
    }
    Ok(())
}

pub async fn alerts(app: App) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        if let Err(e) = check(&app).await {
            tracing::error!("kiểm tra cảnh báo: {e:#}");
        }
    }
}

/// Mỗi truy vấn trả về (webhook, khoá chống lặp, dữ liệu).
const ALERTS: &[(&str, &str)] = &[
    (
        "attack_spike",
        "SELECT w.id, 'spike:' || s.id || ':' || to_char(date_trunc('hour', now()), 'YYYYMMDDHH24'),
                jsonb_build_object('site_id', s.id, 'site', s.name, 'organization', o.name, 'blocked_5m', sum(m.blocked))
         FROM webhooks w JOIN organizations o ON o.id = w.org_id OR o.parent_id = w.org_id JOIN sites s ON s.org_id = o.id
         JOIN stats_minute m ON m.site_id = s.id AND m.minute > now() - interval '5 minutes'
         WHERE w.enabled AND 'attack_spike' = ANY(w.topics) GROUP BY w.id, s.id, o.id HAVING sum(m.blocked) >= w.spike_threshold",
    ),
    (
        // Trang bảo trì do gateway tự trả 503 nên không tính là lỗi máy chủ gốc.
        "origin_errors",
        "SELECT w.id, 'origin:' || s.id || ':' || to_char(date_trunc('hour', now()), 'YYYYMMDDHH24'),
                jsonb_build_object('site_id', s.id, 'site', s.name, 'organization', o.name, 'errors_5m', sum(m.status_5xx), 'requests_5m', sum(m.requests))
         FROM webhooks w JOIN organizations o ON o.id = w.org_id OR o.parent_id = w.org_id JOIN sites s ON s.org_id = o.id
         JOIN stats_minute m ON m.site_id = s.id AND m.minute > now() - interval '5 minutes'
         WHERE w.enabled AND 'origin_errors' = ANY(w.topics) AND o.status = 'active' AND NOT COALESCE((s.policy->'maintenance'->>'enabled')::boolean, false)
         GROUP BY w.id, s.id, o.id HAVING sum(m.status_5xx) >= 20 AND sum(m.status_5xx) * 10 >= sum(m.requests) * 3",
    ),
    (
        "certificate_expiring",
        "SELECT w.id, 'cert:' || c.id || ':' || to_char(now(), 'IYYYIW'),
                jsonb_build_object('certificate_id', c.id, 'domains', c.domains, 'not_after', c.not_after, 'organization', o.name)
         FROM webhooks w JOIN organizations o ON o.id = w.org_id OR o.parent_id = w.org_id JOIN certificates c ON c.org_id = o.id
         WHERE w.enabled AND 'certificate_expiring' = ANY(w.topics) AND c.not_after < now() + interval '14 days'",
    ),
    (
        "quota_reached",
        "SELECT w.id, 'quota:' || o.id || ':' || to_char(now(), 'YYYYMM') || CASE WHEN sum(m.requests) >= p.monthly_requests THEN ':100' ELSE ':80' END,
                jsonb_build_object('organization_id', o.id, 'organization', o.name, 'requests', sum(m.requests), 'limit', p.monthly_requests)
         FROM webhooks w JOIN organizations o ON o.id = w.org_id OR o.parent_id = w.org_id JOIN plans p ON p.id = o.plan_id
         JOIN organizations c ON c.id = o.id OR (o.kind = 'reseller' AND c.parent_id = o.id) JOIN sites s ON s.org_id = c.id
         JOIN stats_minute m ON m.site_id = s.id AND m.minute >= date_trunc('month', now())
         WHERE w.enabled AND 'quota_reached' = ANY(w.topics) AND p.monthly_requests > 0 GROUP BY w.id, o.id, p.id HAVING sum(m.requests) >= p.monthly_requests * 0.8",
    ),
    (
        "node_offline",
        "SELECT w.id, 'node:' || n.id || ':' || extract(epoch FROM n.last_seen_at)::bigint, jsonb_build_object('node', n.name, 'last_seen_at', n.last_seen_at)
         FROM webhooks w JOIN organizations o ON o.id = w.org_id AND o.kind = 'platform' CROSS JOIN nodes n
         WHERE w.enabled AND 'node_offline' = ANY(w.topics) AND n.last_seen_at < now() - interval '2 minutes'",
    ),
];

pub async fn check(app: &App) -> Result<()> {
    for (topic, sql) in ALERTS {
        for (hook, key, data) in sqlx::query_as::<_, (Uuid, String, Value)>(sql)
            .fetch_all(&app.db)
            .await?
        {
            let new = sqlx::query("INSERT INTO alert_log (webhook_id, dedupe_key) VALUES ($1,$2) ON CONFLICT DO NOTHING").bind(hook).bind(&key).execute(&app.db).await?;
            if new.rows_affected() == 1 {
                let app = app.clone();
                tokio::spawn(async move {
                    if let Err(e) = webhook::deliver(&app, hook, topic, json!(data), 3).await {
                        tracing::warn!(%hook, topic, "gửi webhook lỗi: {e:#}");
                    }
                });
            }
        }
    }
    Ok(())
}
