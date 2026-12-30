//! Gửi webhook có chữ ký, chặn đích nội bộ.

use crate::state::App;
use anyhow::{bail, Context, Result};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde_json::Value;
use std::time::Duration;
use uuid::Uuid;
use waf_types::net::is_public_ip;

pub fn check_url(app: &App, s: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(s).map_err(|_| "URL không hợp lệ")?;
    let private = app.cfg.allow_private_webhooks;
    if u.scheme() != "https" && !(private && u.scheme() == "http") {
        return Err("Webhook cần dùng https".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("URL không được chứa tài khoản".into());
    }
    let ip = match u.host() {
        Some(url::Host::Ipv4(i)) => Some(i.into()),
        Some(url::Host::Ipv6(i)) => Some(i.into()),
        Some(_) => None,
        None => return Err("URL thiếu tên miền".into()),
    };
    if ip.is_some_and(|i| !is_public_ip(i)) && !private {
        return Err("Webhook không được trỏ về địa chỉ nội bộ".into());
    }
    Ok(u)
}

pub fn sign(secret: &[u8], ts: i64, body: &[u8]) -> String {
    let mut m = Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC nhận mọi độ dài khoá");
    m.update(format!("{ts}.").as_bytes());
    m.update(body);
    format!("t={ts},v1={}", hex::encode(m.finalize().into_bytes()))
}

#[derive(sqlx::FromRow)]
struct Row {
    org_id: Uuid,
    kind: String,
    url: String,
    target: String,
    secret_sealed: String,
}

pub async fn deliver(app: &App, id: Uuid, topic: &str, data: Value, tries: u32) -> Result<()> {
    let h: Row = sqlx::query_as(
        "SELECT org_id, kind, url, target, secret_sealed FROM webhooks WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&app.db)
    .await?;
    let secret = app.hook_box.open(&h.secret_sealed)?;
    let mut res = Ok(());
    let body = payload(&h.kind, &h.target, topic, &data)?;
    for n in 0..tries {
        if n > 0 {
            tokio::time::sleep(Duration::from_secs(5 * n as u64)).await;
        }
        res = if h.kind == "email" {
            email(app, &h, topic, &data).await
        } else {
            post(app, &h.url, &secret, &body).await
        };
        if res.is_ok() {
            break;
        }
    }
    let status = match &res {
        Ok(()) => "ok".to_owned(),
        Err(e) => format!("{e:#}").chars().take(300).collect(),
    };
    sqlx::query("UPDATE webhooks SET last_status = $2, last_sent_at = now() WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(&app.db)
        .await?;
    res
}

/// Nội dung cảnh báo cho người đọc.
pub fn message(topic: &str, d: &Value) -> (String, String) {
    let s = |k: &str| match &d[k] {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Null => String::new(),
        v => v.to_string(),
    };
    match topic {
        "attack_spike" => (
            format!("Tấn công tăng đột biến vào {}", s("site")),
            format!(
                "Đã chặn {} request trong 5 phút qua. Tổ chức: {}.",
                s("blocked_5m"),
                s("organization")
            ),
        ),
        "origin_errors" => (
            format!("Máy chủ gốc của {} đang lỗi", s("site")),
            format!(
                "{} trên {} request trong 5 phút qua trả về lỗi 5xx. Tổ chức: {}.",
                s("errors_5m"),
                s("requests_5m"),
                s("organization")
            ),
        ),
        "certificate_expiring" => (
            "Chứng chỉ sắp hết hạn".into(),
            format!(
                "Tên miền: {}. Hết hạn: {}. Tổ chức: {}.",
                s("domains"),
                s("not_after"),
                s("organization")
            ),
        ),
        "quota_reached" => (
            format!("{} gần hoặc đã vượt hạn mức", s("organization")),
            format!(
                "Đã dùng {} trên {} request của tháng này.",
                s("requests"),
                s("limit")
            ),
        ),
        "node_offline" => (
            format!("Gateway {} mất kết nối", s("node")),
            format!("Lần cuối liên lạc: {}.", s("last_seen_at")),
        ),
        _ => ("HiTechCloud WAF".into(), s("message")),
    }
}

fn payload(kind: &str, target: &str, topic: &str, data: &Value) -> Result<Vec<u8>> {
    let (title, text) = message(topic, data);
    let v = match kind {
        "slack" => {
            // Slack hiểu `<!channel>` và `<url|chữ>` là lệnh nên phải thoát.
            let e = |s: &str| {
                s.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            };
            serde_json::json!({ "text": format!("*{}*\n{}", e(&title), e(&text)) })
        }
        "discord" => serde_json::json!({
            "content": format!("**{title}**\n{text}").chars().take(1900).collect::<String>(),
            "allowed_mentions": { "parse": [] }
        }),
        "telegram" => serde_json::json!({
            "chat_id": target,
            "text": format!("{title}\n{text}").chars().take(4000).collect::<String>(),
            "link_preview_options": { "is_disabled": true }
        }),
        _ => {
            serde_json::json!({ "id": Uuid::now_v7(), "topic": topic, "sent_at": Utc::now(), "data": data })
        }
    };
    Ok(serde_json::to_vec(&v)?)
}

/// Địa chỉ nhận phải là người dùng đang hoạt động của tổ chức, để hệ thống không thành công cụ gửi thư rác.
pub async fn is_member(app: &App, org: Uuid, addr: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE org_id = $1 AND lower(email) = lower($2) AND status = 'active')")
        .bind(org)
        .bind(addr)
        .fetch_one(&app.db)
        .await
}

async fn email(app: &App, h: &Row, topic: &str, data: &Value) -> Result<()> {
    use lettre::{message::header::ContentType, AsyncTransport};
    let (Some(smtp), Some(from)) = (&app.smtp, &app.cfg.smtp_from) else {
        bail!("máy chủ chưa cấu hình SMTP");
    };
    if !is_member(app, h.org_id, &h.target).await? {
        bail!("địa chỉ nhận không còn là người dùng đang hoạt động của tổ chức");
    }
    let (title, text) = message(topic, data);
    let m = lettre::Message::builder()
        .from(from.parse().context("WAF_SMTP_FROM")?)
        .to(h.target.parse().context("địa chỉ nhận")?)
        // Tên website có thể chứa xuống dòng; tiêu đề thư thì không.
        .subject(title.replace(['\r', '\n'], " "))
        .header(ContentType::TEXT_PLAIN)
        .body(format!(
            "{title}\n\n{text}\n\n{}\n",
            app.cfg.public_url.trim_end_matches('/')
        ))?;
    smtp.send(m).await.context("gửi thư")?;
    Ok(())
}

/// Client đã ghim địa chỉ: phân giải trước rồi kiểm tra, để DNS không đổi giữa hai bước.
pub async fn client(
    app: &App,
    url: &str,
    timeout: Duration,
) -> Result<(reqwest::Client, url::Url)> {
    let u = check_url(app, url).map_err(anyhow::Error::msg)?;
    let host = u.host_str().context("thiếu host")?.to_owned();
    let port = u.port_or_known_default().unwrap_or(443);
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    if let Some(p) = &app.cfg.outbound_proxy {
        // Proxy tự phân giải tên miền nên việc chặn địa chỉ nội bộ thuộc về proxy.
        b = b.proxy(reqwest::Proxy::all(p).context("WAF_OUTBOUND_PROXY")?);
    } else {
        let addrs: Vec<_> = tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
            .await
            .context("không phân giải được tên miền")?
            .filter(|a| app.cfg.allow_private_webhooks || is_public_ip(a.ip()))
            .collect();
        if addrs.is_empty() {
            bail!("tên miền trỏ về địa chỉ nội bộ");
        }
        b = b.no_proxy().resolve_to_addrs(&host, &addrs);
    }
    Ok((b.build()?, u))
}

async fn post(app: &App, url: &str, secret: &[u8], body: &[u8]) -> Result<()> {
    let (c, u) = client(app, url, Duration::from_secs(10)).await?;
    let r = c
        .post(u)
        .header("Content-Type", "application/json")
        .header("User-Agent", "HiTechCloud-WAF")
        .header(
            "X-HWAF-Signature",
            sign(secret, Utc::now().timestamp(), body),
        )
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("không kết nối được: {}", e.without_url()))?;
    if !r.status().is_success() {
        bail!("máy chủ nhận trả về {}", r.status());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn chat_payloads_cannot_mention_everyone() {
        let d = serde_json::json!({ "site": "<!channel> @everyone", "blocked_5m": 9, "organization": "A" });
        let get = |k| -> serde_json::Value {
            serde_json::from_slice(&super::payload(k, "-100", "attack_spike", &d).unwrap()).unwrap()
        };
        assert!(!get("slack")["text"].as_str().unwrap().contains("<!"));
        assert_eq!(
            get("discord")["allowed_mentions"]["parse"],
            serde_json::json!([])
        );
        assert_eq!(get("telegram")["chat_id"], "-100");
        assert_eq!(get("json")["data"]["blocked_5m"], 9);
    }

    #[test]
    fn signature_is_stable() {
        assert_eq!(super::sign(b"k", 1, b"{}"), super::sign(b"k", 1, b"{}"));
        assert_ne!(super::sign(b"k", 1, b"{}"), super::sign(b"k", 2, b"{}"));
    }
}
