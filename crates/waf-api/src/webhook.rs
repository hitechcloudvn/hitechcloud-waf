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

pub async fn deliver(app: &App, id: Uuid, topic: &str, data: Value, tries: u32) -> Result<()> {
    let (url, sealed): (String, String) =
        sqlx::query_as("SELECT url, secret_sealed FROM webhooks WHERE id = $1")
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    let secret = app.hook_box.open(&sealed)?;
    let body = serde_json::to_vec(
        &serde_json::json!({ "id": Uuid::now_v7(), "topic": topic, "sent_at": Utc::now(), "data": data }),
    )?;
    let mut res = Ok(());
    for n in 0..tries {
        if n > 0 {
            tokio::time::sleep(Duration::from_secs(5 * n as u64)).await;
        }
        res = post(app, &url, &secret, &body).await;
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

async fn post(app: &App, url: &str, secret: &[u8], body: &[u8]) -> Result<()> {
    let u = check_url(app, url).map_err(anyhow::Error::msg)?;
    let host = u.host_str().context("thiếu host")?.to_owned();
    let port = u.port_or_known_default().unwrap_or(443);
    // Phân giải trước rồi ghim địa chỉ, để DNS không đổi giữa lúc kiểm tra và lúc kết nối.
    let addrs: Vec<_> = tokio::net::lookup_host((host.trim_matches(['[', ']']), port))
        .await
        .context("không phân giải được tên miền")?
        .filter(|a| app.cfg.allow_private_webhooks || is_public_ip(a.ip()))
        .collect();
    if addrs.is_empty() {
        bail!("tên miền trỏ về địa chỉ nội bộ");
    }
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .resolve_to_addrs(&host, &addrs)
        .build()?;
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
    fn signature_is_stable() {
        assert_eq!(super::sign(b"k", 1, b"{}"), super::sign(b"k", 1, b"{}"));
        assert_ne!(super::sign(b"k", 1, b"{}"), super::sign(b"k", 2, b"{}"));
    }
}
