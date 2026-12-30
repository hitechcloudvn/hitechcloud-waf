//! Tải và phân tích nguồn IP xấu.

use crate::{state::App, webhook};
use anyhow::{bail, Result};
use ipnet::IpNet;
use std::time::Duration;
use uuid::Uuid;
use waf_types::net::is_public_ip;

const MAX_BYTES: usize = 10 * 1024 * 1024;
const MAX_NETS: usize = 200_000;

/// Dải quá rộng hoặc nội bộ bị loại: một dòng sai của nguồn không được phép chặn cả Internet.
fn usable(n: &IpNet) -> bool {
    let wide = match n {
        IpNet::V4(n) => n.prefix_len() < 8,
        IpNet::V6(n) => n.prefix_len() < 19,
    };
    !wide && is_public_ip(n.network()) && is_public_ip(n.broadcast())
}

/// Mỗi dòng là IP/CIDR (chú thích sau `;`, `#` hoặc khoảng trắng) hoặc JSON có trường `cidr`.
pub fn parse(text: &str) -> Vec<String> {
    let mut out: Vec<IpNet> = text
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.starts_with('{') {
                let v: serde_json::Value = serde_json::from_str(l).ok()?;
                return waf_engine::rules::parse_net(v.get("cidr")?.as_str()?).ok();
            }
            let t = l.split([';', '#', ' ', '\t', ',']).next()?;
            if t.is_empty() {
                return None;
            }
            waf_engine::rules::parse_net(t).ok()
        })
        .filter(usable)
        .collect();
    out = IpNet::aggregate(&out);
    out.sort();
    out.iter().map(ToString::to_string).collect()
}

async fn fetch(app: &App, url: &str) -> Result<Vec<String>> {
    let (c, u) = webhook::client(app, url, Duration::from_secs(30)).await?;
    let mut r = c
        .get(u)
        .header("User-Agent", "HiTechCloud-WAF")
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("không tải được: {}", e.without_url()))?;
    if !r.status().is_success() {
        bail!("nguồn trả về {}", r.status());
    }
    let mut body = Vec::new();
    while let Some(c) = r.chunk().await? {
        if body.len() + c.len() > MAX_BYTES {
            bail!("tệp lớn hơn 10 MB");
        }
        body.extend_from_slice(&c);
    }
    let nets = tokio::task::spawn_blocking(move || parse(&String::from_utf8_lossy(&body))).await?;
    if nets.is_empty() {
        bail!("không tìm thấy dải IP nào trong tệp");
    }
    if nets.len() > MAX_NETS {
        bail!("nguồn có {} dải, tối đa {MAX_NETS}", nets.len());
    }
    Ok(nets)
}

/// Tải một nguồn. Khi lỗi thì giữ dữ liệu cũ và ghi lại lý do.
pub async fn refresh(app: &App, id: Uuid) -> Result<(), sqlx::Error> {
    let url: String =
        sqlx::query_scalar("UPDATE threat_feeds SET tried_at = now() WHERE id = $1 RETURNING url")
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    match fetch(app, &url).await {
        Ok(nets) => {
            // `url = $2`: bỏ kết quả nếu nguồn vừa bị đổi địa chỉ trong lúc tải.
            sqlx::query("UPDATE threat_feeds SET fetched_at = now(), last_error = NULL WHERE id = $1 AND url = $2")
                .bind(id).bind(&url).execute(&app.db).await?;
            let same: Option<bool> =
                sqlx::query_scalar("SELECT nets = $3 FROM threat_feeds WHERE id = $1 AND url = $2")
                    .bind(id)
                    .bind(&url)
                    .bind(&nets)
                    .fetch_optional(&app.db)
                    .await?;
            // Chỉ ghi `nets` khi thật sự đổi vì câu lệnh này đẩy cấu hình mới tới mọi gateway.
            if same == Some(false) {
                sqlx::query("UPDATE threat_feeds SET nets = $3 WHERE id = $1 AND url = $2")
                    .bind(id)
                    .bind(&url)
                    .bind(&nets)
                    .execute(&app.db)
                    .await?;
            }
        }
        Err(e) => {
            let m: String = format!("{e:#}").chars().take(300).collect();
            tracing::warn!(feed = %id, "tải nguồn IP lỗi: {m}");
            sqlx::query("UPDATE threat_feeds SET last_error = $2 WHERE id = $1")
                .bind(id)
                .bind(m)
                .execute(&app.db)
                .await?;
        }
    }
    Ok(())
}

/// Tải các nguồn tới hạn; nguồn đang lỗi được thử lại sau một giờ.
pub async fn run(app: App) {
    loop {
        let due = sqlx::query_scalar::<_, Uuid>(
            "UPDATE threat_feeds SET tried_at = now() WHERE enabled AND (tried_at IS NULL
                OR tried_at < now() - CASE WHEN last_error IS NULL THEN make_interval(hours => refresh_hours) ELSE interval '1 hour' END) RETURNING id",
        )
        .fetch_all(&app.db)
        .await;
        match due {
            Ok(ids) => {
                for id in ids {
                    if let Err(e) = refresh(&app, id).await {
                        tracing::error!("cập nhật nguồn IP: {e}");
                    }
                }
            }
            Err(e) => tracing::error!("đọc nguồn IP: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_known_formats_and_drops_dangerous_ranges() {
        let t = "; Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n# ghi chú\n2.27.5.0/24\n{\"cidr\":\"1.19.0.0/16\",\"sblid\":\"S\"}\n{\"type\":\"metadata\"}\n0.0.0.0/0\n10.0.0.0/8\n127.0.0.1\n::/0\nrác\n2001:db9::/32\n1.10.16.5\n";
        assert_eq!(
            super::parse(t),
            [
                "1.10.16.0/20",
                "1.19.0.0/16",
                "2.27.5.0/24",
                "2001:db9::/32"
            ]
        );
    }
}
