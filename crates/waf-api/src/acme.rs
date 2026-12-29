//! Cấp và gia hạn chứng chỉ tự động qua ACME HTTP-01.

use crate::{routes::certs::parse_pair, state::App};
use anyhow::{anyhow, bail, Context, Result};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use std::time::Duration;
use uuid::Uuid;

pub async fn run(app: App) {
    loop {
        match step(&app).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => tracing::error!("tác vụ ACME: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Xử lý một chứng chỉ đến hạn. SKIP LOCKED cho phép nhiều bản control plane chạy song song.
async fn step(app: &App) -> Result<bool> {
    let row: Option<(Uuid, Vec<String>, i32)> = sqlx::query_as(
        "UPDATE certificates SET attempts = attempts + 1, next_attempt_at = now() + interval '15 minutes'
         WHERE id = (SELECT id FROM certificates WHERE source = 'acme' AND next_attempt_at <= now()
                     AND (status = 'pending' OR not_after < now() + interval '30 days') ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, domains, attempts",
    )
    .fetch_optional(&app.db)
    .await?;
    let Some((id, domains, attempts)) = row else {
        return Ok(false);
    };
    tracing::info!(?domains, attempts, "yêu cầu chứng chỉ");
    match issue(app, &domains).await {
        Ok((cert, key)) => {
            let p = parse_pair(&cert, &key).map_err(anyhow::Error::msg)?;
            sqlx::query("UPDATE certificates SET status = 'active', error = NULL, cert_pem = $2, key_sealed = $3, not_after = $4, issuer = $5, attempts = 0, next_attempt_at = $4 - interval '30 days' WHERE id = $1")
                .bind(id)
                .bind(cert)
                .bind(app.tls_box.seal(key.as_bytes())?)
                .bind(p.not_after)
                .bind(p.issuer)
                .execute(&app.db)
                .await?;
        }
        Err(e) => {
            tracing::warn!(?domains, "cấp chứng chỉ lỗi: {e:#}");
            // Giãn dần: 10 phút, 40 phút, 90 phút... Sau 5 lần thì dừng nếu chưa từng cấp được.
            sqlx::query(
                "UPDATE certificates SET error = $2, next_attempt_at = now() + make_interval(mins => 10 * LEAST(attempts, 12) * LEAST(attempts, 12)),
                 status = CASE WHEN cert_pem <> '' THEN 'active' WHEN attempts >= 5 THEN 'failed' ELSE 'pending' END WHERE id = $1",
            )
            .bind(id)
            .bind(format!("{e:#}").chars().take(500).collect::<String>())
            .execute(&app.db)
            .await?;
        }
    }
    Ok(true)
}

async fn account(app: &App) -> Result<Account> {
    let url = &app.cfg.acme_directory;
    let builder = || match &app.cfg.acme_root {
        Some(p) => Account::builder_with_root(p),
        None => Account::builder(),
    };
    let key = format!("acme_account:{url}");
    if let Some(s) = sqlx::query_scalar::<_, String>("SELECT value FROM settings WHERE key = $1")
        .bind(&key)
        .fetch_optional(&app.db)
        .await?
    {
        let c: AccountCredentials = serde_json::from_slice(&app.tls_box.open(&s)?)?;
        return Ok(builder()?.from_credentials(c).await?);
    }
    let (acc, cred) = builder()?
        .create(
            &NewAccount {
                contact: &[],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            url.clone(),
            None,
        )
        .await?;
    sqlx::query("INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value").bind(&key).bind(app.tls_box.seal(&serde_json::to_vec(&cred)?)?).execute(&app.db).await?;
    Ok(acc)
}

async fn issue(app: &App, domains: &[String]) -> Result<(String, String)> {
    let acc = account(app).await.context("đăng ký tài khoản ACME")?;
    let ids: Vec<_> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = acc
        .new_order(&NewOrder::new(&ids))
        .await
        .context("tạo đơn")?;
    let mut tokens = Vec::new();
    let res = async {
        // Đưa hết token xuống gateway trước, rồi mới báo sẵn sàng.
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a?;
            if a.status == AuthorizationStatus::Pending {
                let c = a.challenge(ChallengeType::Http01).ok_or_else(|| anyhow!("máy chủ ACME không hỗ trợ HTTP-01"))?;
                sqlx::query("INSERT INTO acme_challenges (token, key_authorization) VALUES ($1,$2) ON CONFLICT DO NOTHING").bind(&c.token).bind(c.key_authorization().as_str()).execute(&app.db).await?;
                tokens.push(c.token.clone());
            }
        }
        wait_gateways(app).await?;
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a?;
            if a.status == AuthorizationStatus::Pending {
                a.challenge(ChallengeType::Http01).ok_or_else(|| anyhow!("thiếu HTTP-01"))?.set_ready().await?;
            }
        }
        let retry = RetryPolicy::new().timeout(Duration::from_secs(90));
        let st = order.poll_ready(&retry).await?;
        if st != OrderStatus::Ready {
            let mut why = String::new();
            let mut auths = order.authorizations();
            while let Some(Ok(a)) = auths.next().await {
                for p in a.challenges.iter().filter_map(|c| c.error.as_ref()) {
                    why.push_str(p.detail.as_deref().unwrap_or("không rõ lý do"));
                    why.push_str("; ");
                }
            }
            bail!("xác thực tên miền thất bại, kiểm tra DNS đã trỏ về gateway chưa. {why}");
        }
        let key = order.finalize().await?;
        let cert = order.poll_certificate(&retry).await?;
        Ok((cert, key))
    }
    .await;
    sqlx::query("DELETE FROM acme_challenges WHERE token = ANY($1)")
        .bind(&tokens)
        .execute(&app.db)
        .await?;
    res
}

/// Chờ mọi gateway đang hoạt động nhận cấu hình chứa token.
async fn wait_gateways(app: &App) -> Result<()> {
    let want: i64 = sqlx::query_scalar("SELECT version FROM config_state")
        .fetch_one(&app.db)
        .await?;
    for _ in 0..30 {
        let (online, ready): (i64, i64) = sqlx::query_as("SELECT count(*), count(*) FILTER (WHERE config_version >= $1) FROM nodes WHERE last_seen_at > now() - interval '60 seconds'").bind(want).fetch_one(&app.db).await?;
        if online > 0 && online == ready {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("không có gateway nào đang hoạt động hoặc gateway chưa đồng bộ cấu hình")
}
