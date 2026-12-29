use crate::{auth::*, error::*, perm, state::App};
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{AppendHeaders, IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(login))
        .routes(routes!(logout))
        .routes(routes!(me))
        .routes(routes!(change_password))
        .routes(routes!(activate))
        .routes(routes!(totp_setup))
        .routes(routes!(totp_enable))
        .routes(routes!(totp_disable))
        .routes(routes!(sessions))
        .routes(routes!(revoke_session))
        .routes(routes!(branding))
}

#[derive(Deserialize, ToSchema)]
struct Login {
    #[schema(example = "admin@example.vn")]
    email: String,
    password: String,
    /// Mã 6 số, bắt buộc khi tài khoản bật xác thực hai bước.
    totp: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct Me {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub role: String,
    pub org_id: Uuid,
    pub org_name: String,
    /// `platform`, `reseller` hoặc `client`.
    pub org_kind: String,
    pub permissions: Vec<String>,
    /// Tính năng trong gói; rỗng với nền tảng vì không giới hạn.
    pub features: Vec<String>,
    pub totp_enabled: bool,
}

fn set_cookie(app: &App, v: &str, max_age: i64) -> String {
    format!(
        "{COOKIE}={v}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if app.secure_cookies() { "; Secure" } else { "" }
    )
}

/// Đăng nhập, nhận cookie phiên HttpOnly.
#[utoipa::path(post, path = "/auth/login", tag = "Xác thực", request_body = Login, security(()),
    responses((status = 204, description = "Đã đăng nhập"), (status = 401, body = Problem, description = "`invalid_credentials` hoặc `totp_required`"), (status = 429, body = Problem)))]
async fn login(
    State(app): State<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
    Body(b): Body<Login>,
) -> ApiResult<Response> {
    let ip = client_ip(&app, &h, Some(peer));
    let email = b.email.trim().to_lowercase();
    let (ki, ke) = (format!("ip:{ip}"), format!("user:{email}"));
    if app.attempts.blocked(&ki, 30) || app.attempts.blocked(&ke, 10) {
        return Err(ApiError::TooMany);
    }
    let fail = |code, msg| {
        app.attempts.fail(&ki);
        app.attempts.fail(&ke);
        ApiError::Unauthorized(code, msg)
    };
    #[derive(sqlx::FromRow)]
    struct U {
        id: Uuid,
        org_id: Uuid,
        password_hash: Option<String>,
        totp_secret: Option<String>,
        totp_enabled: bool,
        totp_last_step: i64,
        active: bool,
    }
    let u: Option<U> = sqlx::query_as(
        "SELECT u.id, u.org_id, u.password_hash, u.totp_secret, u.totp_enabled, u.totp_last_step,
                (u.status = 'active' AND o.status = 'active' AND COALESCE(po.status, 'active') = 'active') AS active
         FROM users u JOIN organizations o ON o.id = u.org_id LEFT JOIN organizations po ON po.id = o.parent_id WHERE lower(u.email) = $1",
    )
    .bind(&email)
    .fetch_optional(&app.db)
    .await?;
    let ok = verify_password(b.password, u.as_ref().and_then(|u| u.password_hash.clone())).await;
    let Some(u) = u.filter(|_| ok) else {
        return Err(fail(
            "invalid_credentials",
            "Email hoặc mật khẩu không đúng",
        ));
    };
    if !u.active {
        return Err(ApiError::Forbidden(
            "Tài khoản hoặc tổ chức đang bị tạm ngưng".into(),
        ));
    }
    if u.totp_enabled {
        let Some(code) = b.totp.filter(|c| !c.trim().is_empty()) else {
            return Err(ApiError::Unauthorized(
                "totp_required",
                "Nhập mã xác thực hai bước",
            ));
        };
        let secret = app
            .totp_box
            .open(u.totp_secret.as_deref().unwrap_or_default())?;
        let Some(step) = totp::verify(&secret, &code, Utc::now().timestamp(), u.totp_last_step)
        else {
            return Err(fail(
                "totp_invalid",
                "Mã xác thực không đúng hoặc đã được dùng",
            ));
        };
        let used = sqlx::query(
            "UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2",
        )
        .bind(u.id)
        .bind(step)
        .execute(&app.db)
        .await?;
        if used.rows_affected() == 0 {
            return Err(fail(
                "totp_invalid",
                "Mã xác thực không đúng hoặc đã được dùng",
            ));
        }
    }
    app.attempts.clear(&ke);
    let token = random_token("");
    let ua: String = h
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .take(300)
        .collect();
    sqlx::query("INSERT INTO sessions (user_id, token_hash, ip, user_agent, expires_at) VALUES ($1,$2,$3,$4, now() + make_interval(hours => $5))")
        .bind(u.id)
        .bind(hash_token(&token))
        .bind(&ip)
        .bind(ua)
        .bind(SESSION_HOURS as i32)
        .execute(&app.db)
        .await?;
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(u.id)
        .execute(&app.db)
        .await?;
    sqlx::query("INSERT INTO audit_logs (org_id, user_id, actor, ip, action, target) VALUES ($1,$2,$3,$4,'auth.login',$3)").bind(u.org_id).bind(u.id).bind(&email).bind(&ip).execute(&app.db).await?;
    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(
            header::SET_COOKIE,
            set_cookie(&app, &token, SESSION_HOURS * 3600),
        )]),
    )
        .into_response())
}

/// Đăng xuất phiên hiện tại.
#[utoipa::path(post, path = "/auth/logout", tag = "Xác thực", responses((status = 204)))]
async fn logout(State(app): State<App>, a: Actor) -> ApiResult<Response> {
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(a.need_session()?)
        .execute(&app.db)
        .await?;
    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(header::SET_COOKIE, set_cookie(&app, "", 0))]),
    )
        .into_response())
}

/// Thông tin người dùng hiện tại và quyền hiệu lực.
#[utoipa::path(get, path = "/auth/me", tag = "Xác thực", responses((status = 200, body = Me), (status = 401, body = Problem)))]
async fn me(State(app): State<App>, a: Actor) -> ApiResult<Json<Me>> {
    let (name, role, org_name, totp_enabled, features): (String, String, String, bool, Vec<String>) = sqlx::query_as(
        "SELECT u.name, r.name, o.name, u.totp_enabled, COALESCE(p.features, '{}') FROM users u JOIN roles r ON r.id = u.role_id JOIN organizations o ON o.id = u.org_id LEFT JOIN plans p ON p.id = o.plan_id WHERE u.id = $1",
    )
    .bind(a.user_id)
    .fetch_one(&app.db)
    .await?;
    let mut permissions: Vec<_> = a.perms.into_iter().collect();
    permissions.sort();
    Ok(Json(Me {
        id: a.user_id,
        email: a.email,
        name,
        role,
        org_id: a.org_id,
        org_name,
        org_kind: a.kind,
        permissions,
        features,
        totp_enabled,
    }))
}

#[derive(Deserialize, ToSchema)]
struct ChangePassword {
    current_password: String,
    new_password: String,
}

/// Kiểm tra mật khẩu hiện tại, có giới hạn số lần thử.
async fn confirm_password(app: &App, a: &Actor, p: String) -> ApiResult<()> {
    let key = format!("confirm:{}", a.user_id);
    if app.attempts.blocked(&key, 10) {
        return Err(ApiError::TooMany);
    }
    let h: Option<String> = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(a.user_id)
        .fetch_one(&app.db)
        .await?;
    if !verify_password(p, h).await {
        app.attempts.fail(&key);
        return Err(bad("Mật khẩu hiện tại không đúng"));
    }
    app.attempts.clear(&key);
    Ok(())
}

/// Đổi mật khẩu và đăng xuất mọi phiên khác.
#[utoipa::path(post, path = "/auth/password", tag = "Xác thực", request_body = ChangePassword, responses((status = 204), (status = 422, body = Problem)))]
async fn change_password(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<ChangePassword>,
) -> ApiResult<StatusCode> {
    let sid = a.need_session()?;
    check_password_strength(&b.new_password)?;
    confirm_password(&app, &a, b.current_password).await?;
    let h = hash_password(b.new_password).await?;
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(a.user_id)
        .bind(h)
        .execute(&app.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id <> $2")
        .bind(a.user_id)
        .bind(sid)
        .execute(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "auth.password_changed",
        &a.email,
        serde_json::json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
struct Activate {
    /// Token trong liên kết kích hoạt.
    token: String,
    password: String,
}

/// Đặt mật khẩu bằng liên kết kích hoạt hoặc khôi phục (dùng một lần).
#[utoipa::path(post, path = "/auth/activate", tag = "Xác thực", request_body = Activate, security(()), responses((status = 204), (status = 422, body = Problem)))]
async fn activate(State(app): State<App>, Body(b): Body<Activate>) -> ApiResult<StatusCode> {
    check_password_strength(&b.password)?;
    let h = hash_password(b.password).await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE users SET password_hash = $2, activation_hash = NULL, activation_expires = NULL WHERE activation_hash = $1 AND activation_expires > now() RETURNING id",
    )
    .bind(hash_token(&b.token))
    .bind(h)
    .fetch_optional(&app.db)
    .await?;
    let id = id.ok_or_else(|| bad("Liên kết không hợp lệ hoặc đã hết hạn"))?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(id)
        .execute(&app.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
struct TotpSetup {
    /// Khoá Base32 để nhập tay.
    secret: String,
    otpauth_url: String,
}

/// Tạo khoá xác thực hai bước (chưa có hiệu lực tới khi xác nhận).
#[utoipa::path(post, path = "/auth/totp/setup", tag = "Xác thực", responses((status = 200, body = TotpSetup)))]
async fn totp_setup(State(app): State<App>, a: Actor) -> ApiResult<Json<TotpSetup>> {
    a.need_session()?;
    let s = totp::new_secret();
    let n = sqlx::query(
        "UPDATE users SET totp_secret = $2, totp_last_step = 0 WHERE id = $1 AND NOT totp_enabled",
    )
    .bind(a.user_id)
    .bind(app.totp_box.seal(&s)?)
    .execute(&app.db)
    .await?;
    if n.rows_affected() == 0 {
        return Err(ApiError::Conflict("Xác thực hai bước đang bật".into()));
    }
    let secret = totp::base32(&s);
    let label: String = url::form_urlencoded::byte_serialize(a.email.as_bytes()).collect();
    Ok(Json(TotpSetup {
        otpauth_url: format!(
            "otpauth://totp/HiTechCloud%20WAF:{label}?secret={secret}&issuer=HiTechCloud%20WAF"
        ),
        secret,
    }))
}

#[derive(Deserialize, ToSchema)]
struct TotpCode {
    code: String,
}

/// Bật xác thực hai bước sau khi nhập đúng mã.
#[utoipa::path(post, path = "/auth/totp/enable", tag = "Xác thực", request_body = TotpCode, responses((status = 204), (status = 422, body = Problem)))]
async fn totp_enable(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<TotpCode>,
) -> ApiResult<StatusCode> {
    a.need_session()?;
    let s: Option<String> = sqlx::query_scalar("SELECT totp_secret FROM users WHERE id = $1")
        .bind(a.user_id)
        .fetch_one(&app.db)
        .await?;
    let s = app
        .totp_box
        .open(&s.ok_or_else(|| bad("Hãy tạo khoá trước"))?)?;
    let step = totp::verify(&s, &b.code, Utc::now().timestamp(), 0)
        .ok_or_else(|| bad("Mã không đúng. Kiểm tra giờ trên điện thoại rồi thử lại"))?;
    sqlx::query("UPDATE users SET totp_enabled = true, totp_last_step = $2 WHERE id = $1")
        .bind(a.user_id)
        .bind(step)
        .execute(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "auth.totp_enabled",
        &a.email,
        serde_json::json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
struct PasswordOnly {
    password: String,
}

/// Tắt xác thực hai bước.
#[utoipa::path(post, path = "/auth/totp/disable", tag = "Xác thực", request_body = PasswordOnly, responses((status = 204)))]
async fn totp_disable(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<PasswordOnly>,
) -> ApiResult<StatusCode> {
    a.need_session()?;
    confirm_password(&app, &a, b.password).await?;
    sqlx::query("UPDATE users SET totp_enabled = false, totp_secret = NULL WHERE id = $1")
        .bind(a.user_id)
        .execute(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "auth.totp_disabled",
        &a.email,
        serde_json::json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct SessionInfo {
    id: Uuid,
    ip: String,
    user_agent: String,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    current: bool,
}

/// Các phiên đăng nhập đang hoạt động của bạn.
#[utoipa::path(get, path = "/auth/sessions", tag = "Xác thực", responses((status = 200, body = Vec<SessionInfo>)))]
async fn sessions(State(app): State<App>, a: Actor) -> ApiResult<Json<Vec<SessionInfo>>> {
    let sid = a.need_session()?;
    Ok(Json(
        sqlx::query_as("SELECT id, ip, user_agent, created_at, last_seen_at, id = $2 AS current FROM sessions WHERE user_id = $1 AND expires_at > now() ORDER BY last_seen_at DESC")
            .bind(a.user_id)
            .bind(sid)
            .fetch_all(&app.db)
            .await?,
    ))
}

/// Đăng xuất một phiên.
#[utoipa::path(delete, path = "/auth/sessions/{id}", tag = "Xác thực", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn revoke_session(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need_session()?;
    let n = sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(a.user_id)
        .execute(&app.db)
        .await?;
    if n.rows_affected() == 0 {
        Err(ApiError::NotFound)
    } else {
        Ok(StatusCode::NO_CONTENT)
    }
}

#[derive(Serialize, Deserialize, ToSchema, Default, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Branding {
    pub name: String,
    /// URL HTTPS của logo.
    pub logo_url: String,
    /// Màu nhấn dạng `#rrggbb`.
    pub color: String,
    pub support_email: String,
}

impl Branding {
    pub fn validate(&self) -> ApiResult<()> {
        if self.name.chars().count() > 60 {
            return Err(bad("Tên thương hiệu tối đa 60 ký tự"));
        }
        if !self.logo_url.is_empty()
            && !(self.logo_url.starts_with("https://")
                && self.logo_url.len() <= 500
                && url::Url::parse(&self.logo_url).is_ok())
        {
            return Err(bad("Logo cần là URL https"));
        }
        let hex = self
            .color
            .strip_prefix('#')
            .is_some_and(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_hexdigit()));
        if !self.color.is_empty() && !hex {
            return Err(bad("Màu cần theo dạng #rrggbb"));
        }
        if !self.support_email.is_empty() {
            super::access::email(&self.support_email)?;
        }
        Ok(())
    }
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
struct BrandingQuery {
    /// Tên miền giao diện; mặc định lấy từ header Host.
    host: Option<String>,
}

/// Thương hiệu theo tên miền giao diện, dùng cho trang đăng nhập.
#[utoipa::path(get, path = "/branding", tag = "Xác thực", params(BrandingQuery), security(()), responses((status = 200, body = Branding)))]
async fn branding(
    State(app): State<App>,
    h: HeaderMap,
    Query(q): Query<BrandingQuery>,
) -> ApiResult<Json<Branding>> {
    let host = q.host.unwrap_or_else(|| {
        h.get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    });
    let host = host.split(':').next().unwrap_or("").to_ascii_lowercase();
    let b: Option<sqlx::types::Json<Branding>> = sqlx::query_scalar(
        "SELECT o.branding FROM organizations o JOIN plans p ON p.id = o.plan_id WHERE o.panel_domain = $1 AND o.status = 'active' AND 'white_label' = ANY(p.features)",
    )
    .bind(host)
    .fetch_optional(&app.db)
    .await?;
    let mut b = b.map(|b| b.0).unwrap_or_default();
    if b.name.is_empty() {
        b.name = "HiTechCloud WAF".into();
    }
    Ok(Json(b))
}

/// Tạo dữ liệu ban đầu: tổ chức nền tảng, vai trò hệ thống, gói mẫu và quản trị viên.
pub async fn bootstrap(app: &App) -> anyhow::Result<()> {
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(7231001)")
        .execute(&mut *tx)
        .await?;
    for (kind, name, desc, perms) in perm::SYSTEM_ROLES {
        sqlx::query(
            "INSERT INTO roles (kind, name, description, permissions) VALUES ($1,$2,$3,$4)
             ON CONFLICT (org_id, kind, name) DO UPDATE SET description = EXCLUDED.description, permissions = EXCLUDED.permissions",
        )
        .bind(kind)
        .bind(name)
        .bind(desc)
        .bind(perm::expand(kind, perms))
        .execute(&mut *tx)
        .await?;
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations)")
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        let email = app
            .cfg
            .admin_email
            .clone()
            .ok_or_else(|| anyhow::anyhow!("lần chạy đầu cần WAF_ADMIN_EMAIL"))?
            .trim()
            .to_lowercase();
        let org: Uuid = sqlx::query_scalar("INSERT INTO organizations (kind, name) VALUES ('platform', 'HiTechCloud') RETURNING id").fetch_one(&mut *tx).await?;
        let role: Uuid = sqlx::query_scalar(
            "SELECT id FROM roles WHERE org_id IS NULL AND kind = 'platform' AND name = $1",
        )
        .bind(perm::SYSTEM_ROLES[0].1)
        .fetch_one(&mut *tx)
        .await?;
        let token = random_token("");
        sqlx::query("INSERT INTO users (org_id, role_id, email, name, activation_hash, activation_expires) VALUES ($1,$2,$3,'Quản trị viên',$4, now() + interval '7 days')")
            .bind(org)
            .bind(role)
            .bind(&email)
            .bind(hash_token(&token))
            .execute(&mut *tx)
            .await?;
        let all: Vec<&str> = perm::FEATURES.iter().map(|f| f.0).collect();
        for (kind, name, sites, clients, rules, reqs, days, feats) in [
            (
                "client",
                "Cơ bản",
                1,
                0,
                5,
                1_000_000i64,
                7,
                &["custom_rules", "acme"][..],
            ),
            (
                "client",
                "Chuyên nghiệp",
                10,
                0,
                100,
                50_000_000,
                30,
                &all[..7],
            ),
            (
                "reseller",
                "Đại lý",
                200,
                100,
                1000,
                1_000_000_000,
                90,
                &all[..],
            ),
        ] {
            sqlx::query("INSERT INTO plans (owner_org_id, kind, name, max_sites, max_clients, max_rules, monthly_requests, retention_days, features) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)")
                .bind(org).bind(kind).bind(name).bind(sites).bind(clients).bind(rules).bind(reqs).bind(days).bind(feats)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        tracing::warn!(
            "Liên kết đặt mật khẩu cho {email} (hiệu lực 7 ngày): {}/activate#{token}",
            app.cfg.public_url.trim_end_matches('/')
        );
        return Ok(());
    }
    tx.commit().await?;
    Ok(())
}
