//! Người dùng, vai trò, khoá API.

use super::{name, List, Page};
use crate::{auth::*, error::*, perm, state::App};
use axum::{
    extract::{Path, Query, State},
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
        .routes(routes!(meta))
        .routes(routes!(list_users, create_user))
        .routes(routes!(update_user, remove_user))
        .routes(routes!(reset_link))
        .routes(routes!(list_roles, create_role))
        .routes(routes!(update_role, remove_role))
        .routes(routes!(list_keys, create_key))
        .routes(routes!(remove_key))
}

pub fn email(s: &str) -> ApiResult<String> {
    let s = s.trim().to_lowercase();
    let ok = s.len() <= 254
        && s.split_once('@').is_some_and(|(l, d)| {
            !l.is_empty()
                && d.contains('.')
                && !d.starts_with('.')
                && !d.ends_with('.')
                && !d.contains('@')
        })
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"'));
    if ok {
        Ok(s)
    } else {
        Err(bad("Email không hợp lệ"))
    }
}

#[derive(Serialize, ToSchema)]
struct Feature {
    key: &'static str,
    label: &'static str,
}

#[derive(Serialize, ToSchema)]
struct Meta {
    permissions: Vec<perm::Permission>,
    features: Vec<Feature>,
    #[schema(value_type = Vec<String>)]
    attack_categories: Vec<waf_types::Category>,
    /// Địa chỉ gateway để trỏ DNS về (tên CNAME hoặc IP).
    edge_targets: Vec<String>,
    /// Máy chủ thư đã được cấu hình, có thể tạo cảnh báo email.
    email_enabled: bool,
}

/// Danh mục quyền, tính năng gói và nhóm tấn công.
#[utoipa::path(get, path = "/meta", tag = "Người dùng", responses((status = 200, body = Meta)))]
async fn meta(State(app): State<App>, _: Actor) -> Json<Meta> {
    Json(Meta {
        permissions: perm::PERMISSIONS.to_vec(),
        features: perm::FEATURES
            .iter()
            .map(|(key, label)| Feature { key, label })
            .collect(),
        attack_categories: waf_types::Category::ALL.to_vec(),
        edge_targets: app.cfg.edge_targets.clone(),
        email_enabled: app.smtp.is_some(),
    })
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct User {
    id: Uuid,
    org_id: Uuid,
    org_name: String,
    org_kind: String,
    role_id: Uuid,
    role_name: String,
    email: String,
    name: String,
    status: String,
    totp_enabled: bool,
    /// Người dùng đã đặt mật khẩu hay chưa.
    activated: bool,
    last_login_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

const USER_SQL: &str = "SELECT u.id, u.org_id, o.name AS org_name, o.kind AS org_kind, u.role_id, r.name AS role_name, u.email, u.name, u.status, u.totp_enabled,
    u.password_hash IS NOT NULL AS activated, u.last_login_at, u.created_at
    FROM users u JOIN organizations o ON o.id = u.org_id JOIN roles r ON r.id = u.role_id";

/// Danh sách người dùng trong phạm vi.
#[utoipa::path(get, path = "/users", tag = "Người dùng", params(List), responses((status = 200, body = Page<User>)))]
async fn list_users(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Page<User>>> {
    a.need("users.read")?;
    let w = format!("WHERE {} AND ($3::uuid IS NULL OR o.id = $3) AND ($4::text IS NULL OR u.email ILIKE $4 OR u.name ILIKE $4)", scope("$1", "$2"));
    let rows = sqlx::query_as(&format!(
        "{USER_SQL} {w} ORDER BY u.created_at DESC LIMIT $5 OFFSET $6"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(l.org_id)
    .bind(l.like())
    .bind(l.per_page())
    .bind(l.offset())
    .fetch_all(&app.db)
    .await?;
    let total = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM users u JOIN organizations o ON o.id = u.org_id {w}"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(l.org_id)
    .bind(l.like())
    .fetch_one(&app.db)
    .await?;
    Ok(l.wrap(rows, total))
}

/// Quyền mà người gọi được phép trao cho người của `kind`.
/// Cùng tổ chức: không vượt quyền của chính mình. Cấp dưới: mọi quyền hợp lệ của cấp đó.
fn grantable(a: &Actor, org: &OrgRef, perms: &[String]) -> ApiResult<()> {
    for p in perms {
        if !perm::allowed(&org.kind, p) {
            return Err(bad(format!("Quyền {p} không áp dụng cho loại tổ chức này")));
        }
        if org.id == a.org_id && !a.can(p) {
            return Err(ApiError::Forbidden(format!(
                "Bạn không thể trao quyền mà mình không có: {p}"
            )));
        }
    }
    Ok(())
}

async fn role_perms(app: &App, role: Uuid, org: &OrgRef) -> ApiResult<Vec<String>> {
    sqlx::query_scalar("SELECT permissions FROM roles WHERE id = $1 AND kind = $2 AND (org_id IS NULL OR org_id = $3)")
        .bind(role)
        .bind(&org.kind)
        .bind(org.id)
        .fetch_optional(&app.db)
        .await?
        .ok_or_else(|| bad("Vai trò không tồn tại hoặc không dành cho tổ chức này"))
}

/// Người dùng đích phải trong phạm vi và không có quyền cao hơn người gọi.
async fn target(app: &App, a: &Actor, id: Uuid) -> ApiResult<(OrgRef, String)> {
    let (org, role, mail): (Uuid, Uuid, String) =
        sqlx::query_as("SELECT org_id, role_id, email FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    let org = a.org(&app.db, org).await?;
    let perms = role_perms(app, role, &org).await?;
    grantable(a, &org, &perms)
        .map_err(|_| ApiError::Forbidden("Người dùng này có quyền cao hơn bạn".into()))?;
    Ok((org, mail))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewUser {
    /// Mặc định là tổ chức của bạn.
    org_id: Option<Uuid>,
    role_id: Uuid,
    email: String,
    name: String,
}

#[derive(Serialize, ToSchema)]
struct ActivationLink {
    user_id: Uuid,
    /// Liên kết dùng một lần để đặt mật khẩu, chỉ hiển thị lần này.
    url: String,
    expires_at: DateTime<Utc>,
}

async fn issue_link(app: &App, user: Uuid) -> ApiResult<ActivationLink> {
    let token = random_token("");
    let expires_at = Utc::now() + chrono::TimeDelta::hours(48);
    sqlx::query("UPDATE users SET activation_hash = $2, activation_expires = $3 WHERE id = $1")
        .bind(user)
        .bind(hash_token(&token))
        .bind(expires_at)
        .execute(&app.db)
        .await?;
    let panel: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(o.panel_domain, po.panel_domain) FROM users u JOIN organizations o ON o.id = u.org_id LEFT JOIN organizations po ON po.id = o.parent_id WHERE u.id = $1",
    )
    .bind(user)
    .fetch_one(&app.db)
    .await?;
    let base = panel.map_or_else(
        || app.cfg.public_url.trim_end_matches('/').to_owned(),
        |d| format!("https://{d}"),
    );
    Ok(ActivationLink {
        user_id: user,
        url: format!("{base}/activate#{token}"),
        expires_at,
    })
}

/// Tạo người dùng và trả về liên kết kích hoạt.
#[utoipa::path(post, path = "/users", tag = "Người dùng", request_body = NewUser, responses((status = 201, body = ActivationLink), (status = 409, body = Problem)))]
async fn create_user(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<NewUser>,
) -> ApiResult<(StatusCode, Json<ActivationLink>)> {
    a.need("users.write")?;
    let org = a.org(&app.db, b.org_id.unwrap_or(a.org_id)).await?;
    grantable(&a, &org, &role_perms(&app, b.role_id, &org).await?)?;
    let mail = email(&b.email)?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (org_id, role_id, email, name) VALUES ($1,$2,$3,$4) RETURNING id",
    )
    .bind(org.id)
    .bind(b.role_id)
    .bind(&mail)
    .bind(name(&b.name)?)
    .fetch_one(&app.db)
    .await
    .map_err(|e| match e.into() {
        ApiError::Conflict(_) => ApiError::Conflict("Email này đã được sử dụng".into()),
        e => e,
    })?;
    audit(
        &app.db,
        &a,
        org.id,
        "user.create",
        &mail,
        json!({ "role_id": b.role_id }),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(issue_link(&app, id).await?)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct EditUser {
    name: Option<String>,
    role_id: Option<Uuid>,
    /// `active` hoặc `disabled`.
    status: Option<String>,
    /// `true` để gỡ xác thực hai bước khi người dùng mất thiết bị.
    #[serde(default)]
    reset_totp: bool,
}

/// Mỗi tổ chức luôn còn ít nhất một người quản lý được người dùng.
async fn keep_admin(tx: &mut sqlx::PgConnection, org: Uuid) -> ApiResult<()> {
    let ok: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM users WHERE org_id = $1) OR EXISTS (SELECT 1 FROM users u JOIN roles r ON r.id = u.role_id WHERE u.org_id = $1 AND u.status = 'active' AND 'users.write' = ANY(r.permissions))",
    )
    .bind(org)
    .fetch_one(tx)
    .await?;
    if ok {
        Ok(())
    } else {
        Err(ApiError::Conflict(
            "Tổ chức cần còn ít nhất một người có quyền quản lý người dùng".into(),
        ))
    }
}

/// Cập nhật người dùng.
#[utoipa::path(patch, path = "/users/{id}", tag = "Người dùng", params(("id" = Uuid, Path)), request_body = EditUser, responses((status = 200, body = User), (status = 403, body = Problem)))]
async fn update_user(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<EditUser>,
) -> ApiResult<Json<User>> {
    a.need("users.write")?;
    let (org, mail) = target(&app, &a, id).await?;
    if id == a.user_id && (b.role_id.is_some() || b.status.is_some() || b.reset_totp) {
        return Err(ApiError::Forbidden(
            "Không thể tự đổi vai trò, trạng thái hoặc gỡ 2FA của mình tại đây".into(),
        ));
    }
    if let Some(r) = b.role_id {
        grantable(&a, &org, &role_perms(&app, r, &org).await?)?;
    }
    if b.status
        .as_deref()
        .is_some_and(|s| !matches!(s, "active" | "disabled"))
    {
        return Err(bad("status cần là active hoặc disabled"));
    }
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE users SET name = COALESCE($2, name), role_id = COALESCE($3, role_id), status = COALESCE($4, status), totp_enabled = totp_enabled AND NOT $5, totp_secret = CASE WHEN $5 THEN NULL ELSE totp_secret END WHERE id = $1")
        .bind(id).bind(b.name.as_deref().map(name).transpose()?).bind(b.role_id).bind(&b.status).bind(b.reset_totp)
        .execute(&mut *tx)
        .await?;
    if b.status.as_deref() == Some("disabled") {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    keep_admin(&mut tx, org.id).await?;
    audit(
        &mut *tx,
        &a,
        org.id,
        "user.update",
        mail,
        json!({ "role_id": b.role_id, "status": b.status, "reset_totp": b.reset_totp }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        sqlx::query_as(&format!("{USER_SQL} WHERE u.id = $1"))
            .bind(id)
            .fetch_one(&app.db)
            .await?,
    ))
}

/// Xoá người dùng cùng phiên và khoá API của họ.
#[utoipa::path(delete, path = "/users/{id}", tag = "Người dùng", params(("id" = Uuid, Path)), responses((status = 204), (status = 409, body = Problem)))]
async fn remove_user(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need("users.write")?;
    let (org, mail) = target(&app, &a, id).await?;
    if id == a.user_id {
        return Err(ApiError::Forbidden(
            "Không thể tự xoá tài khoản của mình".into(),
        ));
    }
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    keep_admin(&mut tx, org.id).await?;
    audit(&mut *tx, &a, org.id, "user.delete", mail, json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Tạo liên kết đặt lại mật khẩu cho người dùng.
#[utoipa::path(post, path = "/users/{id}/reset-link", tag = "Người dùng", params(("id" = Uuid, Path)), responses((status = 200, body = ActivationLink)))]
async fn reset_link(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ActivationLink>> {
    a.need("users.write")?;
    let (org, mail) = target(&app, &a, id).await?;
    audit(&app.db, &a, org.id, "user.reset_link", mail, json!({})).await?;
    Ok(Json(issue_link(&app, id).await?))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Role {
    id: Uuid,
    /// `null` với vai trò hệ thống, không sửa được.
    org_id: Option<Uuid>,
    kind: String,
    name: String,
    description: String,
    permissions: Vec<String>,
    user_count: i64,
}

/// Vai trò dùng được trong một tổ chức: vai trò hệ thống và vai trò riêng.
#[utoipa::path(get, path = "/roles", tag = "Người dùng", params(("org_id" = Option<Uuid>, Query, description = "Mặc định là tổ chức của bạn")), responses((status = 200, body = Vec<Role>)))]
async fn list_roles(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Vec<Role>>> {
    a.need("users.read")?;
    let org = a.org(&app.db, l.org_id.unwrap_or(a.org_id)).await?;
    Ok(Json(
        sqlx::query_as("SELECT r.*, (SELECT count(*) FROM users u WHERE u.role_id = r.id AND u.org_id = $2) AS user_count FROM roles r WHERE r.kind = $1 AND (r.org_id IS NULL OR r.org_id = $2) ORDER BY r.org_id NULLS FIRST, cardinality(r.permissions) DESC")
            .bind(&org.kind)
            .bind(org.id)
            .fetch_all(&app.db)
            .await?,
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct RoleInput {
    name: String,
    #[serde(default)]
    description: String,
    permissions: Vec<String>,
}

/// Tạo vai trò riêng cho tổ chức của bạn.
#[utoipa::path(post, path = "/roles", tag = "Người dùng", request_body = RoleInput, responses((status = 201, body = Role), (status = 403, body = Problem)))]
async fn create_role(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<RoleInput>,
) -> ApiResult<(StatusCode, Json<Role>)> {
    a.need("users.write")?;
    let org = a.org(&app.db, a.org_id).await?;
    grantable(&a, &org, &b.permissions)?;
    let r: Role = sqlx::query_as("INSERT INTO roles (org_id, kind, name, description, permissions) VALUES ($1,$2,$3,$4,$5) RETURNING *, 0::bigint AS user_count")
        .bind(org.id).bind(&org.kind).bind(name(&b.name)?).bind(&b.description).bind(&b.permissions)
        .fetch_one(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        org.id,
        "role.create",
        &r.name,
        json!({ "permissions": r.permissions }),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(r)))
}

/// Vai trò riêng của tổ chức, và người gọi không thấp quyền hơn vai trò đó.
async fn own_role(app: &App, a: &Actor, id: Uuid) -> ApiResult<OrgRef> {
    let org = a.org(&app.db, a.org_id).await?;
    let perms: Vec<String> =
        sqlx::query_scalar("SELECT permissions FROM roles WHERE id = $1 AND org_id = $2")
            .bind(id)
            .bind(a.org_id)
            .fetch_one(&app.db)
            .await?;
    grantable(a, &org, &perms)?;
    Ok(org)
}

/// Sửa vai trò riêng.
#[utoipa::path(put, path = "/roles/{id}", tag = "Người dùng", params(("id" = Uuid, Path)), request_body = RoleInput, responses((status = 200, body = Role), (status = 404, body = Problem)))]
async fn update_role(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<RoleInput>,
) -> ApiResult<Json<Role>> {
    a.need("users.write")?;
    let org = own_role(&app, &a, id).await?;
    grantable(&a, &org, &b.permissions)?;
    let mut tx = app.db.begin().await?;
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org.id)
        .execute(&mut *tx)
        .await?;
    let r: Role = sqlx::query_as("UPDATE roles SET name = $2, description = $3, permissions = $4 WHERE id = $1 RETURNING *, (SELECT count(*) FROM users WHERE role_id = $1) AS user_count")
        .bind(id).bind(name(&b.name)?).bind(&b.description).bind(&b.permissions)
        .fetch_one(&mut *tx)
        .await?;
    keep_admin(&mut tx, org.id).await?;
    audit(
        &mut *tx,
        &a,
        org.id,
        "role.update",
        &r.name,
        json!({ "permissions": r.permissions }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(r))
}

/// Xoá vai trò riêng chưa có người dùng.
#[utoipa::path(delete, path = "/roles/{id}", tag = "Người dùng", params(("id" = Uuid, Path)), responses((status = 204), (status = 409, body = Problem)))]
async fn remove_role(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need("users.write")?;
    own_role(&app, &a, id).await?;
    let nm: String = sqlx::query_scalar("DELETE FROM roles WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, a.org_id, "role.delete", nm, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct ApiKey {
    id: Uuid,
    name: String,
    /// Phần đầu của khoá để nhận biết.
    prefix: String,
    permissions: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
struct NewKeyResult {
    #[serde(flatten)]
    info: ApiKey,
    /// Khoá đầy đủ, chỉ hiển thị một lần.
    key: String,
}

/// Khoá API của bạn.
#[utoipa::path(get, path = "/api-keys", tag = "Khoá API", responses((status = 200, body = Vec<ApiKey>)))]
async fn list_keys(State(app): State<App>, a: Actor) -> ApiResult<Json<Vec<ApiKey>>> {
    a.need("apikeys.write")?;
    Ok(Json(sqlx::query_as("SELECT id, name, prefix, permissions, expires_at, last_used_at, created_at FROM api_keys WHERE user_id = $1 ORDER BY created_at DESC").bind(a.user_id).fetch_all(&app.db).await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewKey {
    name: String,
    /// Tập con quyền của bạn.
    permissions: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
}

/// Tạo khoá API. Quyền hiệu lực là phần giao giữa khoá và vai trò hiện tại của bạn.
#[utoipa::path(post, path = "/api-keys", tag = "Khoá API", request_body = NewKey, responses((status = 201, body = NewKeyResult), (status = 402, body = Problem)))]
async fn create_key(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<NewKey>,
) -> ApiResult<(StatusCode, Json<NewKeyResult>)> {
    a.need("apikeys.write")?;
    a.need_session()?;
    let org = a.org(&app.db, a.org_id).await?;
    org.feature("api_access")?;
    if b.permissions.is_empty() {
        return Err(bad("Chọn ít nhất một quyền"));
    }
    grantable(&a, &org, &b.permissions)?;
    if b.expires_at.is_some_and(|t| t <= Utc::now()) {
        return Err(bad("Ngày hết hạn phải ở tương lai"));
    }
    let key = random_token("hwaf_");
    let info: ApiKey = sqlx::query_as("INSERT INTO api_keys (user_id, name, prefix, key_hash, permissions, expires_at) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, name, prefix, permissions, expires_at, last_used_at, created_at")
        .bind(a.user_id).bind(name(&b.name)?).bind(&key[..12]).bind(hash_token(&key)).bind(&b.permissions).bind(b.expires_at)
        .fetch_one(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "apikey.create",
        &info.name,
        json!({ "permissions": info.permissions }),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(NewKeyResult { info, key })))
}

/// Thu hồi khoá API.
#[utoipa::path(delete, path = "/api-keys/{id}", tag = "Khoá API", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove_key(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need("apikeys.write")?;
    let nm: String =
        sqlx::query_scalar("DELETE FROM api_keys WHERE id = $1 AND user_id = $2 RETURNING name")
            .bind(id)
            .bind(a.user_id)
            .fetch_one(&app.db)
            .await?;
    audit(&app.db, &a, a.org_id, "apikey.delete", nm, json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}
