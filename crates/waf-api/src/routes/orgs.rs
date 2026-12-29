use super::{auth::Branding, name, List, Page};
use crate::{
    auth::*,
    error::*,
    perm::{self, CLIENT, PLATFORM, RESELLER},
    state::App,
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{types::Json as Db, PgConnection};
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

pub fn router() -> OpenApiRouter<App> {
    OpenApiRouter::new()
        .routes(routes!(list, create))
        .routes(routes!(get_one, update, remove))
        .routes(routes!(list_plans, create_plan))
        .routes(routes!(update_plan, remove_plan))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Org {
    id: Uuid,
    parent_id: Option<Uuid>,
    parent_name: Option<String>,
    kind: String,
    name: String,
    status: String,
    plan_id: Option<Uuid>,
    plan_name: Option<String>,
    allow_private_upstream: bool,
    #[schema(value_type = Branding)]
    branding: Db<Branding>,
    panel_domain: Option<String>,
    /// Mã tham chiếu tới hệ thống billing bên ngoài.
    external_ref: Option<String>,
    /// Số website, tính cả khách hàng cấp dưới.
    site_count: i64,
    client_count: i64,
    max_sites: Option<i32>,
    max_clients: Option<i32>,
    /// Số request trong tháng này, tính cả khách hàng cấp dưới.
    requests_month: i64,
    monthly_requests: Option<i64>,
    created_at: DateTime<Utc>,
}

const ORG_SQL: &str = "SELECT o.id, o.parent_id, po.name AS parent_name, o.kind, o.name, o.status, o.plan_id, p.name AS plan_name,
    o.allow_private_upstream, o.branding, o.panel_domain, o.external_ref, p.max_sites, p.max_clients, p.monthly_requests, o.created_at,
    (SELECT count(*) FROM sites s JOIN organizations c ON c.id = s.org_id WHERE c.id = o.id OR (o.kind = 'reseller' AND c.parent_id = o.id)) AS site_count,
    (SELECT count(*) FROM organizations c WHERE c.parent_id = o.id AND c.kind = 'client') AS client_count,
    (SELECT COALESCE(sum(m.requests), 0)::bigint FROM stats_minute m JOIN sites s ON s.id = m.site_id JOIN organizations c ON c.id = s.org_id
      WHERE m.minute >= date_trunc('month', now()) AND (c.id = o.id OR (o.kind = 'reseller' AND c.parent_id = o.id))) AS requests_month
    FROM organizations o LEFT JOIN organizations po ON po.id = o.parent_id LEFT JOIN plans p ON p.id = o.plan_id";

/// Danh sách tổ chức trong phạm vi. `org_id` lọc theo tổ chức cha.
#[utoipa::path(get, path = "/organizations", tag = "Tổ chức", params(List, ("kind" = Option<String>, Query, description = "`reseller` hoặc `client`")), responses((status = 200, body = Page<Org>)))]
async fn list(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
    Query(k): Query<Kind>,
) -> ApiResult<Json<Page<Org>>> {
    a.need("orgs.read")?;
    let w = format!("WHERE {} AND o.id <> $1 AND ($3::text IS NULL OR o.kind = $3) AND ($4::text IS NULL OR o.name ILIKE $4 OR o.external_ref ILIKE $4) AND ($5::uuid IS NULL OR o.parent_id = $5)", scope("$1", "$2"));
    let rows = sqlx::query_as(&format!(
        "{ORG_SQL} {w} ORDER BY o.created_at DESC LIMIT $6 OFFSET $7"
    ))
    .bind(a.org_id)
    .bind(a.is_platform())
    .bind(&k.kind)
    .bind(l.like())
    .bind(l.org_id)
    .bind(l.per_page())
    .bind(l.offset())
    .fetch_all(&app.db)
    .await?;
    let total = sqlx::query_scalar(&format!("SELECT count(*) FROM organizations o {w}"))
        .bind(a.org_id)
        .bind(a.is_platform())
        .bind(&k.kind)
        .bind(l.like())
        .bind(l.org_id)
        .fetch_one(&app.db)
        .await?;
    Ok(l.wrap(rows, total))
}

#[derive(Deserialize)]
struct Kind {
    kind: Option<String>,
}

async fn load(app: &App, a: &Actor, id: Uuid) -> ApiResult<Org> {
    a.org(&app.db, id).await?;
    Ok(sqlx::query_as(&format!("{ORG_SQL} WHERE o.id = $1"))
        .bind(id)
        .fetch_one(&app.db)
        .await?)
}

/// Chi tiết tổ chức. Mọi người dùng xem được tổ chức của mình.
#[utoipa::path(get, path = "/organizations/{id}", tag = "Tổ chức", params(("id" = Uuid, Path)), responses((status = 200, body = Org), (status = 404, body = Problem)))]
async fn get_one(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<Json<Org>> {
    if id != a.org_id {
        a.need("orgs.read")?;
    }
    Ok(Json(load(&app, &a, id).await?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct NewOrg {
    name: String,
    /// `reseller` (chỉ nền tảng tạo được) hoặc `client`.
    kind: String,
    /// Đại lý quản lý; bỏ trống nghĩa là trực thuộc tổ chức của bạn.
    parent_id: Option<Uuid>,
    plan_id: Uuid,
    external_ref: Option<String>,
}

/// Khoá hàng tổ chức cha rồi kiểm tra hạn mức, tránh hai yêu cầu đồng thời cùng vượt.
async fn check_client_quota(tx: &mut PgConnection, parent: Uuid) -> ApiResult<()> {
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(parent)
        .execute(&mut *tx)
        .await?;
    let (n, max): (i64, Option<i32>) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM organizations WHERE parent_id = o.id), p.max_clients FROM organizations o LEFT JOIN plans p ON p.id = o.plan_id WHERE o.id = $1",
    )
    .bind(parent)
    .fetch_one(&mut *tx)
    .await?;
    if max.is_some_and(|m| n >= m as i64) {
        return Err(ApiError::Quota(format!(
            "Đã đạt giới hạn {} khách hàng của gói",
            max.unwrap_or(0)
        )));
    }
    Ok(())
}

/// Gói phải do tổ chức cha phát hành và đúng loại.
async fn check_plan(tx: &mut PgConnection, plan: Uuid, parent: Uuid, kind: &str) -> ApiResult<()> {
    let ok: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM plans WHERE id = $1 AND owner_org_id = $2 AND kind = $3 AND active)").bind(plan).bind(parent).bind(kind).fetch_one(tx).await?;
    if ok {
        Ok(())
    } else {
        Err(bad(
            "Gói dịch vụ không tồn tại, đã ngừng bán hoặc không dành cho loại tổ chức này",
        ))
    }
}

/// Tạo đại lý hoặc khách hàng.
#[utoipa::path(post, path = "/organizations", tag = "Tổ chức", request_body = NewOrg, responses((status = 201, body = Org), (status = 402, body = Problem), (status = 422, body = Problem)))]
async fn create(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<NewOrg>,
) -> ApiResult<(StatusCode, Json<Org>)> {
    a.need("orgs.write")?;
    let parent = a.org(&app.db, b.parent_id.unwrap_or(a.org_id)).await?;
    match (parent.kind.as_str(), b.kind.as_str()) {
        (PLATFORM, RESELLER | CLIENT) | (RESELLER, CLIENT) => {}
        _ => return Err(bad("Không thể tạo loại tổ chức này ở đây")),
    }
    let mut tx = app.db.begin().await?;
    check_client_quota(&mut tx, parent.id).await?;
    check_plan(&mut tx, b.plan_id, parent.id, &b.kind).await?;
    let id: Uuid = sqlx::query_scalar("INSERT INTO organizations (parent_id, kind, name, plan_id, external_ref) VALUES ($1,$2,$3,$4,$5) RETURNING id")
        .bind(parent.id).bind(&b.kind).bind(name(&b.name)?).bind(b.plan_id).bind(b.external_ref)
        .fetch_one(&mut *tx)
        .await?;
    audit(
        &mut *tx,
        &a,
        id,
        "org.create",
        &b.name,
        json!({ "kind": b.kind }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(load(&app, &a, id).await?)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct EditOrg {
    name: Option<String>,
    /// `active` hoặc `suspended`. Tạm ngưng khiến website trả về 503 và khoá đăng nhập.
    status: Option<String>,
    plan_id: Option<Uuid>,
    external_ref: Option<String>,
    /// Cho phép máy chủ gốc ở mạng nội bộ; chỉ nền tảng đổi được.
    allow_private_upstream: Option<bool>,
    branding: Option<Branding>,
    /// Tên miền giao diện riêng; chuỗi rỗng để xoá. Chỉ nền tảng đổi được.
    panel_domain: Option<String>,
}

/// Cập nhật tổ chức. Tổ chức của bạn chỉ sửa được tên và thương hiệu.
#[utoipa::path(patch, path = "/organizations/{id}", tag = "Tổ chức", params(("id" = Uuid, Path)), request_body = EditOrg, responses((status = 200, body = Org), (status = 403, body = Problem)))]
async fn update(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<EditOrg>,
) -> ApiResult<Json<Org>> {
    let org = a.org(&app.db, id).await?;
    let own = id == a.org_id;
    let admin = b.name.is_some()
        || b.status.is_some()
        || b.plan_id.is_some()
        || b.external_ref.is_some()
        || b.allow_private_upstream.is_some()
        || b.panel_domain.is_some();
    if admin {
        a.need("orgs.write")?;
    }
    if own && (b.status.is_some() || b.plan_id.is_some() || b.external_ref.is_some()) {
        return Err(ApiError::Forbidden(
            "Không thể tự đổi trạng thái hoặc gói của tổ chức mình".into(),
        ));
    }
    if (b.allow_private_upstream.is_some() || b.panel_domain.is_some()) && !a.is_platform() {
        return Err(ApiError::Forbidden(
            "Chỉ quản trị nền tảng đổi được mục này".into(),
        ));
    }
    if let Some(br) = &b.branding {
        a.need("branding.write")?;
        if org.kind == CLIENT {
            return Err(bad("Thương hiệu chỉ áp dụng cho đại lý"));
        }
        org.feature("white_label")?;
        br.validate()?;
    }
    if b.status
        .as_deref()
        .is_some_and(|s| !matches!(s, "active" | "suspended"))
    {
        return Err(bad("status cần là active hoặc suspended"));
    }
    let panel = match b.panel_domain.as_deref().map(str::trim) {
        Some("") => Some(None),
        Some(d) => Some(Some(super::sites::domain(d)?)),
        None => None,
    };
    let mut tx = app.db.begin().await?;
    if let (Some(p), Some(parent)) = (b.plan_id, org.parent_id) {
        check_plan(&mut tx, p, parent, &org.kind).await?;
    }
    let nm = b.name.as_deref().map(name).transpose()?;
    sqlx::query(
        "UPDATE organizations SET name = COALESCE($2, name), status = COALESCE($3, status), plan_id = COALESCE($4, plan_id), external_ref = COALESCE($5, external_ref),
         allow_private_upstream = COALESCE($6, allow_private_upstream), branding = COALESCE($7, branding), panel_domain = CASE WHEN $8 THEN $9 ELSE panel_domain END WHERE id = $1",
    )
    .bind(id).bind(&nm).bind(&b.status).bind(b.plan_id).bind(&b.external_ref).bind(b.allow_private_upstream).bind(b.branding.as_ref().map(|x| Db(x.clone()))).bind(panel.is_some()).bind(panel.clone().flatten())
    .execute(&mut *tx)
    .await?;
    audit(&mut *tx, &a, id, "org.update", id, json!({ "name": nm, "status": b.status, "plan_id": b.plan_id, "allow_private_upstream": b.allow_private_upstream, "panel_domain": panel.flatten(), "branding": b.branding.is_some() })).await?;
    tx.commit().await?;
    Ok(Json(load(&app, &a, id).await?))
}

/// Xoá tổ chức. Cần xoá hết website và khách hàng cấp dưới trước.
#[utoipa::path(delete, path = "/organizations/{id}", tag = "Tổ chức", params(("id" = Uuid, Path)), responses((status = 204), (status = 409, body = Problem)))]
async fn remove(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    a.need("orgs.write")?;
    a.org(&app.db, id).await?;
    if id == a.org_id {
        return Err(ApiError::Forbidden("Không thể xoá tổ chức của mình".into()));
    }
    let mut tx = app.db.begin().await?;
    let nm: String = sqlx::query_scalar("DELETE FROM organizations WHERE id = $1 RETURNING name")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| match e.into() {
            ApiError::Conflict(_) => {
                ApiError::Conflict("Hãy xoá website và khách hàng thuộc tổ chức này trước".into())
            }
            e => e,
        })?;
    audit(
        &mut *tx,
        &a,
        a.org_id,
        "org.delete",
        nm,
        json!({ "id": id }),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Plan {
    id: Uuid,
    owner_org_id: Option<Uuid>,
    kind: String,
    name: String,
    max_sites: i32,
    max_clients: i32,
    /// Số quy tắc tuỳ chỉnh tối đa.
    max_rules: i32,
    /// Hạn mức mềm: chỉ dùng để cảnh báo, không ngắt dịch vụ.
    monthly_requests: i64,
    retention_days: i32,
    features: Vec<String>,
    price_vnd: i64,
    active: bool,
    org_count: i64,
}

const PLAN_SQL: &str = "SELECT p.*, (SELECT count(*) FROM organizations x WHERE x.plan_id = p.id) AS org_count FROM plans p";

/// Gói dịch vụ do tổ chức của bạn phát hành.
#[utoipa::path(get, path = "/plans", tag = "Gói dịch vụ", params(("org_id" = Option<Uuid>, Query, description = "Xem gói do tổ chức này phát hành")), responses((status = 200, body = Vec<Plan>)))]
async fn list_plans(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Vec<Plan>>> {
    a.need("plans.read")?;
    let org = a.org(&app.db, l.org_id.unwrap_or(a.org_id)).await?;
    Ok(Json(
        sqlx::query_as(&format!(
            "{PLAN_SQL} WHERE p.owner_org_id = $1 ORDER BY p.kind, p.price_vnd, p.name"
        ))
        .bind(org.id)
        .fetch_all(&app.db)
        .await?,
    ))
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct PlanInput {
    kind: String,
    name: String,
    max_sites: i32,
    #[serde(default)]
    max_clients: i32,
    max_rules: i32,
    monthly_requests: i64,
    retention_days: i32,
    /// Xem `/meta` để biết các giá trị hợp lệ.
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    price_vnd: i64,
    #[serde(default = "yes")]
    active: bool,
}

fn yes() -> bool {
    true
}

async fn check_plan_input(app: &App, a: &Actor, b: &PlanInput) -> ApiResult<()> {
    if !matches!(b.kind.as_str(), RESELLER | CLIENT) || (b.kind == RESELLER && !a.is_platform()) {
        return Err(bad("Loại gói không hợp lệ"));
    }
    if let Some(f) = b
        .features
        .iter()
        .find(|f| !perm::FEATURES.iter().any(|x| x.0 == *f))
    {
        return Err(bad(format!("Tính năng không tồn tại: {f}")));
    }
    if a.is_platform() {
        return Ok(());
    }
    // Đại lý không bán được thứ mình không có.
    let own = a.org(&app.db, a.org_id).await?;
    b.features.iter().try_for_each(|f| own.feature(f))?;
    let max: i32 = sqlx::query_scalar("SELECT p.retention_days FROM organizations o JOIN plans p ON p.id = o.plan_id WHERE o.id = $1").bind(a.org_id).fetch_one(&app.db).await?;
    if b.retention_days > max {
        return Err(ApiError::Quota(format!(
            "Thời gian lưu nhật ký tối đa theo gói của bạn là {max} ngày"
        )));
    }
    Ok(())
}

/// Tạo gói dịch vụ.
#[utoipa::path(post, path = "/plans", tag = "Gói dịch vụ", request_body = PlanInput, responses((status = 201, body = Plan), (status = 422, body = Problem)))]
async fn create_plan(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<PlanInput>,
) -> ApiResult<(StatusCode, Json<Plan>)> {
    a.need("plans.write")?;
    check_plan_input(&app, &a, &b).await?;
    let id: Uuid = sqlx::query_scalar("INSERT INTO plans (owner_org_id, kind, name, max_sites, max_clients, max_rules, monthly_requests, retention_days, features, price_vnd, active) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id")
        .bind(a.org_id).bind(&b.kind).bind(name(&b.name)?).bind(b.max_sites).bind(b.max_clients).bind(b.max_rules).bind(b.monthly_requests).bind(b.retention_days).bind(&b.features).bind(b.price_vnd).bind(b.active)
        .fetch_one(&app.db)
        .await?;
    audit(&app.db, &a, a.org_id, "plan.create", &b.name, json!(b)).await?;
    Ok((
        StatusCode::CREATED,
        Json(
            sqlx::query_as(&format!("{PLAN_SQL} WHERE p.id = $1"))
                .bind(id)
                .fetch_one(&app.db)
                .await?,
        ),
    ))
}

/// Thay toàn bộ thông số của gói. Áp dụng ngay cho các tổ chức đang dùng.
#[utoipa::path(put, path = "/plans/{id}", tag = "Gói dịch vụ", params(("id" = Uuid, Path)), request_body = PlanInput, responses((status = 200, body = Plan), (status = 404, body = Problem)))]
async fn update_plan(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
    Body(b): Body<PlanInput>,
) -> ApiResult<Json<Plan>> {
    a.need("plans.write")?;
    check_plan_input(&app, &a, &b).await?;
    let n = sqlx::query("UPDATE plans SET name=$4, max_sites=$5, max_clients=$6, max_rules=$7, monthly_requests=$8, retention_days=$9, features=$10, price_vnd=$11, active=$12 WHERE id=$1 AND owner_org_id=$2 AND kind=$3")
        .bind(id).bind(a.org_id).bind(&b.kind).bind(name(&b.name)?).bind(b.max_sites).bind(b.max_clients).bind(b.max_rules).bind(b.monthly_requests).bind(b.retention_days).bind(&b.features).bind(b.price_vnd).bind(b.active)
        .execute(&app.db)
        .await?;
    if n.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    audit(&app.db, &a, a.org_id, "plan.update", &b.name, json!(b)).await?;
    Ok(Json(
        sqlx::query_as(&format!("{PLAN_SQL} WHERE p.id = $1"))
            .bind(id)
            .fetch_one(&app.db)
            .await?,
    ))
}

/// Xoá gói chưa có tổ chức nào sử dụng.
#[utoipa::path(delete, path = "/plans/{id}", tag = "Gói dịch vụ", params(("id" = Uuid, Path)), responses((status = 204), (status = 409, body = Problem)))]
async fn remove_plan(
    State(app): State<App>,
    a: Actor,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    a.need("plans.write")?;
    let nm: String =
        sqlx::query_scalar("DELETE FROM plans WHERE id = $1 AND owner_org_id = $2 RETURNING name")
            .bind(id)
            .bind(a.org_id)
            .fetch_one(&app.db)
            .await?;
    audit(
        &app.db,
        &a,
        a.org_id,
        "plan.delete",
        nm,
        json!({ "id": id }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
