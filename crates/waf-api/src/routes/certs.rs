use super::{sites, List};
use crate::{auth::*, error::*, state::App};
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
        .routes(routes!(list, upload))
        .routes(routes!(request_acme))
        .routes(routes!(retry))
        .routes(routes!(remove))
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct Cert {
    id: Uuid,
    org_id: Uuid,
    org_name: String,
    domains: Vec<String>,
    /// `upload` hoặc `acme`.
    source: String,
    /// `pending`, `active` hoặc `failed`.
    status: String,
    error: Option<String>,
    issuer: String,
    not_after: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

const SQL: &str = "SELECT c.id, c.org_id, o.name AS org_name, c.domains, c.source, c.status, c.error, c.issuer, c.not_after, c.created_at FROM certificates c JOIN organizations o ON o.id = c.org_id";

/// Danh sách chứng chỉ. Khoá riêng không bao giờ được trả về.
#[utoipa::path(get, path = "/certificates", tag = "Chứng chỉ", params(("org_id" = Option<Uuid>, Query)), responses((status = 200, body = Vec<Cert>)))]
async fn list(
    State(app): State<App>,
    a: Actor,
    Query(l): Query<List>,
) -> ApiResult<Json<Vec<Cert>>> {
    a.need("sites.read")?;
    Ok(Json(sqlx::query_as(&format!("{SQL} WHERE {} AND ($3::uuid IS NULL OR o.id = $3) ORDER BY c.not_after NULLS FIRST LIMIT 500", scope("$1", "$2"))).bind(a.org_id).bind(a.is_platform()).bind(l.org_id).fetch_all(&app.db).await?))
}

pub struct Parsed {
    pub domains: Vec<String>,
    pub issuer: String,
    pub not_after: DateTime<Utc>,
}

/// Kiểm tra chuỗi chứng chỉ và khoá riêng khớp nhau, trích xuất tên miền.
pub fn parse_pair(cert_pem: &str, key_pem: &str) -> Result<Parsed, String> {
    use rustls::{crypto::aws_lc_rs, pki_types::CertificateDer, sign::CertifiedKey};
    use x509_parser::prelude::*;
    let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| "Chứng chỉ không đúng định dạng PEM")?;
    let leaf = chain
        .first()
        .cloned()
        .ok_or("Không tìm thấy chứng chỉ trong nội dung PEM")?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .ok()
        .flatten()
        .ok_or("Khoá riêng không đúng định dạng PEM (không hỗ trợ khoá có mật khẩu)")?;
    CertifiedKey::from_der(chain, key, &aws_lc_rs::default_provider()).map_err(|e| match e {
        rustls::Error::InconsistentKeys(_) => "Khoá riêng không khớp với chứng chỉ".to_owned(),
        e => format!("Chứng chỉ hoặc khoá không được hỗ trợ: {e}"),
    })?;
    let (_, x) = X509Certificate::from_der(&leaf).map_err(|_| "Không đọc được chứng chỉ")?;
    let domains: Vec<String> = x
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|s| {
            s.value
                .general_names
                .iter()
                .filter_map(|n| {
                    if let GeneralName::DNSName(d) = n {
                        Some(d.to_ascii_lowercase())
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    if domains.is_empty() {
        return Err("Chứng chỉ không khai báo tên miền (SAN)".into());
    }
    let not_after = DateTime::from_timestamp(x.validity().not_after.timestamp(), 0)
        .ok_or("Ngày hết hạn không hợp lệ")?;
    let attr = |n: &X509Name| {
        n.iter_organization()
            .chain(n.iter_common_name())
            .next()
            .and_then(|a| a.as_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    Ok(Parsed {
        domains,
        issuer: attr(x.issuer()),
        not_after,
    })
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct Upload {
    org_id: Option<Uuid>,
    /// Chuỗi chứng chỉ đầy đủ dạng PEM, chứng chỉ của tên miền đứng đầu.
    cert_pem: String,
    key_pem: String,
}

/// Tải lên chứng chỉ. Khoá riêng được mã hoá AES-256-GCM trước khi lưu.
#[utoipa::path(post, path = "/certificates", tag = "Chứng chỉ", request_body = Upload, responses((status = 201, body = Cert), (status = 422, body = Problem)))]
async fn upload(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<Upload>,
) -> ApiResult<(StatusCode, Json<Cert>)> {
    a.need("sites.write")?;
    let org = a.org(&app.db, b.org_id.unwrap_or(a.org_id)).await?;
    let p = parse_pair(&b.cert_pem, &b.key_pem).map_err(bad)?;
    if p.not_after <= Utc::now() {
        return Err(bad("Chứng chỉ đã hết hạn"));
    }
    let id: Uuid = sqlx::query_scalar("INSERT INTO certificates (org_id, domains, source, issuer, cert_pem, key_sealed, not_after) VALUES ($1,$2,'upload',$3,$4,$5,$6) RETURNING id")
        .bind(org.id).bind(&p.domains).bind(p.issuer).bind(&b.cert_pem).bind(app.tls_box.seal(b.key_pem.as_bytes())?).bind(p.not_after)
        .fetch_one(&app.db)
        .await?;
    audit(
        &app.db,
        &a,
        org.id,
        "cert.upload",
        p.domains.join(", "),
        json!({ "id": id }),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(
            sqlx::query_as(&format!("{SQL} WHERE c.id = $1"))
                .bind(id)
                .fetch_one(&app.db)
                .await?,
        ),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
struct AcmeRequest {
    org_id: Option<Uuid>,
    /// Tên miền đã xác minh và đã trỏ về gateway. Không hỗ trợ wildcard.
    domains: Vec<String>,
}

/// Yêu cầu cấp chứng chỉ tự động (ACME HTTP-01), tự gia hạn trước 30 ngày.
#[utoipa::path(post, path = "/certificates/acme", tag = "Chứng chỉ", request_body = AcmeRequest, responses((status = 202, body = Cert), (status = 422, body = Problem)))]
async fn request_acme(
    State(app): State<App>,
    a: Actor,
    Body(b): Body<AcmeRequest>,
) -> ApiResult<(StatusCode, Json<Cert>)> {
    a.need("sites.write")?;
    let org = a.org(&app.db, b.org_id.unwrap_or(a.org_id)).await?;
    org.feature("acme")?;
    let mut ds = b
        .domains
        .iter()
        .map(|d| sites::domain(d))
        .collect::<ApiResult<Vec<_>>>()?;
    ds.sort();
    ds.dedup();
    if ds.is_empty() || ds.len() > 50 {
        return Err(bad("Chọn từ 1 đến 50 tên miền"));
    }
    let owned: Vec<String> = sqlx::query_scalar("SELECT d.domain FROM site_domains d JOIN sites s ON s.id = d.site_id WHERE s.org_id = $1 AND d.verified_at IS NOT NULL").bind(org.id).fetch_all(&app.db).await?;
    if let Some(d) = ds
        .iter()
        .find(|d| !owned.iter().any(|o| crate::snapshot::covers(o, d)))
    {
        return Err(bad(format!("{d} chưa được xác minh trong tổ chức này")));
    }
    let id: Uuid = sqlx::query_scalar("INSERT INTO certificates (org_id, domains, source, status, next_attempt_at) VALUES ($1,$2,'acme','pending', now()) RETURNING id").bind(org.id).bind(&ds).fetch_one(&app.db).await?;
    audit(
        &app.db,
        &a,
        org.id,
        "cert.request",
        ds.join(", "),
        json!({ "id": id }),
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(
            sqlx::query_as(&format!("{SQL} WHERE c.id = $1"))
                .bind(id)
                .fetch_one(&app.db)
                .await?,
        ),
    ))
}

async fn org_of(app: &App, a: &Actor, id: Uuid) -> ApiResult<OrgRef> {
    let org: Uuid = sqlx::query_scalar("SELECT org_id FROM certificates WHERE id = $1")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    a.org(&app.db, org).await
}

/// Thử cấp lại ngay chứng chỉ tự động bị lỗi.
#[utoipa::path(post, path = "/certificates/{id}/retry", tag = "Chứng chỉ", params(("id" = Uuid, Path)), responses((status = 202), (status = 404, body = Problem)))]
async fn retry(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    a.need("sites.write")?;
    org_of(&app, &a, id).await?;
    // Giãn cách tối thiểu để không chạm giới hạn của nhà cấp chứng chỉ.
    let n = sqlx::query("UPDATE certificates SET next_attempt_at = now(), status = 'pending', error = NULL WHERE id = $1 AND source = 'acme' AND status = 'failed' AND attempts < 20").bind(id).execute(&app.db).await?;
    if n.rows_affected() == 0 {
        Err(ApiError::Conflict(
            "Chỉ thử lại được chứng chỉ tự động đang lỗi".into(),
        ))
    } else {
        Ok(StatusCode::ACCEPTED)
    }
}

/// Xoá chứng chỉ. HTTPS của các tên miền liên quan ngừng hoạt động nếu không có chứng chỉ khác.
#[utoipa::path(delete, path = "/certificates/{id}", tag = "Chứng chỉ", params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = Problem)))]
async fn remove(State(app): State<App>, a: Actor, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    a.need("sites.write")?;
    let org = org_of(&app, &a, id).await?;
    let d: Vec<String> =
        sqlx::query_scalar("DELETE FROM certificates WHERE id = $1 RETURNING domains")
            .bind(id)
            .fetch_one(&app.db)
            .await?;
    audit(
        &app.db,
        &a,
        org.id,
        "cert.delete",
        d.join(", "),
        json!({ "id": id }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
