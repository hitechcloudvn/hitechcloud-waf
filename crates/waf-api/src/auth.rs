//! Xác thực phiên/khoá API, kiểm tra quyền và phạm vi tổ chức.

use crate::{
    error::{ApiError, ApiResult},
    perm,
    state::App,
};
use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{header, request::Parts, HeaderMap, Method},
};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, net::SocketAddr};
use uuid::Uuid;

pub const COOKIE: &str = "hwaf_session";
pub const SESSION_HOURS: i64 = 12;

pub fn random_token(prefix: &str) -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    format!("{prefix}{}", hex::encode(b))
}

/// Token có 256 bit entropy nên SHA-256 là đủ, không cần hàm băm chậm.
pub fn hash_token(t: &str) -> String {
    hex::encode(Sha256::digest(t.as_bytes()))
}

pub async fn hash_password(p: String) -> ApiResult<String> {
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        Argon2::default()
            .hash_password(p.as_bytes(), &salt)
            .map(|h| h.to_string())
    })
    .await
    .map_err(anyhow::Error::from)?
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2: {e}")))
}

/// Luôn tốn cùng thời gian kể cả khi tài khoản không tồn tại.
pub async fn verify_password(p: String, hash: Option<String>) -> bool {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};
    const DUMMY: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Ck8zT3wq0pV7bq8L5o1Yv2f1ZQm0m3m3n1q3o0m1c2E";
    tokio::task::spawn_blocking(move || {
        let known = hash.is_some();
        let h = hash.unwrap_or_else(|| DUMMY.into());
        PasswordHash::new(&h)
            .is_ok_and(|h| Argon2::default().verify_password(p.as_bytes(), &h).is_ok())
            && known
    })
    .await
    .unwrap_or(false)
}

pub fn check_password_strength(p: &str) -> ApiResult<()> {
    let n = p.chars().count();
    if !(12..=128).contains(&n) {
        return Err(crate::error::bad("Mật khẩu cần từ 12 đến 128 ký tự"));
    }
    if p.chars().collect::<HashSet<_>>().len() < 5 {
        return Err(crate::error::bad("Mật khẩu quá đơn giản"));
    }
    Ok(())
}

pub fn client_ip(app: &App, h: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if app.cfg.trust_proxy {
        // Proxy tin cậy luôn thêm IP vào cuối chuỗi.
        if let Some(ip) = h
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
        {
            return ip.trim().to_owned();
        }
    }
    peer.map_or_else(|| "-".into(), |a| a.ip().to_string())
}

pub fn cookie_token(h: &HeaderMap) -> Option<String> {
    h.get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            c.trim()
                .strip_prefix(COOKIE)?
                .strip_prefix('=')
                .map(str::to_owned)
        })
}

/// Người gọi đã xác thực.
#[derive(Clone, Debug)]
pub struct Actor {
    pub user_id: Uuid,
    pub email: String,
    pub org_id: Uuid,
    pub kind: String,
    pub perms: HashSet<String>,
    /// `None` nếu dùng khoá API.
    pub session_id: Option<Uuid>,
    pub ip: String,
}

#[derive(sqlx::FromRow)]
struct Row {
    user_id: Uuid,
    email: String,
    org_id: Uuid,
    kind: String,
    role_perms: Vec<String>,
    key_perms: Option<Vec<String>>,
    session_id: Option<Uuid>,
    api_allowed: bool,
}

const USER_COLS: &str = "u.id AS user_id, u.email, u.org_id, o.kind, r.permissions AS role_perms";
const USER_JOIN: &str = "JOIN users u ON u.id = x.user_id JOIN roles r ON r.id = u.role_id JOIN organizations o ON o.id = u.org_id
    LEFT JOIN organizations po ON po.id = o.parent_id LEFT JOIN plans p ON p.id = o.plan_id";
/// Tạm ngưng đại lý cũng khoá đăng nhập của khách hàng bên dưới.
const ACTIVE: &str =
    "u.status = 'active' AND o.status = 'active' AND (po.status IS NULL OR po.status = 'active')";

impl FromRequestParts<App> for Actor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, ApiError> {
        let bearer = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| t.trim().to_owned());
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0);
        let ip = client_ip(app, &parts.headers, peer);
        let row: Option<Row> = if let Some(t) = bearer {
            let r: Option<Row> = sqlx::query_as(&format!(
                "SELECT {USER_COLS}, x.permissions AS key_perms, NULL::uuid AS session_id,
                        (o.kind = 'platform' OR 'api_access' = ANY(p.features)) AS api_allowed
                 FROM api_keys x {USER_JOIN}
                 WHERE x.key_hash = $1 AND (x.expires_at IS NULL OR x.expires_at > now()) AND {ACTIVE}"
            ))
            .bind(hash_token(&t))
            .fetch_optional(&app.db)
            .await?;
            if r.is_some() {
                sqlx::query("UPDATE api_keys SET last_used_at = now() WHERE key_hash = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')")
                    .bind(hash_token(&t))
                    .execute(&app.db)
                    .await?;
            }
            r
        } else if let Some(t) = cookie_token(&parts.headers) {
            // Trang khác không thể tự thêm header này nếu không qua CORS preflight.
            let safe = matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS);
            if !safe && !parts.headers.contains_key("x-requested-with") {
                return Err(ApiError::Forbidden("Thiếu header X-Requested-With".into()));
            }
            let r: Option<Row> = sqlx::query_as(&format!(
                "SELECT {USER_COLS}, NULL::text[] AS key_perms, x.id AS session_id, true AS api_allowed
                 FROM sessions x {USER_JOIN} WHERE x.token_hash = $1 AND x.expires_at > now() AND {ACTIVE}"
            ))
            .bind(hash_token(&t))
            .fetch_optional(&app.db)
            .await?;
            if r.is_some() {
                sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE token_hash = $1 AND last_seen_at < now() - interval '1 minute'")
                    .bind(hash_token(&t))
                    .execute(&app.db)
                    .await?;
            }
            r
        } else {
            None
        };
        let r = row.ok_or(ApiError::Unauthorized(
            "unauthenticated",
            "Vui lòng đăng nhập",
        ))?;
        if !r.api_allowed {
            return Err(ApiError::Quota(
                "Gói dịch vụ hiện tại không bao gồm truy cập API".into(),
            ));
        }
        // Khoá API không bao giờ có quyền vượt quá vai trò hiện tại của người tạo.
        let perms = r
            .role_perms
            .into_iter()
            .filter(|p| {
                perm::allowed(&r.kind, p) && r.key_perms.as_ref().is_none_or(|k| k.contains(p))
            })
            .collect();
        Ok(Actor {
            user_id: r.user_id,
            email: r.email,
            org_id: r.org_id,
            kind: r.kind,
            perms,
            session_id: r.session_id,
            ip,
        })
    }
}

impl Actor {
    pub fn is_platform(&self) -> bool {
        self.kind == perm::PLATFORM
    }

    pub fn can(&self, p: &str) -> bool {
        self.perms.contains(p)
    }

    pub fn need(&self, p: &str) -> ApiResult<()> {
        if self.can(p) {
            return Ok(());
        }
        let label = perm::PERMISSIONS
            .iter()
            .find(|x| x.key == p)
            .map_or(p, |x| x.label);
        Err(ApiError::Forbidden(format!("Cần quyền: {label} ({p})")))
    }

    /// Thao tác về danh tính bắt buộc dùng phiên đăng nhập, không dùng khoá API.
    pub fn need_session(&self) -> ApiResult<Uuid> {
        self.session_id.ok_or_else(|| {
            ApiError::Forbidden("Thao tác này cần đăng nhập, không dùng khoá API".into())
        })
    }

    /// Kiểm tra tổ chức nằm trong phạm vi; trả về 404 để không lộ sự tồn tại.
    pub async fn org(&self, db: impl sqlx::PgExecutor<'_>, id: Uuid) -> ApiResult<OrgRef> {
        sqlx::query_as::<_, OrgRef>(&format!(
            "SELECT o.id, o.parent_id, o.kind, o.allow_private_upstream, COALESCE(p.features, '{{}}') AS features, p.max_rules
             FROM organizations o LEFT JOIN plans p ON p.id = o.plan_id WHERE o.id = $1 AND {}",
            scope("$2", "$3")
        ))
        .bind(id)
        .bind(self.org_id)
        .bind(self.is_platform())
        .fetch_optional(db)
        .await?
        .ok_or(ApiError::NotFound)
    }

    /// Website trong phạm vi, kèm tổ chức sở hữu.
    pub async fn site(&self, db: &sqlx::PgPool, id: Uuid) -> ApiResult<OrgRef> {
        let org: Uuid = sqlx::query_scalar("SELECT org_id FROM sites WHERE id = $1")
            .bind(id)
            .fetch_one(db)
            .await?;
        self.org(db, org).await
    }
}

/// Điều kiện SQL giới hạn bảng `o` (organizations) trong phạm vi người gọi.
pub fn scope(org: &str, platform: &str) -> String {
    format!("({platform} OR o.id = {org} OR o.parent_id = {org})")
}

#[derive(sqlx::FromRow, Debug, Clone)]
pub struct OrgRef {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub kind: String,
    pub allow_private_upstream: bool,
    pub features: Vec<String>,
    pub max_rules: Option<i32>,
}

impl OrgRef {
    pub fn feature(&self, f: &str) -> ApiResult<()> {
        if self.kind == perm::PLATFORM || self.features.iter().any(|x| x == f) {
            return Ok(());
        }
        let label = perm::FEATURES.iter().find(|x| x.0 == f).map_or(f, |x| x.1);
        Err(ApiError::Quota(format!(
            "Gói dịch vụ hiện tại không bao gồm: {label}"
        )))
    }
}

pub async fn audit(
    db: impl sqlx::PgExecutor<'_>,
    a: &Actor,
    org: Uuid,
    action: &str,
    target: impl ToString,
    detail: serde_json::Value,
) -> ApiResult<()> {
    sqlx::query("INSERT INTO audit_logs (org_id, user_id, actor, ip, action, target, detail) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(org)
        .bind(a.user_id)
        .bind(&a.email)
        .bind(&a.ip)
        .bind(action)
        .bind(target.to_string())
        .bind(detail)
        .execute(db)
        .await?;
    Ok(())
}

/// TOTP theo RFC 6238 (SHA-1, 6 số, 30 giây).
pub mod totp {
    use hmac::{Hmac, Mac};
    use rand::{rngs::OsRng, RngCore};

    const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    pub fn new_secret() -> [u8; 20] {
        let mut s = [0u8; 20];
        OsRng.fill_bytes(&mut s);
        s
    }

    pub fn base32(b: &[u8]) -> String {
        let (mut acc, mut n, mut out) = (0u32, 0, String::new());
        for &x in b {
            acc = acc << 8 | x as u32;
            n += 8;
            while n >= 5 {
                n -= 5;
                out.push(B32[(acc >> n & 31) as usize] as char);
            }
        }
        if n > 0 {
            out.push(B32[(acc << (5 - n) & 31) as usize] as char);
        }
        out
    }

    pub fn code(secret: &[u8], step: i64) -> String {
        let mut m = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("HMAC nhận mọi độ dài khoá");
        m.update(&step.to_be_bytes());
        let h = m.finalize().into_bytes();
        let o = (h[19] & 15) as usize;
        let v = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
        format!("{:06}", v % 1_000_000)
    }

    /// Trả về bước thời gian khớp, lớn hơn `last` để một mã không dùng được hai lần.
    pub fn verify(secret: &[u8], input: &str, now: i64, last: i64) -> Option<i64> {
        let input: String = input.chars().filter(|c| !c.is_whitespace()).collect();
        (-1..=1)
            .map(|d| now / 30 + d)
            .filter(|s| *s > last)
            .find(|s| {
                subtle::ConstantTimeEq::ct_eq(code(secret, *s).as_bytes(), input.as_bytes()).into()
            })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rfc6238_vectors() {
            let k = b"12345678901234567890";
            assert_eq!(code(k, 59 / 30), "287082");
            assert_eq!(code(k, 1111111109 / 30), "081804");
            assert_eq!(base32(k), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
            assert_eq!(verify(k, "287 082", 59, 0), Some(1));
            assert_eq!(verify(k, "287082", 59, 1), None, "không dùng lại mã");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn passwords() {
        let h = hash_password("mật khẩu dài 123".into()).await.unwrap();
        assert!(verify_password("mật khẩu dài 123".into(), Some(h.clone())).await);
        assert!(!verify_password("sai".into(), Some(h)).await);
        assert!(!verify_password("x".into(), None).await);
        assert!(check_password_strength("aaaaaaaaaaaaaaa").is_err());
    }
}
