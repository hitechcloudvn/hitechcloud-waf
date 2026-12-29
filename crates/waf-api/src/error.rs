//! Lỗi API theo RFC 9457 (application/problem+json).

use axum::{
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    /// Mã lỗi ổn định để chương trình xử lý.
    #[schema(example = "validation_failed")]
    pub code: &'static str,
    pub title: &'static str,
    pub status: u16,
    #[schema(example = "Tên không được để trống")]
    pub detail: String,
}

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized(&'static str, &'static str),
    Forbidden(String),
    NotFound,
    Conflict(String),
    Quota(String),
    TooMany,
    Internal(anyhow::Error),
}

pub type ApiResult<T> = Result<T, ApiError>;

pub fn bad(m: impl Into<String>) -> ApiError {
    ApiError::BadRequest(m.into())
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::RowNotFound = e {
            return Self::NotFound;
        }
        if let Some(d) = e.as_database_error() {
            if d.is_unique_violation() {
                return Self::Conflict("Dữ liệu này đã tồn tại".into());
            }
            if d.is_foreign_key_violation() {
                return Self::Conflict(
                    "Mục này đang được sử dụng hoặc tham chiếu tới dữ liệu không tồn tại".into(),
                );
            }
            if d.is_check_violation() {
                return Self::BadRequest("Giá trị nằm ngoài khoảng cho phép".into());
            }
        }
        Self::Internal(e.into())
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (s, code, title, detail) = match self {
            Self::BadRequest(d) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                "Dữ liệu không hợp lệ",
                d,
            ),
            Self::Unauthorized(c, d) => (StatusCode::UNAUTHORIZED, c, "Chưa xác thực", d.into()),
            Self::Forbidden(d) => (StatusCode::FORBIDDEN, "forbidden", "Không có quyền", d),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Không tìm thấy",
                "Mục này không tồn tại hoặc bạn không có quyền xem".into(),
            ),
            Self::Conflict(d) => (StatusCode::CONFLICT, "conflict", "Xung đột dữ liệu", d),
            Self::Quota(d) => (
                StatusCode::PAYMENT_REQUIRED,
                "quota_exceeded",
                "Vượt giới hạn gói dịch vụ",
                d,
            ),
            Self::TooMany => (
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_attempts",
                "Thử quá nhiều lần",
                "Vui lòng chờ 15 phút rồi thử lại".into(),
            ),
            Self::Internal(e) => {
                tracing::error!("lỗi nội bộ: {e:#}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "Lỗi máy chủ",
                    "Đã ghi nhận lỗi. Vui lòng thử lại sau".into(),
                )
            }
        };
        let body = serde_json::to_vec(&Problem {
            code,
            title,
            status: s.as_u16(),
            detail,
        })
        .unwrap_or_default();
        (
            s,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response()
    }
}

/// `Json` với lỗi phân tích trả về cùng định dạng problem+json.
pub struct Body<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> axum::extract::FromRequest<S> for Body<T> {
    type Rejection = ApiError;
    async fn from_request(req: axum::extract::Request, s: &S) -> Result<Self, ApiError> {
        match axum::Json::<T>::from_request(req, s).await {
            Ok(axum::Json(v)) => Ok(Self(v)),
            Err(e) => Err(bad(e.body_text())),
        }
    }
}

/// Đưa lỗi do axum tự sinh (tham số sai kiểu, sai phương thức...) về cùng định dạng problem+json.
pub async fn normalize(r: Response) -> Response {
    let s = r.status();
    let typed = r
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|c| c.as_bytes().ends_with(b"json"));
    if !(s.is_client_error() && !typed) {
        return r;
    }
    let (code, title) = match s {
        StatusCode::METHOD_NOT_ALLOWED => ("method_not_allowed", "Phương thức không được hỗ trợ"),
        StatusCode::PAYLOAD_TOO_LARGE => ("too_large", "Nội dung quá lớn"),
        _ => ("invalid_request", "Yêu cầu không hợp lệ"),
    };
    let (mut parts, body) = r.into_parts();
    let detail = axum::body::to_bytes(body, 4096)
        .await
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    parts.headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/problem+json"),
    );
    parts.headers.remove(header::CONTENT_LENGTH);
    let body = serde_json::to_vec(&Problem {
        code,
        title,
        status: s.as_u16(),
        detail,
    })
    .unwrap_or_default();
    Response::from_parts(parts, body.into())
}
