pub mod access;
pub mod auth;
pub mod certs;
pub mod events;
pub mod feeds;
pub mod insight;
pub mod ops;
pub mod orgs;
pub mod rules;
pub mod sites;

use crate::error::{bad, ApiResult};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Một trang kết quả.
#[derive(Serialize, ToSchema)]
pub struct Page<T> {
    pub data: Vec<T>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
}

#[derive(Deserialize, IntoParams, Debug)]
#[into_params(parameter_in = Query)]
pub struct List {
    /// Trang, bắt đầu từ 1.
    pub page: Option<i64>,
    /// Số mục mỗi trang, tối đa 100.
    pub per_page: Option<i64>,
    /// Tìm theo tên.
    pub q: Option<String>,
    /// Chỉ lấy dữ liệu của một tổ chức.
    pub org_id: Option<Uuid>,
    /// Chỉ lấy dữ liệu của một website.
    pub site_id: Option<Uuid>,
}

impl List {
    pub fn page(&self) -> i64 {
        self.page.unwrap_or(1).clamp(1, 1_000_000)
    }
    pub fn per_page(&self) -> i64 {
        self.per_page.unwrap_or(25).clamp(1, 100)
    }
    pub fn offset(&self) -> i64 {
        (self.page() - 1) * self.per_page()
    }
    /// Mẫu ILIKE đã thoát ký tự đại diện.
    pub fn like(&self) -> Option<String> {
        self.q
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| {
                format!(
                    "%{}%",
                    q.replace('\\', "\\\\")
                        .replace('%', "\\%")
                        .replace('_', "\\_")
                )
            })
    }
    pub fn wrap<T>(&self, data: Vec<T>, total: i64) -> axum::Json<Page<T>> {
        axum::Json(Page {
            data,
            total,
            page: self.page(),
            per_page: self.per_page(),
        })
    }
}

/// Cắt khoảng trắng và kiểm tra độ dài tên.
pub fn name(s: &str) -> ApiResult<String> {
    let s = s.trim();
    if s.is_empty() || s.chars().count() > 120 || s.chars().any(char::is_control) {
        return Err(bad("Tên cần từ 1 đến 120 ký tự"));
    }
    Ok(s.to_owned())
}
