use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Cho qua, bỏ qua các bước kiểm tra còn lại.
    Allow,
    Block,
    Challenge,
    /// Chỉ ghi nhận.
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleField {
    Ip,
    Country,
    Host,
    Method,
    /// Đường dẫn đã giải mã và chuẩn hoá.
    Path,
    /// Query string đã giải mã.
    Query,
    /// Cần `name` là tên header.
    Header,
    /// Cần `name` là tên cookie.
    Cookie,
    UserAgent,
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleOp {
    Equals,
    NotEquals,
    Contains,
    NotContains,
    StartsWith,
    EndsWith,
    Regex,
    /// Khớp với một trong các giá trị (với `ip` là IP hoặc CIDR).
    In,
    NotIn,
    Exists,
    NotExists,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub field: RuleField,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub op: RuleOp,
    #[serde(default)]
    pub values: Vec<String>,
}

/// Quy tắc tuỳ chỉnh; mọi điều kiện phải cùng khớp (AND).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Rule {
    pub id: Uuid,
    pub name: String,
    pub priority: i32,
    pub action: RuleAction,
    pub conditions: Vec<Condition>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LimitAction {
    /// Trả về 429.
    Block,
    Challenge,
    /// Trả về 403 và cấm IP trong `ban_secs`.
    Ban,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RateLimit {
    pub id: Uuid,
    pub name: String,
    pub path_prefix: String,
    #[serde(default)]
    pub methods: Vec<String>,
    pub requests: u32,
    pub window_secs: u32,
    pub action: LimitAction,
    pub ban_secs: u32,
}
