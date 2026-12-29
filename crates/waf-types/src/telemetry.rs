use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use utoipa::ToSchema;
use uuid::Uuid;

/// Kết quả xử lý một request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventAction {
    Blocked,
    /// Phát hiện nhưng cho qua (chế độ giám sát hoặc quy tắc log).
    Logged,
    Challenged,
    RateLimited,
    Banned,
}

impl EventAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Logged => "logged",
            Self::Challenged => "challenged",
            Self::RateLimited => "rate_limited",
            Self::Banned => "banned",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: Uuid,
    pub site_id: Uuid,
    pub ts: DateTime<Utc>,
    pub client_ip: IpAddr,
    pub country: Option<String>,
    pub method: String,
    pub host: String,
    pub uri: String,
    pub user_agent: String,
    pub action: EventAction,
    /// Nhóm tấn công hoặc nguồn quyết định (`ip_deny`, `custom_rule`, `rate_limit`, `geo`, `bot`).
    pub category: String,
    pub rule_id: String,
    pub confidence: u8,
    pub location: String,
    pub evidence: String,
}

/// Số liệu cộng dồn của một site trong một phút.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MinuteStat {
    pub site_id: Uuid,
    /// Phút UTC, đã làm tròn xuống.
    pub minute: DateTime<Utc>,
    pub requests: i64,
    pub blocked: i64,
    pub challenged: i64,
    pub status_2xx: i64,
    pub status_3xx: i64,
    pub status_4xx: i64,
    pub status_5xx: i64,
    pub bytes_out: i64,
    pub latency_ms_sum: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TelemetryBatch {
    /// Định danh lô để control plane loại trùng khi gateway gửi lại.
    pub batch_id: Uuid,
    pub gateway_version: String,
    pub config_version: i64,
    pub dropped_events: u64,
    pub events: Vec<Event>,
    pub stats: Vec<MinuteStat>,
}
