use crate::{Policy, RateLimit, Rule};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum LbAlgorithm {
    #[default]
    RoundRobin,
    IpHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Tên miền hoặc IP của máy chủ gốc.
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub tls: bool,
    /// Kiểm tra chứng chỉ của máy chủ gốc khi `tls=true`.
    #[serde(default = "yes")]
    pub tls_verify: bool,
    /// Tên dùng cho SNI và kiểm tra chứng chỉ; mặc định là tên miền được truy cập.
    #[serde(default)]
    pub sni: Option<String>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IpListKind {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpEntry {
    pub kind: IpListKind,
    pub net: IpNet,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteConfig {
    pub id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub domains: Vec<String>,
    pub upstreams: Vec<Upstream>,
    pub lb: LbAlgorithm,
    pub policy: Policy,
    /// Tổ chức sở hữu bị tạm ngưng.
    pub suspended: bool,
    /// Cho phép upstream là IP nội bộ (chỉ quản trị nền tảng bật được).
    pub allow_private_upstream: bool,
    pub rules: Vec<Rule>,
    pub ip_entries: Vec<IpEntry>,
    pub rate_limits: Vec<RateLimit>,
    pub brand: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CertBundle {
    pub domains: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeToken {
    pub token: String,
    pub key_authorization: String,
}

/// Toàn bộ cấu hình mà gateway cần để chạy độc lập.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Snapshot {
    pub version: i64,
    /// Khoá ký cookie thử thách, dùng chung giữa các gateway.
    pub challenge_secret: String,
    pub sites: Vec<SiteConfig>,
    pub certs: Vec<CertBundle>,
    pub acme: Vec<AcmeToken>,
    /// IP xấu từ các nguồn dữ liệu, đã gộp.
    #[serde(default)]
    pub threat_nets: Vec<IpNet>,
}
