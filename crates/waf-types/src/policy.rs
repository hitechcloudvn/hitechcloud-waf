use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;

/// Chế độ bảo vệ của website.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Chỉ proxy, không kiểm tra.
    Off,
    /// Ghi nhận tấn công nhưng không chặn.
    Monitor,
    #[default]
    Block,
}

/// Độ nhạy của từng nhóm tấn công.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Off,
    Low,
    #[default]
    Medium,
    High,
}

impl Sensitivity {
    /// Ngưỡng độ tin cậy tối thiểu (0-100) để tính là tấn công.
    pub fn threshold(self) -> Option<u8> {
        match self {
            Self::Off => None,
            Self::Low => Some(90),
            Self::Medium => Some(70),
            Self::High => Some(45),
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Sqli,
    Xss,
    CommandInjection,
    PathTraversal,
    CodeInjection,
    Ssti,
    Ssrf,
    Xxe,
    NosqlInjection,
    CrlfInjection,
    MaliciousUpload,
    SensitiveFile,
    Scanner,
    ProtocolViolation,
}

impl Category {
    pub const ALL: [Category; 14] = [
        Self::Sqli,
        Self::Xss,
        Self::CommandInjection,
        Self::PathTraversal,
        Self::CodeInjection,
        Self::Ssti,
        Self::Ssrf,
        Self::Xxe,
        Self::NosqlInjection,
        Self::CrlfInjection,
        Self::MaliciousUpload,
        Self::SensitiveFile,
        Self::Scanner,
        Self::ProtocolViolation,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sqli => "sqli",
            Self::Xss => "xss",
            Self::CommandInjection => "command_injection",
            Self::PathTraversal => "path_traversal",
            Self::CodeInjection => "code_injection",
            Self::Ssti => "ssti",
            Self::Ssrf => "ssrf",
            Self::Xxe => "xxe",
            Self::NosqlInjection => "nosql_injection",
            Self::CrlfInjection => "crlf_injection",
            Self::MaliciousUpload => "malicious_upload",
            Self::SensitiveFile => "sensitive_file",
            Self::Scanner => "scanner",
            Self::ProtocolViolation => "protocol_violation",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum GeoMode {
    #[default]
    Off,
    /// Chỉ cho phép các quốc gia trong danh sách.
    Allow,
    /// Chặn các quốc gia trong danh sách.
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct GeoPolicy {
    pub mode: GeoMode,
    /// Mã quốc gia ISO 3166-1 alpha-2.
    pub countries: Vec<String>,
}

/// Tự động cấm IP khi vượt ngưỡng số lần tấn công.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AutoBan {
    pub enabled: bool,
    pub threshold: u32,
    pub window_secs: u32,
    pub ban_secs: u32,
}

impl Default for AutoBan {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold: 10,
            window_secs: 60,
            ban_secs: 600,
        }
    }
}

/// Xác định IP thật khi website nằm sau CDN/proxy khác.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RealIp {
    /// Header chứa IP khách, ví dụ `X-Forwarded-For`. Để trống nếu khách kết nối trực tiếp.
    pub header: Option<String>,
    /// CIDR của các proxy được tin cậy. Header bị bỏ qua nếu kết nối không đến từ dải này.
    #[schema(value_type = Vec<String>)]
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

/// Cách xử lý một nhóm bot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum BotAction {
    #[default]
    Allow,
    /// Chỉ ghi nhận.
    Log,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct BotPolicy {
    /// Bot thu thập dữ liệu cho AI (GPTBot, ClaudeBot, Bytespider, CCBot...).
    pub ai_crawlers: BotAction,
    /// Bot SEO và thu thập nội dung hàng loạt (AhrefsBot, SemrushBot, MJ12bot...).
    pub scrapers: BotAction,
    /// Xác minh bot tìm kiếm bằng DNS ngược: bot thật được miễn thử thách, bot giả danh bị chặn.
    pub verify_search_bots: bool,
}

/// Bỏ qua kết quả của engine tại một vị trí đã xác nhận báo nhầm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    /// Đường dẫn chính xác, hoặc tiền tố nếu kết thúc bằng `*`.
    #[schema(example = "/admin/bai-viet/*")]
    pub path: String,
    /// Bỏ trống là mọi nhóm tấn công.
    #[serde(default)]
    pub category: Option<Category>,
    /// Vị trí như trong sự kiện, ví dụ `body:noi_dung`. Bỏ trống là mọi vị trí.
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Maintenance {
    /// Trả trang bảo trì (503) cho mọi khách, trừ IP trong danh sách cho phép.
    pub enabled: bool,
    pub message: String,
}

/// Nội dung trang chặn. Chỉ nhận văn bản, HTML được hiển thị như chữ thường.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct BlockPage {
    pub title: String,
    pub message: String,
    /// Email, số điện thoại hoặc kênh hỗ trợ.
    pub contact: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    /// Độ nhạy theo nhóm; nhóm không khai báo dùng `medium`.
    pub sensitivity: BTreeMap<Category, Sensitivity>,
    /// Kích thước body tối đa (byte). Vượt quá trả về 413.
    pub max_body_bytes: u64,
    /// Bắt mọi trình duyệt giải thử thách (chế độ "đang bị tấn công").
    pub under_attack: bool,
    /// Thử thách client có dấu hiệu tự động hoá.
    pub bot_challenge: bool,
    pub auto_ban: AutoBan,
    pub geo: GeoPolicy,
    pub real_ip: RealIp,
    pub force_https: bool,
    pub hsts: bool,
    /// Thêm header bảo mật cơ bản và ẩn phiên bản máy chủ gốc.
    pub harden_headers: bool,
    /// Bỏ qua kiểm tra body gRPC để hỗ trợ streaming.
    pub grpc_passthrough: bool,
    pub bots: BotPolicy,
    /// Chặn IP trong các nguồn dữ liệu IP xấu do nền tảng quản lý.
    pub threat_intel: bool,
    pub exclusions: Vec<Exclusion>,
    pub maintenance: Maintenance,
    pub block_page: BlockPage,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Block,
            sensitivity: BTreeMap::new(),
            max_body_bytes: 10 * 1024 * 1024,
            under_attack: false,
            bot_challenge: false,
            auto_ban: AutoBan::default(),
            geo: GeoPolicy::default(),
            real_ip: RealIp::default(),
            force_https: false,
            hsts: false,
            harden_headers: true,
            grpc_passthrough: false,
            bots: BotPolicy::default(),
            threat_intel: false,
            exclusions: Vec::new(),
            maintenance: Maintenance::default(),
            block_page: BlockPage::default(),
        }
    }
}

impl Policy {
    pub fn sensitivity(&self, c: Category) -> Sensitivity {
        self.sensitivity.get(&c).copied().unwrap_or_default()
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(1024..=100 * 1024 * 1024).contains(&self.max_body_bytes) {
            return Err("max_body_bytes phải trong khoảng 1 KiB đến 100 MiB".into());
        }
        let b = &self.auto_ban;
        if b.enabled
            && (b.threshold == 0
                || !(1..=3600).contains(&b.window_secs)
                || !(1..=30 * 86400).contains(&b.ban_secs))
        {
            return Err("auto_ban: threshold ≥ 1, window_secs 1-3600, ban_secs 1-2592000".into());
        }
        if self
            .geo
            .countries
            .iter()
            .any(|c| c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()))
        {
            return Err("geo.countries phải là mã ISO 3166-1 alpha-2 viết hoa".into());
        }
        if self.geo.mode == GeoMode::Allow && self.geo.countries.is_empty() {
            return Err("geo.mode=allow cần ít nhất một quốc gia".into());
        }
        if let Some(h) = &self.real_ip.header {
            if h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err("real_ip.header không hợp lệ".into());
            }
            if self.real_ip.trusted_proxies.is_empty() {
                return Err("real_ip.header cần kèm trusted_proxies để tránh giả mạo IP".into());
            }
        }
        if self.exclusions.len() > MAX_EXCLUSIONS {
            return Err(format!("Mỗi website tối đa {MAX_EXCLUSIONS} ngoại lệ"));
        }
        for e in &self.exclusions {
            let p = e.path.strip_suffix('*').unwrap_or(&e.path);
            if !p.starts_with('/') || p.contains('*') || p.len() > 500 {
                return Err("exclusions.path cần bắt đầu bằng / và chỉ có thể có * ở cuối".into());
            }
            if e.category.is_none() && e.location.is_none() && p == "/" {
                return Err("Ngoại lệ quá rộng: cần giới hạn đường dẫn, nhóm hoặc vị trí".into());
            }
            if e.location
                .as_ref()
                .is_some_and(|l| l.is_empty() || l.len() > 200)
                || e.note.chars().count() > 200
            {
                return Err("exclusions: location 1-200 ký tự, note tối đa 200".into());
            }
        }
        let b = &self.block_page;
        for (t, max) in [
            (&self.maintenance.message, 1000),
            (&b.title, 120),
            (&b.message, 1000),
            (&b.contact, 200),
        ] {
            if t.chars().count() > max {
                return Err(format!("Nội dung trang thông báo tối đa {max} ký tự"));
            }
        }
        Ok(())
    }
}

pub const MAX_EXCLUSIONS: usize = 200;
